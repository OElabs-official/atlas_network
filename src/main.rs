use std::collections::HashMap;
use std::fs;
use std::process::Command;
use std::sync::{Arc, Weak};

use ntex::web;
use tokio::sync::RwLock;

mod api;
// 反代面：注册表/服务层已接线；纯缝（状态形/测试注入器）尚无生产调用方。
#[expect(dead_code, reason = "T1/T3 测试缝：RuleState 形与注入器由测试消费，生产侧走 api/proxy 实路径")]
mod http_proxy;
#[expect(dead_code, reason = "T3/T4 接线缝：中继/控制面消费生产侧，当前由本模块测试消费")]
mod openai_proxy;
mod operator;
mod port_forwards;
mod prelude;

/// 仓库内自签脚本路径（装配期一次性引导与 reload 重签发共用）。
fn selfsign_script() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh")
}

/// 以 argv 跑 selfsign.sh 子命令；失败返回含 stderr 末行的中文错误。
fn run_selfsign(args: &[&str]) -> Result<(), String> {
    let out = Command::new("bash")
        .arg(selfsign_script())
        .args(args)
        .output()
        .map_err(|e| format!("无法执行签发脚本: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Err(stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("签发脚本失败")
        .trim()
        .to_string())
}

use operator::discovery;

#[ntex::main]
async fn main() -> std::io::Result<()> {
    env_logger::Builder::from_default_env()
        .format_timestamp_millis()
        .init();

    // 身份先于一切初始化：self.json 缺失时生成 UUID v4 并持久化
    let identity = prelude::Identity::load_or_create()?;

    // 转发规则：读 port.json 保号重放；恢复错误逐条告警、不致命
    let mut fw = port_forwards::Forwards::load_default();
    for e in fw.restore().await {
        log::warn!("{e}");
    }
    let forwarded = fw.view().len();

    // ── 反代面接线（计划 T4：Forwards restore 之后）──
    let certs = prelude::project_dir().join("certs");
    fs::create_dir_all(&certs).ok();
    if let Err(e) = run_selfsign(&["ca", &certs.display().to_string()]) {
        log::warn!("根CA引导失败（代理面降级）: {e}");
    }
    if !certs.join("default.crt").is_file()
        && let Err(e) = run_selfsign(&["default", &certs.display().to_string()])
    {
        log::warn!("默认证书引导失败（代理面降级）: {e}");
    }
    let table_res = http_proxy::tls::CertTable::load(&certs);
    if let Err(e) = table_res.as_ref() {
        log::warn!("证书活表装载失败（代理面降级）: {e}");
    }
    let table = table_res.ok();

    let domains = Arc::new(http_proxy::domain::DomainStore::load_default());
    for e in domains.regenerate_pass().await {
        log::warn!("{e}");
    }
    // 换表缝：重读列表 → IP 条目并入默认叶重签（脚本 default）→ 重建活表整表换。
    // 闭包为同步上下文（std::process::Command 直跑，秒级；调用点为域管理 handler，
    // 频次极低，接受同步签发）。
    if let Some(table) = &table {
        let weak: Weak<http_proxy::domain::DomainStore> = Arc::downgrade(&domains);
        let tbl = Arc::clone(table);
        let reload: http_proxy::domain::Reload = Arc::new(move || {
            let Some(store) = weak.upgrade() else {
                return Err("域名库已释放".to_string());
            };
            let raw = fs::read_to_string(store.json_path()).unwrap_or_default();
            let list: Vec<String> =
                serde_json::from_str(&raw).unwrap_or_default();
            let ips: Vec<String> = list
                .iter()
                .filter(|d| d.parse::<std::net::Ipv4Addr>().is_ok())
                .cloned()
                .collect();
            let dir_s = store.certs_dir().display().to_string();
            let mut args = vec!["default", dir_s.as_str()];
            args.extend(ips.iter().map(String::as_str));
            run_selfsign(&args)?;
            let fresh = http_proxy::tls::CertTable::load(store.certs_dir())?;
            tbl.swap(fresh.snapshot());
            Ok(())
        });
        domains.set_reload(reload).await;
    }

    let mut px = http_proxy::Proxies::load_default();
    let spawner = table.map(http_proxy::proxy::TlsSpawner::new);
    if let Some(sp) = &spawner {
        px.set_spawner(http_proxy::proxy::into_spawner(sp));
    } else {
        px.set_spawner(Box::new(|_| Err("证书面不可用，反代已降级".to_string())));
    }
    let fw_ports: Vec<u16> = fw
        .occupied()
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    px.set_peer(Arc::new(RwLock::new(fw_ports)));
    for e in px.restore().await {
        log::warn!("{e}");
    }
    let listeners = spawner.as_ref().map_or(0, |sp| sp.serving().len());

    // ── openai 中继面装配（Proxies restore 后、AppState 构造前）：load_default 对
    // 缺失/损坏内部 warn 留空表、永不致命；Option 保留降级语义（控制面回空形）。──
    let openai = Some(Arc::new(RwLock::new(
        openai_proxy::OpenaiStore::load_default(),
    )));
    let openai_banner = match &openai {
        Some(store) => {
            let v = store.read().await.view();
            format!("{} endpoints / {} routes", v.endpoints.len(), v.routes.len())
        }
        None => "配置不可用（降级）".to_string(),
    };
    let openai_metrics = Arc::new(openai_proxy::metrics::Metrics::default());
    // 在途并发闸 + RR 游标表（升档探测准入 / loads 如实计数，relay 池执行器消费）
    let openai_loads = openai_proxy::pool::LoadGauge::new();

    let state = Arc::new(prelude::AppState {
        identity: identity.clone(),
        peers: Arc::new(RwLock::new(HashMap::new())),
        forwards: Arc::new(tokio::sync::Mutex::new(fw)),
        proxies: Some(Arc::new(tokio::sync::Mutex::new(px))),
        domains,
        proxy_spawner: spawner,
        openai,
        openai_metrics,
        openai_loads,
    });

    println!("=======================================");
    println!("   {} v{}", prelude::PROGRAM, prelude::VERSION);
    println!("   identity: {}", identity.identity);
    println!("   forwards: {forwarded} rules");
    println!("   proxies: {listeners} listeners");
    println!("   openai: {openai_banner}");
    println!("   提示: 反代监听推荐 8443 等高端口；终端/浏览器需导入并信任 certs/ca.crt");
    println!(
        "   http 0.0.0.0:{} | udp beacon :{}/{}s",
        prelude::PORT,
        discovery::DISCOVERY_PORT,
        discovery::BEACON_INTERVAL_SECS
    );
    println!("=======================================");

    // 局域网探测：UDP 绑定失败视为启动失败（核心功能而非装饰）
    discovery::spawn_discovery(Arc::clone(&state)).await?;

    // ntex 4 状态模型：App::<St> 泛型 + build_with 固定状态实例
    web::HttpServer::new(async move |_| {
        let st = {
            let guard = Arc::clone(&state);
            match Arc::try_unwrap(guard) {
                Ok(owned) => owned,
                Err(shared) => (*shared).clone(),
            }
        };
        web::App::<prelude::AppState>::new()
            .configure(api::config_router)
            .build_with::<()>(st)
    })
    .bind(("0.0.0.0", prelude::PORT), ntex::SharedCfg::default())?
    .disable_signals()
    .run()
    .await
}
