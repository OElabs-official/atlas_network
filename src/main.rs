use std::collections::HashMap;
use std::fs;
use std::process::Command;
use std::sync::{Arc, Weak};

use clap::Parser;
use ntex::web;
use tokio::sync::RwLock;

mod api;
mod auth;
// 反代面：注册表/服务层已接线；纯缝（状态形/测试注入器）尚无生产调用方。
#[expect(dead_code, reason = "T1/T3 测试缝：RuleState 形与注入器由测试消费，生产侧走 api/proxy 实路径")]
mod http_proxy;
mod install;
mod net_store;
#[expect(dead_code, reason = "T3/T4 接线缝：中继/控制面消费生产侧，当前由本模块测试消费")]
mod openai_proxy;
mod operator;
mod port_forwards;
mod prelude;

/// CLI 参数面（认证初始化走 clap；无参路径行为与既往逐字节一致）。
#[derive(Parser)]
#[command(name = "atlas_network", version, about = "局域网控制面 + 端口转发 + 域名反代 + openai 中继")]
struct Cli {
    /// 读口令输出 argon2id PHC 串（stdout 仅此一行，可管道）
    #[arg(long)]
    hash_password: bool,
    /// 设置登录凭据：哈希口令并写入 auth.json 的 auth.user/auth.phc（enabled=true）
    #[arg(long, value_name = "USER")]
    auth_init: Option<String>,
    /// 从 stdin 单行读口令（脚本/管道形态；口令不进 ps 与 shell 历史）
    #[arg(long)]
    passwd_stdin: bool,
    /// --auth-init 时允许覆盖既有 phc
    #[arg(long)]
    force: bool,
    /// 安装当前可执行文件到系统默认 bin 目录
    #[arg(long)]
    install: bool,
    /// 覆盖回环 HTTP 控制面端口（默认 1026）
    #[arg(long, value_name = "端口")]
    http: Option<u16>,
    /// 覆盖局域网 HTTPS 控制面端口（默认 11026）
    #[arg(long, value_name = "端口")]
    https: Option<u16>,
}

/// 基础端口裁决：None 回落默认对（PORT/HTTPS_PORT）；0 口与双口同值均中文 Err。
fn validate_base_ports(http: Option<u16>, https: Option<u16>) -> Result<(u16, u16), String> {
    let h = http.unwrap_or(prelude::PORT);
    let s = https.unwrap_or(prelude::HTTPS_PORT);
    if h == 0 || s == 0 {
        return Err("端口不能为 0".to_string());
    }
    if h == s {
        return Err(format!("--http 与 --https 端口相同: {h}"));
    }
    Ok((h, s))
}

/// CLI 动作分派（先于身份装载与服务器装配）：带动作参数即执行后以退出码收尾
/// （Some(0/1)），绝不启动服务器；无动作参数返回 None 走服务器路径。
fn run_cli_actions(cli: &Cli) -> Option<u8> {
    if cli.hash_password {
        return Some(match auth::cli_hash_password() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("--hash-password: {e}");
                1
            }
        });
    }
    if let Some(user) = &cli.auth_init {
        return Some(match auth::cli_auth_init(user, cli.passwd_stdin, cli.force) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("--auth-init: {e}");
                1
            }
        });
    }
    if cli.install {
        return Some(match install::cli_install() {
            Ok(dest) => {
                println!("已安装: {}", dest.display());
                0
            }
            Err(e) => {
                eprintln!("--install: {e}");
                1
            }
        });
    }
    None
}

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
    env_logger::Builder::from_default_env().format_timestamp_millis().init();

    // CLI 参数面：基础端口裁决先于一切（含 CLI 动作），Err 即中文报错收尾。
    let cli = Cli::parse();
    let (http_port, https_port) = match validate_base_ports(cli.http, cli.https) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    // 注册表必须先于身份/auth/fw.restore/px.restore：恢复期保留口闸读它。
    prelude::set_base_ports(http_port, https_port)
        .expect("基础端口注册（进程内单写者，不可重复）");
    if let Some(code) = run_cli_actions(&cli) {
        std::process::exit(i32::from(code));
    }

    // 身份先于一切初始化：OnceLock 缓存入口，self.json 缺失时生成 UUID v4 并持久化
    let identity = prelude::identity()?.clone();

    // 认证基座：auth.json 一次性装载（fail-soft，误配永不 brick 控制面）
    auth::init();

    // ── 网络段接线（net.json 单一真相源，计划 net-conf-merge Todo 3）──
    // 首启迁移在 CLI 动作之后（--hash-password/--install 不触配置）、一切装载之前；
    // 迁移失败不致命（net.json 缺席 → 下次启动重迁移自愈）。
    // 迁移输入 = 旧格式 port.json/proxy.json 两文件（合成后改名 *.migrated 留底）。
    let dir = prelude::project_dir();
    let net_path = dir.join("net.json");
    match net_store::migrator::migrate_if_needed(
        &net_path,
        &dir.join("port.json"),
        &dir.join("proxy.json"),
        &prelude::is_reserved,
    ) {
        Ok(net_store::migrator::Outcome::Migrated { reassigned, records }) => {
            for (old, new) in reassigned {
                log::warn!("net 迁移：反代规则 id {old} 撞号，转派为 {new}");
            }
            log::info!("net 迁移完成：{records} 条规则写入 {}", net_path.display());
        }
        Ok(net_store::migrator::Outcome::Skipped(why)) => log::info!("net 迁移跳过：{why}"),
        Err(e) => log::warn!("net 迁移失败（不影响启动，下次启动自动重试）: {e}"),
    }
    let store = net_store::Store::load(&net_path);
    // 转发：切片冷登记 + 绑定重放（「现场重读」契约下线，D9）；恢复错误逐条告警、不致命
    let (mut fw, mut fw_errs) =
        port_forwards::Forwards::load_from_slice(&store.split(net_store::Kind::Forward));
    fw_errs.extend(fw.replay_binds().await);
    for e in fw_errs {
        log::warn!("{e}");
    }
    let forwarded = fw.view().len();

    // ── 反代面接线（计划 T4：Forwards 重放之后）──
    let certs = dir.join("certs");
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

    let (mut px, px_load) =
        http_proxy::Proxies::load_from_slice(&store.split(net_store::Kind::Proxy));
    // Arc 克隆一份给 spawner；活表本体留 `table` 供 HTTPS 控制面 acceptor 复用
    let spawner = table
        .as_ref()
        .map(|t| http_proxy::proxy::TlsSpawner::new(Arc::clone(t)));
    if let Some(sp) = &spawner {
        px.set_spawner(http_proxy::proxy::into_spawner(sp));
    } else {
        px.set_spawner(Box::new(|_| Err("证书面不可用，反代已降级".to_string())));
    }
    // 挂接（原 restore 的 Start 半区；对端占用快照槽废除，跨表互查改同锁直读）
    let mut px_errs = px_load;
    px_errs.extend(px.attach());
    for e in px_errs {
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

    let net = net_store::Net { store, fw, px, net_path };
    let state = Arc::new(prelude::AppState {
        identity: identity.clone(),
        peers: Arc::new(RwLock::new(HashMap::new())),
        net: Arc::new(tokio::sync::Mutex::new(net)),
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
    println!("   提示: 局域网客户端经 https 口访问，证书 SAN 覆盖 127.0.0.1 + 已登记 IP 条目");
    let base = *prelude::base_ports();
    println!(
        "   http 127.0.0.1:{} | https 0.0.0.0:{} | udp beacon :{}/{}s",
        base.http,
        base.https,
        base.http,
        discovery::BEACON_INTERVAL_SECS
    );
    println!("=======================================");

    // 局域网探测：UDP 绑定失败视为启动失败（核心功能而非装饰）
    discovery::spawn_discovery(Arc::clone(&state)).await?;

    // ntex 4 状态模型：App::<St> 泛型 + build_with 固定状态实例。
    // 双监听共用同一 App 形（认证门 + 路由）；两工厂各持一份 Arc 克隆，
    // 旧 Arc::try_unwrap 独占技巧在两持有者下不可成，统一浅克隆。
    let http_state = Arc::clone(&state);
    let http_srv = web::HttpServer::new(async move |_| {
        let st = (*Arc::clone(&http_state)).clone();
        web::App::<prelude::AppState>::new()
            // 认证门控唯一中间件层（allowlist 见 auth::gate_allowlisted：/login、
            // /logout、/v1、/dashboard/fonts；auth 未启用直通）
            .middleware(web::middleware::from_fn(auth::gate_fn))
            .configure(api::config_router)
            .build_with::<()>(st)
    })
    .bind(("127.0.0.1", base.http), ntex::SharedCfg::default())?
    .disable_signals()
    .run();

    // HTTPS 对外面（0.0.0.0）：复用控制面证书活表 acceptor；证书面降级只 warn、
    // HTTP-only 继续；bind 失败与 HTTP 面同形上抛 ?。句柄持活至 http await（不 await 它）。
    let https_state = Arc::clone(&state);
    let _https_srv: Option<ntex::server::Server> = match table.as_ref().map(|t| t.acceptor()) {
        Some(Ok(acceptor)) => Some(
            web::HttpServer::new(async move |_| {
                let st = (*Arc::clone(&https_state)).clone();
                web::App::<prelude::AppState>::new()
                    .middleware(web::middleware::from_fn(auth::gate_fn))
                    .configure(api::config_router)
                    .build_with::<()>(st)
            })
            .bind_openssl(
                std::net::SocketAddr::from(([0, 0, 0, 0], base.https)),
                acceptor,
                ntex::service::cfg::SharedCfg::default(),
            )?
            .disable_signals()
            .run(),
        ),
        Some(Err(e)) => {
            log::warn!("HTTPS 控制面未启用（证书面降级）: {e}");
            None
        }
        None => {
            log::warn!("HTTPS 控制面未启用（证书面降级）: 证书活表不可用");
            None
        }
    };
    http_srv.await
}

#[cfg(test)]
mod tests {
    use super::validate_base_ports;

    #[test]
    fn 基础端口_缺省回落默认对() {
        assert_eq!(validate_base_ports(None, None).unwrap(), (1026, 11026));
    }

    #[test]
    fn 基础端口_覆盖生效() {
        assert_eq!(
            validate_base_ports(Some(2026), Some(12026)).unwrap(),
            (2026, 12026)
        );
    }

    #[test]
    fn 基础端口_零口拒绝() {
        assert_eq!(
            validate_base_ports(Some(0), None).unwrap_err(),
            "端口不能为 0"
        );
        assert_eq!(
            validate_base_ports(None, Some(0)).unwrap_err(),
            "端口不能为 0"
        );
    }

    #[test]
    fn 基础端口_双口同值拒绝() {
        assert_eq!(
            validate_base_ports(Some(8443), Some(8443)).unwrap_err(),
            "--http 与 --https 端口相同: 8443"
        );
    }
}
