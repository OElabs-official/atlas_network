use std::collections::HashMap;
use std::sync::Arc;

use ntex::web;
use tokio::sync::RwLock;

mod api;
// http-proxy T1 骨架：注册表 API 待 T2/T4 接线，接线前仅测试消费。
#[expect(dead_code, reason = "T1 骨架缝：Proxies/事件形由 T2 spawner 实装、T4 接线后转正")]
mod http_proxy;
mod operator;
mod port_forwards;
mod prelude;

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

    let state = Arc::new(prelude::AppState {
        identity: identity.clone(),
        peers: Arc::new(RwLock::new(HashMap::new())),
        forwards: Arc::new(tokio::sync::Mutex::new(fw)),
    });

    println!("=======================================");
    println!("   {} v{}", prelude::PROGRAM, prelude::VERSION);
    println!("   identity: {}", identity.identity);
    println!("   forwards: {forwarded} rules");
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
