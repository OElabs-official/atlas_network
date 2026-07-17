use std::{collections::HashMap, sync::Arc};
use ntex_cors::Cors;
use tokio::sync::{Mutex, RwLock};
use ntex::web;

mod data;
mod port_service;
mod web_api;
mod tools;

// --- Constants ---
const ADMIN_BIND: (&str, u16) = ("0.0.0.0", 1025);

#[ntex::main]
async fn main() -> std::io::Result<()> {
    // 0. 初始化日志 (Ntex 内部使用 info 级别，其它保持默认)
    unsafe { std::env::set_var("RUST_LOG", "ntex=info,atlas_network=debug"); }
    env_logger::Builder::from_default_env()
        .format_timestamp(Some(env_logger::fmt::TimestampPrecision::Millis))
        .init();

    // 1. 初始化全局状态
    // device_map 现在存储 (IP, SystemInfo)，用于透明劫持
    let state = Arc::new(port_service::AppState {
        managed_tasks: Arc::new(Mutex::new(HashMap::new())),
        device_map: Arc::new(RwLock::new(HashMap::new())),
    });

    println!("=======================================");
    println!("   Atlas-Network Controller v2.0");
    println!("   Admin UI: http://{}:{}", ADMIN_BIND.0, ADMIN_BIND.1);
    println!("=======================================");

    // 2. 加载静态规则 (default_port.yaml)
    // 无论是 IP 还是 Domain 目标，统一通过 add_port_service 加载
    if let Ok(conf) = data::ForwardConfig::load_default() {
        println!("🚀 Loading permanent forward rules...");
        for r in conf.forwards.into_iter() {
            // 过滤掉目前尚未实现的模式，仅处理 Direct (TCP)
            if r.mode == data::ForwardMode::Direct {
                let res = port_service::add_port_service(r.listen_port, r.target, state.clone()).await;
                println!("   {}", res.trim());
            }
        }
    }

    // 3. 启动管理服务 (Web + 静态文件)
    web::HttpServer::new(move || {
        let state = state.clone();
        async move {
            web::App::new()
                .state(state)
                // 日志中间件：显示请求、状态码和耗时
                .middleware(web::middleware::Logger::new("%r | %s | %Dms"))
                .middleware(
                    Cors::new()
                        .allowed_methods(vec!["GET", "POST", "DELETE", "OPTIONS"])
                        .allowed_headers(vec![
                            ntex::http::header::AUTHORIZATION, 
                            ntex::http::header::ACCEPT,
                            ntex::http::header::CONTENT_TYPE
                        ])
                        .max_age(3600)
                        .finish()
                )
                // 注册路由组
                .configure(web_api::config_router)
                .configure(tools::config_router)
                // 静态前端资源挂载 (Vite build 后的内容)
                .service(
                    ntex_files::Files::new("/", "./dist")
                        .index_file("index.html")
                        .show_files_listing()
                )
        }
    })
    .bind((ADMIN_BIND.0, ADMIN_BIND.1))?
    .run()
    .await
}

/*
### `main.rs` 检查清单与调整点

| 检查项 | 状态 | 说明 |
| :--- | :--- | :--- |
| **动态规则初始化** | **已删除** | `data::DynConfig` 已废弃，动态劫持现在完全通过 API 在运行时注入或由设备上报。 |
| **状态一致性** | **已对齐** | `device_map` 的初始化逻辑现在能正确配合 `port_service` 的 `(String, data::SystemInfo)` 元组结构。 |
| **日志与中间件** | **优化** | 更新了 `Logger` 格式，移除了不必要的 CORS 限制，方便本地开发调试。 |
| **静态文件路由** | **确认** | `./dist` 目录挂载正常，配合 `index_file` 可实现 SPA 应用的直接访问。 |

---

### 运行建议
1. **开发阶段**：确保 `./dist` 文件夹存在，或者在没有前端资源时注释掉 `ntex_files` 部分。
2. **生产环境**：`env_logger` 的级别可以根据需要调整为 `warn` 以减少控制台输出。
3. **架构闭环**：现在系统启动后会加载静态配置，如果静态配置中包含域名（如 `node-a.atlas:80`），它会保持挂起状态直到有节点上报该域名的 IP，实现了“配置先行，连接后动”的逻辑。
*/