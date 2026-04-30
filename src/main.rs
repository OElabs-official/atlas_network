use std::{collections::HashMap, sync::Arc};
use ntex_cors::Cors;
use tokio::sync::{Mutex, RwLock};
use ntex::web;

mod data;
mod port_service;
mod web_api; // 注意：如果文件名叫 web.rs，这里用 mod web
mod tools;


// --- Constants ---
const ADMIN_BIND: (&str, u16) = ("0.0.0.0", 1025);

#[ntex::main]
async fn main() -> std::io::Result<()> {
    // 0. 初始化命令行日志格式 (一行简写模式)
    unsafe {std::env::set_var("RUST_LOG", "ntex=info");}
    env_logger::Builder::from_default_env()
        .format_timestamp(Some(env_logger::fmt::TimestampPrecision::Millis))
        .init();


    // 1. 初始化全局状态
    let state = Arc::new(port_service::AppState {
        managed_tasks: Arc::new(Mutex::new(HashMap::new())),
        device_map: Arc::new(RwLock::new(HashMap::new())),
    });

    println!("---------------------------------------");
    println!("Atlas-Network Controller Running on {:?}:{}", ADMIN_BIND.0, ADMIN_BIND.1);
    println!("---------------------------------------");

    // 2. 加载静态规则 (Step 3)
    if let Ok(conf) = data::ForwardConfig::load_default() {
        println!("🚀 Initializing static rules...");
        for r in conf.forwards.into_iter().filter(|r| r.mode == data::ForwardMode::Direct) {
            let res = port_service::add_port_service(r.listen_port, r.target, state.clone()).await;
            println!("   {}", res.trim());
        }
    }

    // 3. 加载动态规则 (Step 4)
    if let Ok(conf) = data::DynConfig::load_default() {
        println!("🌀 Initializing dynamic rules...");
        for r in conf.dyn_forwards {
            let res = port_service::add_dyn_port_service(r, state.clone()).await;
            println!("   {}", res.trim());
        }
    }

    // 4. 启动管理服务
    web::HttpServer::new(move || {
        let state = state.clone();
        async move {
            web::App::new()
                .state(state)
                // 2. 添加日志中间件，使用自定义的一行格式
                // %r: 请求行, %s: 状态码, %b: 字节数, %T: 耗时
                .middleware(web::middleware::Logger::new("%r | Status: %s | Time: %Dms"))
                .middleware(
                    Cors::new() // 使用 new() 开启构建
                    // 如果你想允许所有来源，直接不写 .allowed_origin() 
                    // 或者显式写出（注意：生产环境建议指定具体 URL）
                    // .allowed_origin("http://localhost:5173") 
                    .allowed_methods(vec!["GET", "POST", "DELETE", "OPTIONS"])
                    .allowed_headers(vec![ntex::http::header::AUTHORIZATION, ntex::http::header::ACCEPT])
                    .allowed_header(ntex::http::header::CONTENT_TYPE)
                    .max_age(3600)
                    .finish() // <--- 关键：必须调用 finish()
                )
                .configure(web_api::config_router)
                .configure(tools::config_router)
                .service(
                    ntex_files::Files::new("/", "./dist")
                    .index_file("index.html") // 默认访问 1025 返回 index.html
                    .show_files_listing()     // 可选：方便调试
            )
        }
    })
    .bind((ADMIN_BIND.0, ADMIN_BIND.1))?
    .run()
    .await
}


/*

### 重构后的优势大纲

| 模块 | 职责 | 整理点 |
| :--- | :--- | :--- |
| **`data.rs`** | 纯数据定义与磁盘 IO | 路径常量化，Serde 模型集中化。 |
| **`port_service.rs`** | 纯 TCP/异步转发逻辑 | 剥离所有 Web 依赖，专注 Tokio 任务管理。 |
| **`web.rs`** | HTTP 接口与参数解析 | 引入 `config_router` 模式，使 `main` 函数不再关心具体 URL 路径。 |
| **`main.rs`** | 应用生命周期控制 | 仅负责初始化、State 注入和启动提示。 |

### 提示：
* 我将 `web.rs` 命名为 `web_api.rs` 是为了避免与 `ntex::web` 命名空间冲突，你可以根据喜好选择。
* 使用了 `configure` 模式，这是 Web 框架（如 Ntex/Actix）中推荐的解耦方式，方便以后为不同的 API 版本（如 `/v1`, `/v2`）进行分组。
 */