use ntex::web;
use std::sync::Arc;
use tokio::time::{timeout, Duration};
use crate::{data, port_service::{self, AppState}};

// --- Constants ---
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

// --- Handlers ---

/// 默认路由：返回本机公开服务描述
pub async fn handle_index() -> impl web::Responder {
    //match data::DeviceConfig::load_from_file(data::DEFAULT_DEVICE_PATH) {
    match data::DeviceConfig::load_default() {
        Ok(config) => web::HttpResponse::Ok().json(&config),
        Err(e) => web::HttpResponse::InternalServerError()
            .body(format!(r#"{{"error": "Load failed: {}"}}"#, e)),
    }
}

/// 查看所有活动规则
pub async fn handle_view(state: web::types::State<Arc<AppState>>) -> impl web::Responder {
    let json = port_service::view_rules(state.get_ref().clone()).await;
    web::HttpResponse::Ok().content_type("application/json").body(json)
}

/// 动态添加静态转发规则
pub async fn handle_add(
    path: web::types::Path<(u16, String, u16)>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let (p, ip, tp) = path.into_inner();
    let res = port_service::add_port_service(p, format!("{}:{}", ip, tp), state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(res)
}

/// 删除转发规则
pub async fn handle_delete(
    path: web::types::Path<u16>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let res = port_service::delete_port_service(path.into_inner(), state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(res)
}

/// 更新动态设备映射表
pub async fn handle_update_dyn(
    path: web::types::Path<String>,
    json: web::types::Json<data::DeviceConfig>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let ip = path.into_inner();
    let node = json.node_name.clone();

    let res = timeout(LOCK_TIMEOUT, async {
        let mut map = state.device_map.write().await;
        map.insert(node.clone(), data::DeviceInfo { ip, services: json.services.clone() });
    }).await;

    match res {
        Ok(_) => web::HttpResponse::Ok().body(format!("Updated node '{}'\n", node)),
        Err(_) => web::HttpResponse::InternalServerError().body("Update timeout: Lock contention\n"),
    }
}

/// 路由注册配置
pub fn config_router(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api")
            .route("/index", web::get().to(handle_index)) // 原 / 变为 /api/index
            .route("/list", web::get().to(handle_view))
            .route("/add/{port}/{ip}/{t_port}", web::get().to(handle_add))
            .route("/delete/{port}", web::get().to(handle_delete))
            .route("/update_dynport/{ip}", web::post().to(handle_update_dyn))
    );
}
/*
这份 `web_api.rs` 定义了 Atlas-Network 控制器的外部交互接口，主要负责管理端口转发规则的生命周期以及节点信息的动态同步。

以下是该模块的功能总结大纲：

### Web API 接口清单
**定义路径在/api**
| 路由路径 | 方法 | 输入参数 | 响应类型 | 作用描述 |
| :--- | :--- | :--- | :--- | :--- |
| `/index` | `GET` | 无 | `JSON (DeviceConfig)` | **本机服务清单**：读取并返回 `devices_port.yaml` 中配置的本机服务描述。 |
| `/list` | `GET` | 无 | `JSON (Vec<ForwardRule>)` | **运行状态查看**：列出当前所有已激活的（包括静态和动态）转发规则。 |
| `/add/{port}/{ip}/{tp}` | `GET` | `port`: 监听端口<br>`ip`: 目标IP<br>`tp`: 目标端口 | `Text` | **即时规则添加**：动态创建一个静态 TCP 转发任务。 |
| `/delete/{port}` | `GET` | `port`: 监听端口 | `Text` | **规则移除**：停止指定端口的转发循环并释放系统资源。 |
| `/update_dynport/{ip}` | `POST` | `path`: 外部IP<br>`body`: `JSON (DeviceConfig)` | `Text` | **动态节点注册**：接收远程节点的存活上报，更新其最新的 IP 和服务映射表。 |

---

### 核心设计逻辑概括

* **配置与运行分离**：该模块不直接操作底层 TCP，而是通过 `port_service` 提供的原子化函数（如 `add_port_service`）来间接控制任务，保持了 Web 逻辑的纯粹性。
* **高可用保障 (Lock Contention Handling)**：在 `handle_update_dyn` 中引入了 `timeout` 机制。这确保了当多个节点并发上报或系统负载过高导致 `RwLock` 锁定失败时，API 不会永久挂起，而是返回 500 错误以供重试。
* **路由解耦 (Router Config)**：通过 `config_router` 函数实现插件化路由注册，方便在 `main.rs` 中一键挂载，同时也为未来可能增加的 `/v2` 或 `/tools` 命名空间预留了扩展空间。
* **动态感知**：作为 Atlas-Network 的“神经中枢”，它是实现跨设备（如 Termux 到 ArchLinux ARM）服务发现的核心入口。

*/

