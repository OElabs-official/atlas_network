use ntex::web;
use std::sync::Arc;
use crate::{data, port_service::{self, AppState}};

// --- Handlers ---

/// 获取本机公开描述 (SystemInfo)
/// 读取 system_info.yaml 并返回，通常用于其它设备手动查询
pub async fn handle_index() -> impl web::Responder {
    match data::SystemInfo::load_default() {
        Ok(config) => web::HttpResponse::Ok().json(&config),
        Err(e) => web::HttpResponse::InternalServerError()
            .body(format!(r#"{{"error": "Load failed: {}"}}"#, e)),
    }
}

/// 全景视图：返回当前所有活跃的转发端口任务及劫持 IP 映射表
pub async fn handle_view(state: web::types::State<Arc<AppState>>) -> impl web::Responder {
    let json = port_service::view_rules(state.get_ref().clone()).await;
    web::HttpResponse::Ok().content_type("application/json").body(json)
}

/// 添加转发规则
/// 统一处理静态 IP (如 1.2.3.4) 或 动态虚拟域名 (如 node-b.atlas)
pub async fn handle_add(
    path: web::types::Path<(u16, String, u16)>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let (listen_port, host, target_port) = path.into_inner();
    let target = format!("{}:{}", host, target_port);
    let res = port_service::add_port_service(listen_port, target, state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(res)
}

/// 删除指定的转发规则
pub async fn handle_delete(
    path: web::types::Path<u16>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let res = port_service::delete_port_service(path.into_inner(), state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(res)
}

/// 手动配置域名劫持
/// 强制指定某个虚拟域名指向特定的物理 IP
pub async fn handle_set_dyn(
    rule: web::types::Json<data::DynForwardRule>,
    state: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let res = port_service::set_dyn_forward_rule(rule.into_inner(), state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(res)
}

// --- 路由注册配置 ---

pub fn config_router(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api")
            .route("/index", web::get().to(handle_index))
            .route("/list", web::get().to(handle_view))
            .route("/add/{port}/{host}/{t_port}", web::get().to(handle_add))
            .route("/delete/{port}", web::get().to(handle_delete))
            .route("/set_dyn", web::post().to(handle_set_dyn))
    );
}

/*
### `web_api.rs` 接口管理大纲 (作用域: /api)

| 路由路径 | 方法 | 作用描述 | 参数说明 | 示例用法 (curl) |
| :--- | :--- | :--- | :--- | :--- |
| `/index` | `GET` | **本机名片** | 无 | `curl http://localhost:1025/api/index` |
| `/list` | `GET` | **状态全景** | 无 | `curl http://localhost:1025/api/list` |
| `/add/{p}/{h}/{tp}` | `GET` | **添加转发** | `p`: 监听端口 (u16)<br>`h`: 目标主机 (String)<br>`tp`: 目标端口 (u16) | `curl http://localhost:1025/api/add/8080/node-b.atlas/80` |
| `/delete/{p}` | `GET` | **停止转发** | `p`: 监听端口 (u16) | `curl http://localhost:1025/api/delete/8080` |
| `/set_dyn` | `POST` | **域名劫持** | `JSON(DynForwardRule)` | `curl -X POST -H "Content-Type: application/json" -d '{"target_domain":"node-b.atlas", "cached_ip":"192.168.1.50"}' http://localhost:1025/api/set_dyn` |

---

### 数据结构参考

**1. DynForwardRule (JSON)**
用于 `/set_dyn` 接口：
```json
{
  "target_domain": "string", // 虚拟域名，如 "my-termux.atlas"
  "cached_ip": "string"      // 真实的物理 IP，如 "10.0.0.5"
}
*/