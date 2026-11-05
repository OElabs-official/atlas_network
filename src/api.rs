//! HTTP 接口层。
//!
//! 路由清单：
//! | 路由             | 方法 | 响应 |
//! |------------------|------|------|
//! | `/`              | GET  | 身份识别 JSON：程序名 + 版本 + 识别串 |
//! | `/devices`       | GET  | 局域网探测发现的对端身份识别列表 |
//! | `/forward`       | GET  | 转发规则登记快照（逐端口 ok/error） |
//! | `/forward/add`   | POST | `{"spec":"<DSL>"}` → 200 RuleState（部分成功含 ports[].error）/ 400 `{"error":..}` |
//! | `/forward/remove`| POST | `{"id":N}` → 200 被删快照 / 404 `{"error":..}` |

use ntex::web;
use serde::{Deserialize, Serialize};

use crate::operator::discovery;
use crate::prelude::{self, AppState};

/// AppState 作为应用状态注入（ntex 4: App<St> 泛型参数）
impl web::State for AppState {
    type Error = web::DefaultError;
}

/// 身份识别响应体
#[derive(Serialize)]
struct Welcome<'a> {
    program: &'static str,
    version: &'static str,
    identity: &'a str,
}

/// POST /forward/add 请求体
#[derive(Deserialize)]
struct SpecReq {
    spec: String,
}

/// POST /forward/remove 请求体
#[derive(Deserialize)]
struct IdReq {
    id: u32,
}

/// 错误响应体：`{"error":"..."}`
#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

/// GET / — 本机名片：其它设备据此识别“这是谁、什么版本”
async fn index(state: &AppState, _request_state: ()) -> web::HttpResponse {
    web::HttpResponse::Ok().json(&Welcome {
        program: prelude::PROGRAM,
        version: prelude::VERSION,
        identity: &state.identity.identity,
    })
}

/// GET /devices — 局域网内同样运行 atlas_network 的设备列表
async fn devices(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let peers = discovery::list_live_peers(&state.peers).await;
    web::HttpResponse::Ok().json(&peers)
}

/// GET /forward — 转发规则登记快照（互斥锁仅覆盖取快照，不跨响应持有）
async fn forward_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let snapshot = { state.forwards.lock().await.view() };
    web::HttpResponse::Ok().json(&snapshot)
}

/// POST /forward/add — 成功/部分成功 200（失败端口带 ports[].error），拒绝 400
async fn forward_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<SpecReq>,
) -> web::HttpResponse {
    let result = {
        let mut fw = state.forwards.lock().await;
        fw.add(&body.spec).await
    };
    match result {
        Ok(rule) => web::HttpResponse::Ok().json(&rule),
        Err(msg) => web::HttpResponse::BadRequest().json(&ErrorBody { error: msg }),
    }
}

/// POST /forward/remove — 成功 200 被删快照，未知 id 404
async fn forward_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<IdReq>,
) -> web::HttpResponse {
    let result = {
        let mut fw = state.forwards.lock().await;
        fw.remove(body.id).await
    };
    match result {
        Ok(rule) => web::HttpResponse::Ok().json(&rule),
        Err(msg) => web::HttpResponse::NotFound().json(&ErrorBody { error: msg }),
    }
}

pub fn config_router(cfg: &mut web::ServiceConfig<AppState>) {
    cfg.route("/", web::get().to_with_state(index));
    cfg.route("/devices", web::get().to_with_state(devices));
    cfg.route("/forward", web::get().to_with_state(forward_list));
    cfg.route("/forward/add", web::post().to_with_state(forward_add));
    cfg.route("/forward/remove", web::post().to_with_state(forward_remove));
}
