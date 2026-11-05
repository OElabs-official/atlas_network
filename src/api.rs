//! HTTP 接口层。
//!
//! 路由清单：
//! | 路由       | 方法 | 响应 |
//! |------------|------|------|
//! | `/`        | GET  | 身份识别 JSON：程序名 + 版本 + 识别串 |
//! | `/devices` | GET  | 局域网探测发现的对端身份识别列表 |

use ntex::web;
use serde::Serialize;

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

pub fn config_router(cfg: &mut web::ServiceConfig<AppState>) {
    cfg.route("/", web::get().to_with_state(index));
    cfg.route("/devices", web::get().to_with_state(devices));
}
