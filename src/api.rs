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
    // 对称跨表预检（N1）：先读 Proxies 占用快照即释锁，再动 Forwards
    if let Some(px) = &state.proxies {
        let expanded = crate::port_forwards::spec::expand(&body.spec);
        if let Ok(maps) = &expanded {
            let taken: Vec<u16> = { px.lock().await.occupied_ports() };
            if let Some(m) = maps.iter().find(|m| taken.contains(&m.listen)) {
                return web::HttpResponse::BadRequest().json(&ErrorBody {
                    error: format!("监听端口 {} 已被反向代理占用", m.listen),
                });
            }
        }
    }
    let result = {
        let mut fw = state.forwards.lock().await;
        fw.add(&body.spec).await
    };
    refresh_proxy_peer(state).await;
    match result {
        Ok(rule) => web::HttpResponse::Ok().json(&rule),
        Err(msg) => web::HttpResponse::BadRequest().json(&ErrorBody { error: msg }),
    }
}

/// Forwards 变更后刷新 Proxies 对端占用槽（双向对账，N1 快照即释锁）。
async fn refresh_proxy_peer(state: &AppState) {
    if let Some(px) = &state.proxies {
        let ports: Vec<u16> = state
            .forwards
            .lock()
            .await
            .occupied()
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        let slot = px.lock().await.peer_slot();
        *slot.write().await = ports;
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
    refresh_proxy_peer(state).await;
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
    cfg.route("/proxy", web::get().to_with_state(proxy_list));
    cfg.route("/proxy/add", web::post().to_with_state(proxy_add));
    cfg.route("/proxy/remove", web::post().to_with_state(proxy_remove));
    cfg.route("/proxy/domains", web::get().to_with_state(domain_list));
    cfg.route("/proxy/domain/add", web::post().to_with_state(domain_add));
    cfg.route("/proxy/domain/remove", web::post().to_with_state(domain_remove));
    // ── openai /v1 中继面（T3）：平铺追加；ntex 按注册顺序匹配（无静态优先），
    // catch-all 必须最后注册。T4 的 GET /v1/models 与控制面路由插在两条注册之间
    //（精确路径必须在 catch-all `/v1/{_tail:.*}` 之上，防吞）。
    crate::openai_proxy::relay::config_relay_routes(cfg);
    // ── openai 控制面六端点 + GET /v1/models（T4）：全部精确路径，必须注册在
    // catch-all `/v1/{_tail}*` 之上（ntex 同特异度按注册顺序裁决，防吞）。──
    cfg.route("/openai", web::get().to_with_state(openai_view));
    cfg.route("/openai/endpoint/add", web::post().to_with_state(openai_endpoint_add));
    cfg.route(
        "/openai/endpoint/remove",
        web::post().to_with_state(openai_endpoint_remove),
    );
    cfg.route("/openai/route/add", web::post().to_with_state(openai_route_add));
    cfg.route("/openai/route/remove", web::post().to_with_state(openai_route_remove));
    cfg.route("/openai/metrics", web::get().to_with_state(openai_metrics));
    cfg.route("/v1/models", web::get().to_with_state(openai_models));
    crate::openai_proxy::relay::config_unknown_tail(cfg);
}

// ───────────────────────────── openai 控制面（T4）─────────────────────────────

/// POST /openai/endpoint/add 请求体（modelnames 缺省空数组）。
#[derive(Deserialize)]
struct OaiEndpointAddReq {
    url: String,
    apikey: String,
    #[serde(default)]
    modelnames: Vec<String>,
}

/// POST /openai/endpoint/remove 请求体
#[derive(Deserialize)]
struct OaiEndpointRemoveReq {
    id: u32,
}

/// POST /openai/route/add 请求体
#[derive(Deserialize)]
struct OaiRouteAddReq {
    name: String,
    endpoint: u32,
    model: String,
}

/// POST /openai/route/remove 请求体
#[derive(Deserialize)]
struct OaiRouteRemoveReq {
    name: String,
}

/// OpenAI 形错误壳（与 relay.rs 私有 `shell` 同款自建小助手，控制面专用）。
fn oai_shell(
    status: ntex::http::StatusCode,
    message: String,
    kind: &str,
    code: &str,
) -> web::HttpResponse {
    web::HttpResponse::builder(status).json(&serde_json::json!({
        "error": { "message": message, "type": kind, "code": code }
    }))
}

/// store 中文错误 → 壳映射：文案含「不存在」→ 404，其余（校验/引用类）→ 400。
fn oai_err(msg: String) -> web::HttpResponse {
    if msg.contains("不存在") {
        oai_shell(
            ntex::http::StatusCode::NOT_FOUND,
            msg,
            "invalid_request_error",
            "not_found",
        )
    } else {
        oai_shell(
            ntex::http::StatusCode::BAD_REQUEST,
            msg,
            "invalid_request_error",
            "invalid_request",
        )
    }
}

/// 脱敏配置视图 200；openai=None 降级态回同形空视图（镜像 proxies let-else 先例）。
async fn openai_view_json(state: &AppState) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return web::HttpResponse::Ok()
            .json(&serde_json::json!({ "endpoints": [], "routes": {} }));
    };
    // 快照-克隆-放锁：view() 在锁内克隆即弃 guard，响应序列化锁外。
    let view = { store.read().await.view() };
    web::HttpResponse::Ok().json(&view)
}

/// GET /openai — 脱敏配置视图（apikey 恒掩码，全 key 永不出面）。
async fn openai_view(state: &AppState, _request_state: ()) -> web::HttpResponse {
    openai_view_json(state).await
}

/// POST /openai/endpoint/add — 成功 200 脱敏快照；校验失败 400 中文壳；
/// 配置面降级 503 中文壳（同 relay 降级语义）。
async fn openai_endpoint_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<OaiEndpointAddReq>,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_shell(
            ntex::http::StatusCode::SERVICE_UNAVAILABLE,
            "AI 代理面不可用（503）".into(),
            "api_error",
            "proxy_unavailable",
        );
    };
    let result = {
        store
            .write()
            .await
            .endpoint_add(&body.url, &body.apikey, body.modelnames.clone())
    };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST /openai/endpoint/remove — 成功 200 脱敏快照；被引用 400（含路由名）、
/// 不存在 404，均中文壳。
async fn openai_endpoint_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<OaiEndpointRemoveReq>,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_shell(
            ntex::http::StatusCode::SERVICE_UNAVAILABLE,
            "AI 代理面不可用（503）".into(),
            "api_error",
            "proxy_unavailable",
        );
    };
    let result = { store.write().await.endpoint_remove(body.id) };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST /openai/route/add — 成功 200 脱敏快照；重名/空模型 400、未知端点 404，中文壳。
async fn openai_route_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<OaiRouteAddReq>,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_shell(
            ntex::http::StatusCode::SERVICE_UNAVAILABLE,
            "AI 代理面不可用（503）".into(),
            "api_error",
            "proxy_unavailable",
        );
    };
    let result = {
        store
            .write()
            .await
            .route_add(&body.name, body.endpoint, &body.model)
    };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST /openai/route/remove — 成功 200 脱敏快照；不存在 404 中文壳。
async fn openai_route_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<OaiRouteRemoveReq>,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_shell(
            ntex::http::StatusCode::SERVICE_UNAVAILABLE,
            "AI 代理面不可用（503）".into(),
            "api_error",
            "proxy_unavailable",
        );
    };
    if !{ store.write().await.route_remove(&body.name) } {
        return oai_err(format!("路由 {} 不存在", body.name));
    }
    openai_view_json(state).await
}

/// GET /openai/metrics — `Metrics::snapshot()` 原样 JSON（{totals, window, slots}）；
/// 计量域恒在（Arc 装配），配置 None 也 200。
async fn openai_metrics(state: &AppState, _request_state: ()) -> web::HttpResponse {
    web::HttpResponse::Ok().json(&state.openai_metrics.snapshot())
}

/// GET /v1/models — routes 键合成 OpenAI models 列表（不转发上游）；
/// 空表/降级 = 空 data 200。注册位必须在 catch-all 之上（防吞）。
async fn openai_models(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let names: Vec<String> = match &state.openai {
        Some(store) => store.read().await.view().routes.into_keys().collect(),
        None => Vec::new(),
    };
    let data: Vec<serde_json::Value> = names
        .into_iter()
        .map(|id| {
            serde_json::json!({
                "id": id,
                "object": "model",
                "created": 0,
                "owned_by": "atlas_network",
            })
        })
        .collect();
    web::HttpResponse::Ok().json(&serde_json::json!({ "object": "list", "data": data }))
}

// ────────────────────────────── T4 反代六端点 ──────────────────────────────

/// POST /proxy/domain/add 请求体
#[derive(Deserialize)]
struct DomainReq {
    domain: String,
}

/// 反代规则视图端口条目（镜像 /forward ports 形：listen/ok/error）。
#[derive(Serialize)]
struct ProxyPort {
    listen: u16,
    ok: bool,
    error: String,
}

/// GET /proxy 单规则形（id/spec/target/ports，镜像 RuleState 惯例）。
#[derive(Serialize)]
struct ProxyView {
    id: u32,
    spec: String,
    target: String,
    enabled: bool,
    ports: Vec<ProxyPort>,
}

fn proxy_views(rules: Vec<crate::http_proxy::ProxyRule>, serving: &[u16]) -> Vec<ProxyView> {
    rules
        .into_iter()
        .map(|r| {
            let outer = r.outer_port;
            let (ok, error) = if outer == 0 {
                (false, "spec 解析失败".to_string())
            } else if !r.enabled {
                (false, "已禁用".to_string())
            } else if serving.contains(&outer) {
                (true, String::new())
            } else {
                (false, "监听未启动".to_string())
            };
            ProxyView {
                id: r.id,
                spec: r.spec,
                target: format!("{}:{}", r.src_addr, r.inner_port),
                enabled: r.enabled,
                ports: vec![ProxyPort { listen: outer, ok, error }],
            }
        })
        .collect()
}

/// GET /proxy — 反代规则登记快照（锁仅覆盖取快照）
async fn proxy_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let Some(px) = &state.proxies else {
        return web::HttpResponse::Ok().json(&Vec::<ProxyView>::new());
    };
    let snapshot = { px.lock().await.view() };
    let serving: Vec<u16> = state
        .proxy_spawner
        .as_ref()
        .map_or(Vec::new(), |sp| sp.serving());
    web::HttpResponse::Ok().json(&proxy_views(snapshot, &serving))
}

/// POST /proxy/add — 跨表预检（N1：先读 Forwards 占用快照即释锁，再动 Proxies）；
/// 成功 200 规则形，拒绝 400 中文。
async fn proxy_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<SpecReq>,
) -> web::HttpResponse {
    let Some(px) = &state.proxies else {
        return web::HttpResponse::BadRequest()
            .json(&ErrorBody { error: "证书面不可用，反代已降级".to_string() });
    };
    let expanded = match crate::http_proxy::spec::expand(&body.spec) {
        Ok(v) => v,
        Err(e) => return web::HttpResponse::BadRequest().json(&ErrorBody { error: e }),
    };
    let taken: Vec<u16> = {
        state
            .forwards
            .lock()
            .await
            .occupied()
            .into_iter()
            .map(|(_, p)| p)
            .collect()
    };
    if taken.contains(&expanded.3) {
        return web::HttpResponse::BadRequest().json(&ErrorBody {
            error: format!("监听端口 {} 已被端口转发占用", expanded.3),
        });
    }
    let result = { px.lock().await.add(&body.spec).await };
    match result {
        Ok(rule) => {
            let serving: Vec<u16> = state
                .proxy_spawner
                .as_ref()
                .map_or(Vec::new(), |sp| sp.serving());
            web::HttpResponse::Ok().json(&proxy_views(vec![rule], &serving).remove(0))
        }
        Err(msg) => web::HttpResponse::BadRequest().json(&ErrorBody { error: msg }),
    }
}

/// POST /proxy/remove — 200 被删快照（graceful 停后端口即刻释放）；未知 id 404
async fn proxy_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<IdReq>,
) -> web::HttpResponse {
    let Some(px) = &state.proxies else {
        return web::HttpResponse::NotFound()
            .json(&ErrorBody { error: "证书面不可用，反代已降级".to_string() });
    };
    let result = { px.lock().await.remove(body.id).await };
    let rule = match result {
        Ok(r) => r,
        Err(msg) => return web::HttpResponse::NotFound().json(&ErrorBody { error: msg }),
    };
    if let Some(sp) = &state.proxy_spawner
        && sp.serving().contains(&rule.outer_port)
    {
        let _ = sp.stop(rule.outer_port).await;
    }
    let serving: Vec<u16> = state
        .proxy_spawner
        .as_ref()
        .map_or(Vec::new(), |sp| sp.serving());
    web::HttpResponse::Ok().json(&proxy_views(vec![rule], &serving).remove(0))
}

/// GET /proxy/domains — 域名列表（去重/小写/排序）
async fn domain_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let list = state.domains.list().await;
    web::HttpResponse::Ok().json(&list)
}

/// POST /proxy/domain/add — 200 入库域名；校验/冲突/签发失败 400 中文
async fn domain_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<DomainReq>,
) -> web::HttpResponse {
    match state.domains.add(&body.domain).await {
        Ok(()) => web::HttpResponse::Ok().json(&body.domain.trim().to_lowercase()),
        Err(e) => web::HttpResponse::BadRequest().json(&ErrorBody { error: e }),
    }
}

/// POST /proxy/domain/remove — 200 被删域名；不存在 404
async fn domain_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<DomainReq>,
) -> web::HttpResponse {
    match state.domains.remove(&body.domain).await {
        Ok(()) => web::HttpResponse::Ok().json(&body.domain.trim().to_lowercase()),
        Err(e) => web::HttpResponse::NotFound().json(&ErrorBody { error: e }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_proxy::domain::DomainStore;
    use crate::http_proxy::{proxy, tls, Proxies};
    use crate::port_forwards::Forwards;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    fn tmp(tag: &str) -> PathBuf {
        let dir = prelude::project_dir().join(format!("selftest_t4_{tag}"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("selftest 目录");
        dir
    }

    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("http_proxy")
            .join("fixtures")
    }

    /// 真服务面装配（openai 字段参数化）：裸 HTTP 环回，锁/路由/跨表预检全部走生产路径。
    /// `with_openai` = true 注入 Some(store)（绑定 selftest 目录下 openai.json）。
    async fn serve_oai(
        tag: &str,
        port: u16,
        with_openai: bool,
    ) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        let dir = tmp(tag);
        let px = Proxies::new_with_path(dir.join("proxy.json"));
        let spawner = proxy::TlsSpawner::new(tls::CertTable::load(&fixtures()).expect("fixture 表"));
        let mut px = px;
        px.set_spawner(proxy::into_spawner(&spawner));
        px.set_peer(std::sync::Arc::new(tokio::sync::RwLock::new(Vec::new())));
        let domains = DomainStore::new(
            dir.join("certs"),
            dir.join("ssldomain.json"),
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
        );
        let openai = with_openai.then(|| {
            std::sync::Arc::new(tokio::sync::RwLock::new(
                crate::openai_proxy::OpenaiStore::new_with_path(dir.join("openai.json")),
            ))
        });
        let st = prelude::AppState {
            identity: prelude::Identity { identity: "t4-test".to_string() },
            peers: std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            forwards: std::sync::Arc::new(tokio::sync::Mutex::new(Forwards::new_with_path(
                dir.join("port.json"),
            ))),
            proxies: Some(std::sync::Arc::new(tokio::sync::Mutex::new(px))),
            domains: std::sync::Arc::new(domains),
            proxy_spawner: Some(spawner),
            openai,
            openai_metrics: std::sync::Arc::new(crate::openai_proxy::metrics::Metrics::default()),
        };
        let svc = st.clone();
        let handle = web::HttpServer::new(async move |_| {
            web::App::<prelude::AppState>::new()
                .configure(config_router)
                .build_with::<()>(svc.clone())
        })
        .workers(1)
        .disable_signals()
        .bind(("127.0.0.1", port), ntex::SharedCfg::default())
        .expect("api 环回绑定")
        .run();
        // 就绪轮询：connect + 一次真实 GET 200 才算服务就绪（首连可能撞 backpressure）
        loop {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                if http(port, "GET", "/proxy", None).0 == 200 {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        (st, dir, handle)
    }

    /// 既有测试入口：openai 降级态（None = 控制面空形 200）。
    async fn serve(tag: &str, port: u16) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        serve_oai(tag, port, false).await
    }

    fn http(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("连接 api");
        s.set_read_timeout(Some(std::time::Duration::from_millis(2000)))
            .expect("超时");
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"),
        };
        s.write_all(req.as_bytes()).expect("发送");
        // 增量读至 EOF 或 2s 静默（ntex 可能 keep-alive 挂连接）
        let mut raw = String::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => raw.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }
        }
        let head = raw.split("\r\n\r\n").next().unwrap_or_default();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        (status, raw)
    }

    #[ntex::test]
    async fn 路由_空表GET与非法spec400与域名端点() {
        let (_st, dir, handle) = serve("routes", 18720).await;
        const P: u16 = 18720;
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.ends_with("[]"), "{body}");
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"garbage"}"#));
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("规则须为三段"), "{body}");
        let (code, body) = http(P, "GET", "/proxy/domains", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.ends_with("[]"), "{body}");
        let (code, body) = http(P, "POST", "/proxy/domain/add", Some(r#"{"domain":"na s"}"#));
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("域名"), "{body}");
        let (code, _) = http(P, "GET", "/nope", None);
        assert_eq!(code, 404, "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_add可见remove404生命周期() {
        let (_st, dir, handle) = serve("lifecycle", 18723).await;
        const P: u16 = 18723;
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18721"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"listen\":18721") && body.contains("\"ok\":true"), "{body}");
        assert!(body.contains("\"target\":\"1.2.3.4:80\""), "{body}");
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("18721"), "{body}");
        let (code, _) = http(P, "POST", "/proxy/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(P, "POST", "/proxy/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("不存在"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_跨表双向冲突中文() {
        let (_st, dir, handle) = serve("conflict", 18724).await;
        const P: u16 = 18724;
        // 转发先占 19443 → 反代 add 同口 400 中文
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[19443] => localhost,[19999]"}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:19443"}"#),
        );
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("已被端口转发占用"), "{body}");
        // 反代先占 18722 → 转发 add 同口 400 中文（对称方向）
        let (code, _) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18722"}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18722] => localhost,[19999]"}"#),
        );
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("已被反向代理占用"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_低端口443_400含推荐8443() {
        let (_st, dir, handle) = serve("lowport", 18726).await;
        const P: u16 = 18726;
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:443"}"#));
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("推荐8443"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_forward面回归不变() {
        let (_st, dir, handle) = serve("fwdreg", 18727).await;
        const P: u16 = 18727;
        let (code, body) = http(P, "GET", "/forward", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.ends_with("[]"), "{body}");
        let (code, body) = http(P, "POST", "/forward/add", Some(r#"{"spec":"garbage"}"#));
        assert_eq!(code, 400, "{body}");
        let (code, body) = http(P, "POST", "/forward/remove", Some(r#"{"id":99}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("不存在"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_域名增删往返404() {
        let (_st, dir, handle) = serve("dom", 18725).await;
        const P: u16 = 18725;
        let (code, body) = http(P, "POST", "/proxy/domain/add", Some(r#"{"domain":"NAS.lan"}"#));
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("nas.lan"), "{body}");
        let (code, body) = http(P, "GET", "/proxy/domains", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("nas.lan"), "{body}");
        // 重复入库 → 400 中文
        let (code, body) = http(P, "POST", "/proxy/domain/add", Some(r#"{"domain":"nas.lan"}"#));
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("已存在"), "{body}");
        let (code, _) = http(P, "POST", "/proxy/domain/remove", Some(r#"{"domain":"nas.lan"}"#));
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(P, "POST", "/proxy/domain/remove", Some(r#"{"domain":"nas.lan"}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("不存在"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    // ─────────────────────────── openai 控制面（T4）───────────────────────────

    /// 23 字符哨兵 key：掩码形 `sk-abc…7890`，明文与掩码前缀同源便于「不含明文」断言。
    const OAI_KEY: &str = "sk-abcdefghij1234567890";

    #[ntex::test]
    async fn openai_空表三面皆200空形() {
        let (_st, dir, handle) = serve_oai("oai_empty", 18770, true).await;
        const P: u16 = 18770;
        let (code, body) = http(P, "GET", "/openai", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains(r#""endpoints":[]"#) && body.contains(r#""routes":{}"#),
            "空表视图: {body}"
        );
        let (code, body) = http(P, "GET", "/openai/metrics", None);
        assert_eq!(code, 200, "空配置 metrics 也 200: {body}");
        for k in ["\"totals\"", "\"window\"", "\"slots\"", "\"estimated_count\""] {
            assert!(body.contains(k), "metrics 快照须含 {k}: {body}");
        }
        let (code, body) = http(P, "GET", "/v1/models", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains(r#""object":"list""#) && body.contains(r#""data":[]"#),
            "空表 models 空数组: {body}"
        );
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_端点新增回显掩码不含明文() {
        let (_st, dir, handle) = serve_oai("oai_add", 18771, true).await;
        const P: u16 = 18771;
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(&format!(
                r#"{{"url":"https://api.example.com/v1","apikey":"{OAI_KEY}","modelnames":["a"]}}"#
            )),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("sk-abc…7890"), "回显须含掩码: {body}");
        assert!(body.contains('…'), "掩码须含「…」: {body}");
        assert!(!body.contains(OAI_KEY), "明文 key 永不出 POST 回显: {body}");
        assert!(body.contains(r#""modelnames":["a"]"#), "{body}");
        let (code, body) = http(P, "GET", "/openai", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("sk-abc…7890") && !body.contains(OAI_KEY),
            "GET 面同样恒脱敏: {body}"
        );
        // 存储侧保留全 key（脱敏只属 HTTP 面）。
        let raw = std::fs::read_to_string(dir.join("openai.json")).expect("add 即落盘");
        assert!(raw.contains(OAI_KEY), "openai.json 存全 key: {raw}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_端点被引用拒删含路由名与引用清理后往返() {
        let (_st, dir, handle) = serve_oai("oai_ref", 18772, true).await;
        const P: u16 = 18772;
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(&format!(r#"{{"url":"https://api.x/v1","apikey":"{OAI_KEY}"}}"#)),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"gpt-pro","endpoint":1,"model":"real-a"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""gpt-pro""#), "route/add 回快照: {body}");
        let (code, body) = http(P, "POST", "/openai/endpoint/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 400, "被引用端点拒删 400: {body}");
        assert!(
            body.contains("gpt-pro") && body.contains("引用"),
            "中文壳须含引用路由名: {body}"
        );
        let (code, body) = http(P, "POST", "/openai/route/remove", Some(r#"{"name":"gpt-pro"}"#));
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""routes":{}"#), "移除后快照 routes 空: {body}");
        let (code, body) = http(P, "POST", "/openai/endpoint/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 200, "清引用后可删: {body}");
        let (code, body) = http(P, "POST", "/openai/endpoint/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 404, "重复删除 404: {body}");
        assert!(
            body.contains("不存在")
                && body.contains(r#""error""#)
                && body.contains(r#""type""#)
                && body.contains(r#""code""#),
            "OpenAI 壳形中文: {body}"
        );
        let (code, body) = http(P, "POST", "/openai/route/remove", Some(r#"{"name":"nope"}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("nope"), "404 壳含路由名: {body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_路由重名与未知端点与空模型各拒一式() {
        let (_st, dir, handle) = serve_oai("oai_route", 18773, true).await;
        const P: u16 = 18773;
        http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"https://api.x/v1","apikey":"kkkkkkkkkk"}"#),
        );
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"dup","endpoint":1,"model":"m"}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"dup","endpoint":1,"model":"m2"}"#),
        );
        assert_eq!(code, 400, "重名 400: {body}");
        assert!(body.contains("dup") && body.contains("已存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"x","endpoint":99,"model":"m"}"#),
        );
        assert_eq!(code, 404, "未知端点 404: {body}");
        assert!(body.contains("端点 99 不存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"y","endpoint":1,"model":"  "}"#),
        );
        assert_eq!(code, 400, "空模型 400: {body}");
        assert!(body.contains("模型"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_v1models全量表不被catch_all吞() {
        // 注册次序守卫直接证明：catch-all 在表（全量 config_router）下，
        // GET /v1/models 仍命中精确路由得 200 合成 JSON，而非 404 壳。
        let (_st, dir, handle) = serve_oai("oai_models", 18774, true).await;
        const P: u16 = 18774;
        http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"https://api.x/v1","apikey":"kkkkkkkkkk"}"#),
        );
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"gpt-5o","endpoint":1,"model":"real"}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(P, "GET", "/v1/models", None);
        assert_eq!(code, 200, "/v1/models 被 catch-all 吞则 404: {body}");
        assert!(
            body.contains(r#""id":"gpt-5o""#) && body.contains(r#""owned_by":"atlas_network""#),
            "合成须含路由名: {body}"
        );
        assert!(!body.contains("未知路径"), "须为合成 JSON 非 catch-all 壳: {body}");
        // catch-all 恒末位仍在服务：深路径未命中同落 404 壳。
        let (code, body) = http(P, "POST", "/v1/foo/bar", Some("{}"));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("未知路径"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_降级态三面200空形写面503() {
        let (_st, dir, handle) = serve("oai_none", 18775).await; // openai = None
        const P: u16 = 18775;
        let (code, body) = http(P, "GET", "/openai", None);
        assert_eq!(code, 200, "降级视图也 200: {body}");
        assert!(body.contains(r#""endpoints":[]"#), "{body}");
        let (code, body) = http(P, "GET", "/openai/metrics", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""reqs":0"#), "空指标: {body}");
        let (code, body) = http(P, "GET", "/v1/models", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""data":[]"#), "降级 models 空数组: {body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"http://a/","apikey":"k"}"#),
        );
        assert_eq!(code, 503, "写面降级 503: {body}");
        assert!(body.contains("AI 代理面不可用"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_控制面apikey含换行拒存400中文壳() {
        // F2 V-1 控制面闭环：JSON 转义 \n 解出真实 LF（0x0A，HTTP 头值必拒字节）→
        // store 拒存 → oai_err 分流落 400（文案含「非法」不含「不存在」）非 404。
        let (_st, dir, handle) = serve_oai("oai_ctrl_char", 18776, true).await;
        const P: u16 = 18776;
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"http://x/","apikey":"a\nb"}"#),
        );
        assert_eq!(code, 400, "含 LF 的 apikey 须 400（不得走 404 分流）: {body}");
        assert!(body.contains("非法") && body.contains("apikey"), "中文壳点名 apikey: {body}");
        assert!(
            body.contains(r#""error""#) && body.contains(r#""type""#) && body.contains(r#""code""#),
            "OpenAI 壳形: {body}"
        );
        assert!(!body.contains("不存在"), "本错误不得落 404 分流: {body}");
        let (code, body) = http(P, "GET", "/openai", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""endpoints":[]"#), "拒存后表仍空: {body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }
}
