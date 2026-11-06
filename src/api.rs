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
    crate::openai_proxy::relay::config_unknown_tail(cfg);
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

    /// 真服务面装配：裸 HTTP 环回，锁/路由/跨表预检全部走生产路径。
    async fn serve(
        tag: &str,
        port: u16,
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
        let st = prelude::AppState {
            identity: prelude::Identity { identity: "t4-test".to_string() },
            peers: std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            forwards: std::sync::Arc::new(tokio::sync::Mutex::new(Forwards::new_with_path(
                dir.join("port.json"),
            ))),
            proxies: Some(std::sync::Arc::new(tokio::sync::Mutex::new(px))),
            domains: std::sync::Arc::new(domains),
            proxy_spawner: Some(spawner),
            openai: None,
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
}
