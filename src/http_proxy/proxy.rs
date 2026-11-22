//! 每规则 TLS 监听 + 流式反代 handler（计划 http-proxy T2）。
//!
//! 语义（Docs/valid_code_ntex_single_thread_multi_port.rs 同款）：
//! 每规则一个 `web::HttpServer`（workers=1、disable_signals、bind_openssl），
//! 句柄存 `Mutex<HashMap<u16, Server>>`（N1：spawner 内锁，持锁内绝不回调 Proxies）。
//! 反代：ntex client 明文 h1 到后端；连接失败→502、超时→504、
//! websocket→帧级双泵透传（wss→ws 桥接），其余 `Upgrade`→501（记一行日志），
//! 方法/路径/query/Host 透传，请求体与响应体流式（禁全缓冲）。
//!
//! 加固（`_issues/pending.md` [261113]）：
//! - 前端 leg 由反代每 `ws_ping_interval`（默认 15s）自发一条协议 Ping（浏览器自动回
//!   Pong，穿透 wss→ws 全链即端到端活性探针；本端 Ping 属前端 leg，不转后端）；
//!   前端读空闲达 `ws_idle_timeout`（默认 45s = 3×间隔）→ 同时拆除前后两泵并关 socket
//!   （治半开泄漏）。
//! - Host 回退链（缺 Host 头）：Host 头逐字透传 → TLS SNI → 回源 authority（见
//!   [`resolve_host`]；ntex-io 4.6.1 未暴露监听本地地址，故其一级跳过）。
//! - HTTP 与 WS 两腿均注入 `X-Forwarded-Proto: https`、`X-Forwarded-For`（对端 IP，
//!   RFC 7239 追加语义）、`X-Forwarded-Host`（与转发 Host 一致）；客户端自带同名头
//!   按覆盖/合并处理，单一出现。
//! - 后端拒绝升级（非 101 透传）与非 WS Upgrade 的 501 各记一行 `log::warn!`。
//!
//! 规则级认证门（net.json 记录 `auth:"portal"`，经 [`into_spawner`] 单点 bool 化，
//! 调研 §5-R2）：`be.auth` 时在 Upgrade 分支**之前**过 [`rule_gate`]——本地门户三件（`GET /login`、`POST /login`、
//! `POST /logout`）由 atlas 自身应答（拥有 /login 的后端在该规则端口被遮蔽，
//! path-shadowing）；其余请求过 cookie 门：未认证浏览器 HTML GET → 303 本地
//! `/login?next=…`、API/ws 升级 → 401 JSON（拒绝响应 no-store 由 auth 模块给出，
//! ws 因此天然同门）；已过门但带 `Origin` 且非同源（[`auth::origin_ok`]）的升级
//! → 401，泵起前即拒。`auth:none` 规则零行为变化；auth 未启用（无 auth.json）
//! 时即使规则 on 也直通（fail-soft 与 1026 面同语义）。
//!
//! 已知边界：`workers(1)` 下前后端泵为本地任务，无跨线程开销（不变）。

use std::cell::Cell;
use std::collections::HashMap;
use std::convert::Infallible;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ntex::channel::mpsc;
use ntex::client::error::ClientError;
use ntex::client::Client;
use ntex::http::header;
use ntex::http::{Method, StatusCode};
use ntex::io::{DispatchItem, Reason};
use ntex::rt;
use ntex::service::{Ctx, Service};
use ntex::util::{ByteString, Bytes};
use ntex::web;
use ntex::web::ws::{self, CloseCode, CloseReason, Frame, Message, WsSink};
use ntex::ws::error::{WsClientError, WsError};
use ntex::ws::{WsClient, WsClientConfig};

use crate::auth::{self, AuthCfg};
use crate::net_store::Auth;
use super::tls::CertTable;

/// 默认连接超时（计划钉死 3s；测试可注入短值）。
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// 前端 leg 协议 Ping 默认间隔（可 per-listener 覆盖）。
const WS_PING_INTERVAL: Duration = Duration::from_secs(15);
/// 前端 leg 读空闲拆除默认阈值（默认 3× 间隔；可 per-listener 覆盖）。
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// 反代权威注入的三个转发头名（小写；入站同名头须剔除后覆盖/合并，单一出现）。
const XF_PROTO: &str = "x-forwarded-proto";
const XF_FOR: &str = "x-forwarded-for";
const XF_HOST: &str = "x-forwarded-host";

/// 每 server 一份的后端描述（factory 闭包捕获）。
#[derive(Clone)]
struct Backend {
    url_base: String,
    timeout: Duration,
    ws_ping_interval: Duration,
    ws_idle_timeout: Duration,
    /// 规则级认证门（Start 事件 auth 枚举经 into_spawner 单点映射：Portal→true）：
    /// true → 全部流量先过 [`rule_gate`]。
    auth: bool,
    /// 判定用认证配置（生产 = `auth::config()` 一次装载；测试注入启用态 cfg，
    /// 因测试机通常无 auth.json → 全局默认 disabled，不能驱动启用路径）。
    auth_cfg: &'static AuthCfg,
}

/// 转发期需剔除的逐跳头名（其余请求/响应头透传）。
fn is_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "transfer-encoding" | "keep-alive" | "content-length"
    )
}

/// 反代权威注入的头名（透传时先剔除入站值，再统一注入，保证单一出现）。
fn is_injected_header(name: &str) -> bool {
    matches!(name, XF_PROTO | XF_FOR | XF_HOST)
}

/// 中文 text/plain 错误体。
fn plain(status: StatusCode, msg: &str) -> web::HttpResponse {
    web::HttpResponse::builder(status)
        .content_type("text/plain; charset=utf-8")
        .body(msg.to_owned())
}

/// Host 回退链（仅当请求缺 Host 头时启用；有 Host 头则逐字透传，语义不变）：
/// 1. Host 头（逐字节原样，交回调用方注入）；
/// 2. TLS SNI（`ntex::tls::Servername`，经 `req.io().query` 可达；仅主机名、无端口）；
/// 3. 回源 `url_base` authority（末位兜底）。
///
/// 说明：计划中的"监听套接字本地地址"一级在 ntex-io 4.6.1 不可达——既无
/// `LocalAddr` 查询类型、`IoRef` 亦无 `local_addr()`，`ConnectionInfo` 只给
/// scheme/host/remote，故跳过该级，回退顺序为 Host 头 → SNI → url_base。
/// SNI 无端口，端口级 authority 差异留待后端 Origin 门控处理（超本轮范围）。
fn resolve_host(req: &web::HttpRequest, url_base: &str) -> Option<header::HeaderValue> {
    if let Some(h) = req.headers().get(header::HOST) {
        return Some(h.clone());
    }
    if let Some(h) = req
        .io()
        .and_then(|io| io.query::<ntex::tls::Servername>().into_inner())
        .and_then(|sni| sni.0.as_str().parse().ok())
    {
        return Some(h);
    }
    let authority = url_base.strip_prefix("http://").unwrap_or(url_base);
    authority.parse().ok()
}

/// 计算注入的 `X-Forwarded-For`：入站既有值原样保留并按 RFC 7239 逗号列表追加本连接
/// 对端 IP；无入站值则以对端 IP 起始。既无对端 IP 又无入站值时返回 None（无可写）。
fn forwarded_for(req: &web::HttpRequest) -> Option<header::HeaderValue> {
    let name = header::HeaderName::from_static(XF_FOR);
    let mut buf: Vec<u8> = Vec::new();
    for v in req.headers().get_all(&name) {
        if !buf.is_empty() {
            buf.extend_from_slice(b", ");
        }
        buf.extend_from_slice(v.as_bytes());
    }
    if let Some(addr) = req.peer_addr() {
        if !buf.is_empty() {
            buf.extend_from_slice(b", ");
        }
        buf.extend_from_slice(addr.ip().to_string().as_bytes());
    }
    if buf.is_empty() {
        return None;
    }
    header::HeaderValue::from_shared(buf).ok()
}

/// 规则级认证门（`be.auth` 时于 Upgrade 分支前单点调用 → HTTP 中继与 ws 握手
/// 同一道门；语义细则见模块头）。返回 Some = 已终结（门户页/303/401）。
/// POST `/login` 就地吞掉请求体交 [`auth::login_impl`]；其余分支不读体。
/// cfg 注入切口：生产传 `auth::config()`（与无参 `gate_proxy` 语义恒等），
/// 测试直接驱动启用矩阵（注入 disabled cfg 即全直通）。
async fn rule_gate(
    cfg: &AuthCfg,
    req: &web::HttpRequest,
    payload: &mut web::types::Payload,
) -> Option<web::HttpResponse> {
    // 本地门户三件由 atlas 自身应答（遮蔽后端同名路径，见模块头 path-shadowing）。
    let method = req.method();
    if req.path() == "/login" {
        if *method == Method::GET {
            return Some(auth::login_get(req.clone()).await);
        }
        if *method == Method::POST {
            let mut body: Vec<u8> = Vec::new();
            while let Some(Ok(chunk)) = payload.recv().await {
                body.extend_from_slice(&chunk);
            }
            return Some(auth::login_impl(cfg, req.clone(), Bytes::from(body)).await);
        }
    } else if req.path() == "/logout" && *method == Method::POST {
        return Some(auth::logout(req.clone()).await);
    }
    // cookie 门：有效会话 → None；未认证 HTML GET → 303 本地 /login；其余 → 401（均 no-store）。
    let verdict = auth::gate_impl(cfg, req, false);
    if verdict.is_some() {
        return verdict;
    }
    // 已过门的升级请求补同源校验（浏览器 CSRF 面）：Origin 在场且非同源 → 401；
    // 无 Origin = 非浏览器客户端 → 放行。
    if req.headers().contains_key(header::UPGRADE) && !auth::origin_ok(req.head()) {
        log::warn!("[proxy] 升级请求跨源拒绝(401)");
        return Some(auth::unauthorized());
    }
    None
}

/// 反代 handler：规则级门（`be.auth` 时先行）→ websocket 完整握手→帧级双泵透传；
/// 其余 Upgrade→501（不触后端）；其余流式转发并透传状态码。
async fn proxy_handler(
    be: Backend,
    req: web::HttpRequest,
    mut payload: web::types::Payload,
) -> web::HttpResponse {
    if be.auth && let Some(resp) = rule_gate(be.auth_cfg, &req, &mut payload).await {
        return resp;
    }
    if req.headers().contains_key(header::UPGRADE) {
        // 合法 ws 握手（GET + Upgrade: websocket + Connection: upgrade + v13 + key）才放行
        if ntex::ws::verify_handshake(req.head()).is_ok() {
            return ws_proxy(be, req).await;
        }
        let up = req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("?")
            .to_owned();
        log::warn!("[proxy] 非 websocket 的 Upgrade 拒绝(501): upgrade={up}");
        return plain(
            StatusCode::NOT_IMPLEMENTED,
            "暂不支持 Upgrade 协议切换（501）",
        );
    }
    let url = match req.uri().query() {
        Some(q) => format!("{}{}?{}", be.url_base, req.uri().path(), q),
        None => format!("{}{}", be.url_base, req.uri().path()),
    };
    let host = match resolve_host(&req, &be.url_base) {
        Some(h) => h,
        None => return plain(StatusCode::BAD_GATEWAY, "回源地址非法（502）"),
    };
    let xf_for = forwarded_for(&req);
    let client = Client::builder().build(ntex::service::cfg::SharedCfg::default());
    let mut builder = client.request(req.method().clone(), url.as_str());
    builder.headers_mut().insert(ntex::http::header::HOST, host.clone());
    for (name, value) in req.headers() {
        let n = name.as_str();
        if !is_hop_header(n) && n != "host" && !is_injected_header(n) {
            builder.headers_mut().append(name.clone(), value.clone());
        }
    }
    // 反代权威注入（覆盖式，单一出现）：proto 恒 https、host 与转发 Host 一致、for 追加对端 IP。
    builder
        .headers_mut()
        .insert(header::HeaderName::from_static(XF_PROTO), header::HeaderValue::from_static("https"));
    builder
        .headers_mut()
        .insert(header::HeaderName::from_static(XF_HOST), host);
    if let Some(v) = xf_for {
        builder
            .headers_mut()
            .insert(header::HeaderName::from_static(XF_FOR), v);
    }
    let sent = tokio::time::timeout(be.timeout, builder.send_stream(payload)).await;
    let res = match sent {
        Err(_elapsed) => {
            return plain(StatusCode::GATEWAY_TIMEOUT, "回源连接超时（504）");
        }
        Ok(Err(e)) if matches!(&*e, ClientError::Timeout) => {
            return plain(StatusCode::GATEWAY_TIMEOUT, "回源响应超时（504）");
        }
        Ok(Err(_)) => {
            return plain(StatusCode::BAD_GATEWAY, "回源连接失败（502）");
        }
        Ok(Ok(res)) => res,
    };
    let status = StatusCode::from_u16(res.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let mut rb = web::HttpResponse::builder(status);
    for (name, value) in res.headers() {
        if !is_hop_header(name.as_str()) {
            rb.set_header(name.clone(), value.clone());
        }
    }
    rb.streaming(res.take_payload())
}

/// ws 文本帧消息化：UTF-8 有效按 Text 保语义；非法 UTF-8（codec 不校验）降级
/// Binary 以不丢负载。
fn text_message(t: ntex::util::Bytes) -> Message {
    match ByteString::try_from(t.clone()) {
        Ok(s) => Message::Text(s),
        Err(_) => Message::Binary(t),
    }
}

/// 构造后端 ws 握手配置：透传前端请求头（逐跳头、Host、X-Forwarded-* 注入相关头、
/// `Sec-WebSocket-Key`/`Sec-WebSocket-Extensions` 除外——本端客户端自理），
/// 同名多值合并（Cookie 用 "; "，其余用 ", "）；Host 沿用现注入逻辑，并在其之上
/// 覆盖式注入 `X-Forwarded-Proto: https`、`X-Forwarded-Host`（同转发 Host）、
/// `X-Forwarded-For`（追加对端 IP）。
fn ws_client_config(req: &web::HttpRequest, host: header::HeaderValue) -> Option<WsClientConfig> {
    let mut cfg = WsClientConfig::new();
    let mut agg: Vec<(header::HeaderName, Vec<header::HeaderValue>)> = Vec::new();
    for (name, value) in req.headers() {
        let n = name.as_str();
        if is_hop_header(n)
            || n == "host"
            || is_injected_header(n)
            || n == "sec-websocket-key"
            || n == "sec-websocket-extensions"
        {
            continue;
        }
        match agg.iter_mut().find(|(k, _)| *k == *name) {
            Some((_, vals)) => vals.push(value.clone()),
            None => agg.push((name.clone(), vec![value.clone()])),
        }
    }
    for (name, vals) in agg {
        let joined = if vals.len() == 1 {
            // 单值头原样透传
            vals.into_iter().next().unwrap_or_else(|| header::HeaderValue::from_static(""))
        } else {
            // 同名多值合并：Cookie 按 RFC 6265 用 "; "，其余按 HTTP 字段合并用 ", "
            let sep: &[u8] = if name == header::COOKIE { b"; " } else { b", " };
            let mut buf: Vec<u8> = Vec::new();
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    buf.extend_from_slice(sep);
                }
                buf.extend_from_slice(v.as_bytes());
            }
            match header::HeaderValue::from_shared(buf) {
                Ok(v) => v,
                Err(_) => return None,
            }
        };
        cfg = match cfg.set_header(name, joined) {
            Ok(c) => c,
            Err(_) => return None,
        };
    }
    let xf_host = host.clone();
    let cfg = cfg.set_header(header::HOST, host).ok()?;
    let cfg = cfg
        .set_header(
            header::HeaderName::from_static(XF_PROTO),
            header::HeaderValue::from_static("https"),
        )
        .ok()?;
    let cfg = cfg
        .set_header(header::HeaderName::from_static(XF_HOST), xf_host)
        .ok()?;
    let cfg = match forwarded_for(req) {
        Some(v) => cfg
            .set_header(header::HeaderName::from_static(XF_FOR), v)
            .ok()?,
        None => cfg,
    };
    Some(cfg)
}

/// ws 帧级反代（wss→ws 桥接）：先以 ws:// 明文向后端完成握手（受 be.timeout
/// 约束：超时→504、拒连/非 101→502，中文错误壳同现网文案），随后用
/// `web::ws::start_with` 接管前端连接并帧级双向泵送，握手期后不设空闲超时。
async fn ws_proxy(be: Backend, req: web::HttpRequest) -> web::HttpResponse {
    let base = match be.url_base.strip_prefix("http://") {
        Some(rest) => format!("ws://{rest}"),
        None => match be.url_base.strip_prefix("https://") {
            Some(rest) => format!("wss://{rest}"),
            None => return plain(StatusCode::BAD_GATEWAY, "回源地址非法（502）"),
        },
    };
    let url = match req.uri().query() {
        Some(q) => format!("{base}{}?{}", req.uri().path(), q),
        None => format!("{base}{}", req.uri().path()),
    };
    let host = match resolve_host(&req, &be.url_base) {
        Some(h) => h,
        None => return plain(StatusCode::BAD_GATEWAY, "回源地址非法（502）"),
    };
    let cfg = match ws_client_config(&req, host) {
        Some(c) => c,
        None => return plain(StatusCode::BAD_GATEWAY, "回源握手请求构造失败（502）"),
    };
    let client = WsClient::new(
        url.as_str(),
        ntex::service::cfg::SharedCfg::new("ATLAS-WS").add(cfg),
    );
    let conn = match tokio::time::timeout(be.timeout, client.connect()).await {
        Err(_elapsed) => {
            return plain(StatusCode::GATEWAY_TIMEOUT, "回源连接超时（504）");
        }
        Ok(Err(e)) => {
            log::debug!("ws 回源握手失败: {e:?}");
            // 后端以真实 HTTP 状态码拒绝升级（如 401 会话失效）：原码透传，
            // 浏览器可区分"重新登录"与"网关故障"。
            if let WsClientError::InvalidResponseStatus(code) = &*e {
                log::warn!("[proxy] 后端拒绝 WS 升级: status={} url={url}", code.as_u16());
                let status = StatusCode::from_u16(code.as_u16())
                    .unwrap_or(StatusCode::BAD_GATEWAY);
                return plain(status, &format!("后端拒绝升级（{}）", code.as_u16()));
            }
            if matches!(&*e, WsClientError::Timeout) {
                return plain(StatusCode::GATEWAY_TIMEOUT, "回源连接超时（504）");
            }
            return plain(StatusCode::BAD_GATEWAY, "回源连接失败（502）");
        }
        Ok(Ok(c)) => c,
    };
    let conn = conn.seal();
    // 后端若选中子协议则透传给前端（start_with 校验其确为前端所 Offer）
    let subprotocol = conn
        .response()
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned());
    // 握手成功后起保活策略/活性表：本 server 的 ping 间隔与读空闲阈值 + 活性原点。
    let pump = WsPump {
        started: Cell::new(false),
        backend_sink: conn.sink(),
        backend_rx: Cell::new(Some(conn.receiver())),
        keepalive: Rc::new(Keepalive::new(be.ws_ping_interval, be.ws_idle_timeout)),
    };
    if let Err(e) = ws::start_with(&req, subprotocol.as_deref(), pump).await {
        log::debug!("ws 双泵结束: {e:?}");
    }
    web::HttpResponse::Ok().body(ntex::util::Bytes::new())
}

/// 前端 leg 保活策略 + 活性：`ping_every`/`idle_limit` 为本 server 配置；
/// 以握手完成时刻为原点记录"最近收到帧"的毫秒偏移，供保活任务判读读空闲
/// （半开连接回收）。单 worker 下 `Rc` + 原子计数即可。
struct Keepalive {
    epoch: Instant,
    last_rx_ms: AtomicU64,
    ping_every: Duration,
    idle_limit: Duration,
}

impl Keepalive {
    fn new(ping_every: Duration, idle_limit: Duration) -> Self {
        Self {
            epoch: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
            ping_every,
            idle_limit,
        }
    }
    /// 收到任一前端帧（Text/Binary/Ping/Pong 皆算活性）→ 刷新读空闲原点。
    fn touch(&self) {
        let ms = self.epoch.elapsed().as_millis() as u64;
        self.last_rx_ms.store(ms, Ordering::Relaxed);
    }
    /// 距最近一帧的读空闲时长。
    fn idle(&self) -> Duration {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let last = self.last_rx_ms.load(Ordering::Relaxed);
        Duration::from_millis(now_ms.saturating_sub(last))
    }
}

/// 前端 leg 保活：每 `ping_every` 由反代自身发一条协议 Ping（浏览器自动回 Pong，
/// Pong 穿透 wss→ws 全链即端到端活性探针；本端 Ping 属前端 leg 本地，不转后端）。
/// 前端读空闲达 `idle_limit` 即关闭前端 io——前后两泵随之一起拆解、socket 关闭；
/// 前端已断开则随泵收敛。首拍（interval 首 tick 立即就绪）丢弃，首个 Ping 延后一个间隔。
async fn ws_keepalive(front: WsSink, keepalive: Rc<Keepalive>) {
    let it = ntex::time::interval(keepalive.ping_every);
    it.tick().await;
    loop {
        it.tick().await;
        if !front.io().is_active() {
            break; // 前端已关，随泵收敛
        }
        if keepalive.idle() >= keepalive.idle_limit {
            log::warn!("[proxy] ws 前端读空闲超时，拆除双泵");
            front.io().close();
            break;
        }
        if front
            .send(Message::Ping(ntex::util::Bytes::new()))
            .await
            .is_err()
        {
            break; // 前端写失败，等待泵收敛
        }
    }
}

/// 后端帧通道（一次性取出交给泵任务消费）。
type WsBackendRx = mpsc::Receiver<Result<Frame, WsError<()>>>;

/// 前端↔后端 ws 帧级双泵服务（`ws::start_with` 接管前端后驱动）。
/// 前端→后端在 `call()` 内直发后端 sink；后端→前端由首次就绪时 spawn 的
/// [`backend_pump`] 任务推送；同首次就绪还 spawn [`ws_keepalive`] 保活前端 leg。
/// 单 worker（workers=1）下全部为本地任务。
struct WsPump {
    /// 泵任务只 spawn 一次（dispatcher 每次轮询都会 ready）。
    started: Cell<bool>,
    /// 后端连接发送句柄（前端帧的去向）。
    backend_sink: WsSink,
    /// 后端帧通道（一次性取出交给泵任务）。
    backend_rx: Cell<Option<WsBackendRx>>,
    /// 前端 leg 保活策略 + 活性（读空闲判读，保活任务共享）。
    keepalive: Rc<Keepalive>,
}

impl WsPump {
    /// 尽力向后端投递一条消息；失败仅记日志（泵会随通道关闭收敛）。
    async fn pump_to_backend(&self, msg: Message) {
        if self.backend_sink.send(msg).await.is_err() {
            log::debug!("ws 后端方向发送失败，等待泵收敛");
        }
    }
}

impl Service<WsSink, DispatchItem<WsSink>> for WsPump {
    type Res = Option<Message>;
    type Error = WsError<Infallible>;

    async fn ready(&self, ctx: Ctx<'_, Self, WsSink>) -> Result<(), Self::Error> {
        if !self.started.replace(true) {
            if let Some(rx) = self.backend_rx.take() {
                rt::spawn(backend_pump(ctx.st().clone(), rx));
            }
            rt::spawn(ws_keepalive(
                ctx.st().clone(),
                Rc::clone(&self.keepalive),
            ));
        }
        Ok(())
    }

    async fn call(
        &self,
        item: DispatchItem<WsSink>,
        _ctx: Ctx<'_, Self, WsSink>,
    ) -> Result<Self::Res, Self::Error> {
        match item {
            DispatchItem::Item(frame) => {
                // 任一前端帧（含对本端 Ping 的 Pong 应答）皆算前端 leg 活性。
                self.keepalive.touch();
                let msg = match frame {
                    Frame::Text(t) => text_message(t),
                    Frame::Binary(b) => Message::Binary(b),
                    Frame::Ping(p) => Message::Ping(p),
                    Frame::Pong(p) => Message::Pong(p),
                    Frame::Continuation(i) => Message::Continuation(i),
                    Frame::Close(r) => {
                        // Close 双向传播：转发后端并回显前端，两端各自收敛
                        self.pump_to_backend(Message::Close(r.clone())).await;
                        return Ok(Some(Message::Close(r)));
                    }
                };
                self.pump_to_backend(msg).await;
                Ok(None)
            }
            DispatchItem::Control(_) => Ok(None),
            // 服务主动收尾：向两端礼貌关闭
            DispatchItem::Stop(Reason::Service) => {
                let reason = CloseReason::from(CloseCode::Away);
                self.pump_to_backend(Message::Close(Some(reason.clone()))).await;
                Ok(Some(Message::Close(Some(reason))))
            }
            // 前端消失/超时/协议错误：知会后端收敛，再按现网映射结束
            DispatchItem::Stop(reason) => {
                self.pump_to_backend(Message::Close(Some(CloseReason::from(CloseCode::Away))))
                    .await;
                match reason {
                    Reason::Io(e) => Err(WsError::Disconnected(e)),
                    Reason::KeepAlive => Err(WsError::KeepAlive),
                    Reason::ReadTimeout => Err(WsError::ReadTimeout),
                    Reason::WriteTimeout => Err(WsError::WriteTimeout),
                    Reason::Decoder(e) => Err(WsError::Protocol(e)),
                    Reason::Encoder(e) => Err(WsError::Protocol(e)),
                    Reason::Service => Ok(None),
                }
            }
        }
    }

    async fn shutdown(&self, _ctx: Ctx<'_, Self, WsSink>) {
        // 兜底：拆解已开始时通知后端（泵可能尚未建立或已在收敛）
        if self
            .backend_sink
            .send(Message::Close(Some(CloseReason::from(CloseCode::Away))))
            .await
            .is_err()
        {
            log::debug!("ws shutdown 阶段后端关闭投递未完成（连接已在拆解）");
        }
    }
}

/// 后端→前端泵：把后端全部帧原样推给前端 sink；后端关闭（含 receiver 自动
/// 应答 Close）、通道错误、前端写失败即退出，退出前关闭前端 io——双向断开
/// 均无悬挂任务。握手期后不设空闲超时（长连接语义）。
async fn backend_pump(front: WsSink, rx: mpsc::Receiver<Result<Frame, WsError<()>>>) {
    while let Some(item) = rx.recv().await {
        let msg = match item {
            Ok(Frame::Text(t)) => text_message(t),
            Ok(Frame::Binary(b)) => Message::Binary(b),
            Ok(Frame::Ping(p)) => Message::Ping(p),
            Ok(Frame::Pong(p)) => Message::Pong(p),
            Ok(Frame::Continuation(i)) => Message::Continuation(i),
            Ok(Frame::Close(r)) => {
                let _ = front.send(Message::Close(r)).await;
                break;
            }
            Err(e) => {
                log::debug!("ws 后端泵错误退出: {e:?}");
                break;
            }
        };
        if front.send(msg).await.is_err() {
            break;
        }
    }
    front.io().close();
}

/// spawner 实现体：每规则 server 的启停与登记表。
pub struct TlsSpawner {
    table: Arc<CertTable>,
    servers: Mutex<HashMap<u16, ntex::server::Server>>,
    timeout: Duration,
    /// 前端 leg 协议 Ping 间隔（每 server 生效）。
    ws_ping_interval: Duration,
    /// 前端 leg 读空闲拆除阈值（每 server 生效）。
    ws_idle_timeout: Duration,
}

impl TlsSpawner {
    pub fn new(table: Arc<CertTable>) -> Arc<Self> {
        Self::with_timeout(table, DEFAULT_CONNECT_TIMEOUT)
    }

    pub fn with_timeout(table: Arc<CertTable>, timeout: Duration) -> Arc<Self> {
        Self::with_ws(table, timeout, WS_PING_INTERVAL, WS_IDLE_TIMEOUT)
    }

    /// 全量构造：连接超时 + WS 保活间隔 + WS 读空闲拆除阈值（测试注入短时长）。
    pub fn with_ws(
        table: Arc<CertTable>,
        timeout: Duration,
        ws_ping_interval: Duration,
        ws_idle_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(TlsSpawner {
            table,
            servers: Mutex::new(HashMap::new()),
            timeout,
            ws_ping_interval,
            ws_idle_timeout,
        })
    }

    /// 起监听（规则级门控形）：重复 outer→中文 Err；bind 失败同步 Err
    /// （misleading_success 反面）；`auth=true` → 该端口全部流量先过 [`rule_gate`]
    /// （判定用配置 = 生效的 `auth::config()`，未启用时直通）。
    pub fn start_rule(&self, outer: u16, backend: &str, auth: bool) -> Result<(), String> {
        self.start_rule_with(outer, backend, auth, auth::config())
    }

    /// 全注入形（测试缝）：判定配置随规则下发（测试机无 auth.json，
    /// 全局 config() 恒 disabled，无法经 `start_rule` 驱动启用态）。
    fn start_rule_with(
        &self,
        outer: u16,
        backend: &str,
        auth: bool,
        auth_cfg: &'static AuthCfg,
    ) -> Result<(), String> {
        let mut map = self.servers.lock().expect("服务表锁");
        if map.contains_key(&outer) {
            return Err(format!("监听端口 {outer} 已在服务"));
        }
        let acceptor = self.table.acceptor()?;
        let be = Backend {
            url_base: format!("http://{backend}"),
            timeout: self.timeout,
            ws_ping_interval: self.ws_ping_interval,
            ws_idle_timeout: self.ws_idle_timeout,
            auth,
            auth_cfg,
        };
        let srv = web::HttpServer::new(move |_: &()| {
            let be = be.clone();
            async move {
                web::App::new().default_service(
                    web::route().to(move |req: web::HttpRequest, payload: web::types::Payload| {
                        let be = be.clone();
                        async move { proxy_handler(be, req, payload).await }
                    }),
                )
            }
        })
        .workers(1)
        .disable_signals()
        .bind_openssl(
            std::net::SocketAddr::from(([0, 0, 0, 0], outer)),
            acceptor,
            ntex::service::cfg::SharedCfg::default(),
        )
        .map_err(|e| format!("监听 {outer} 绑定失败: {e}"))?
        .run();
        map.insert(outer, srv);
        Ok(())
    }

    /// 同步摘除（T1 事件缝路径）：从表移除并发停止指令；端口异步释放。
    pub fn stop_sync(&self, outer: u16) -> Result<(), String> {
        let srv = self
            .servers
            .lock()
            .expect("服务表锁")
            .remove(&outer)
            .ok_or_else(|| format!("监听端口 {outer} 未注册"))?;
        drop(srv.stop(false));
        Ok(())
    }

    /// 异步停止（测试/T4 用）：graceful stop 完成后端口必已释放。
    pub async fn stop(&self, outer: u16) -> Result<(), String> {
        let srv = self
            .servers
            .lock()
            .expect("服务表锁")
            .remove(&outer)
            .ok_or_else(|| format!("监听端口 {outer} 未注册"))?;
        srv.stop(true).await;
        Ok(())
    }

    /// 已登记端口快照。
    pub fn serving(&self) -> Vec<u16> {
        self.servers.lock().expect("服务表锁").keys().copied().collect()
    }
}

/// 适配 T1 [`Spawner`](super::Spawner) 事件缝：Start→start、Stop→stop_sync。
/// **全链唯一 bool↔Auth 映射点（D13）**：Start 载荷的 auth 枚举在此（且仅在此）
/// bool 化后交 [`TlsSpawner::start_rule`]（`start_rule/start_rule_with/Backend.auth`
/// 保持 bool，注入式门测试零改写）。
/// 弱引用：属主释放后投递返回中文 Err（镜像缝语义：仅告警）。
pub fn into_spawner(spawner: &Arc<TlsSpawner>) -> super::Spawner {
    let weak = Arc::downgrade(spawner);
    Box::new(move |ev| {
        let Some(s) = weak.upgrade() else {
            return Err("监听资源属主已释放".to_string());
        };
        match ev {
            super::ProxyEvent::Start { outer, backend, auth } => {
                let gated = match auth {
                    Auth::Portal => true,
                    Auth::None => false,
                };
                s.start_rule(*outer, backend, gated)
            }
            super::ProxyEvent::Stop { outer } => s.stop_sync(*outer),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_openssl::SslStream;

    fn fixtures() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("http_proxy")
            .join("fixtures")
    }

    /// echo 后端：读请求行+Host，200 回显，逐连接关闭。
    fn echo_backend() -> (u16, Arc<AtomicUsize>, Arc<Mutex<String>>) {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("echo 绑定");
        let port = lst.local_addr().expect("local").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(String::new()));
        let (h, l) = (Arc::clone(&hits), Arc::clone(&last));
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                let mut rd = BufReader::new(inc.try_clone().expect("dup"));
                let mut line = String::new();
                let mut host = String::new();
                rd.read_line(&mut line).ok();
                loop {
                    let mut hdr = String::new();
                    if rd.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                        break;
                    }
                    if hdr.to_ascii_lowercase().starts_with("host:") {
                        host = hdr[5..].trim().to_owned();
                    }
                }
                h.fetch_add(1, Ordering::SeqCst);
                *l.lock().expect("echo 锁") = format!("{line} HOST {host}");
                let body = format!("echo {line} HOST {host}");
                let mut w = inc;
                let _ = w.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                );
                let _ = w.flush();
            }
        });
        (port, hits, last)
    }

    /// 黑洞后端：只收不回（触发响应超时 504）。
    fn sink_backend() -> u16 {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("sink 绑定");
        let port = lst.local_addr().expect("local").port();
        std::thread::spawn(move || {
            let _held: Vec<_> = lst.incoming().map(|c| c.expect("sink 连接")).collect();
        });
        port
    }

    /// 已开即关的端口（拒连）。
    fn dead_port() -> u16 {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("dead 绑定");
        lst.local_addr().expect("local").port()
    }

    struct TlsReply {
        status: u16,
        /// 小写响应头块（状态行含内，门控用例断言 Location/头属性用）。
        head: String,
        body: String,
        alpn: Option<String>,
        peer_der: Vec<u8>,
    }

    /// 环回 TLS 客户（默认目标 `/p?q=1`）：见 [`tls_request_on`]。
    async fn tls_request(
        port: u16,
        sni: Option<&str>,
        full_verify: bool,
        alpn: Option<&[u8]>,
        extra: &str,
    ) -> TlsReply {
        tls_request_on(port, sni, full_verify, alpn, "GET /p?q=1", extra).await
    }

    /// 环回 TLS 客户：`target` = 请求行方法+路径；sni=None 不发 SNI；full_verify 走
    /// hostname 校验；extra 为附加请求头。
    async fn tls_request_on(
        port: u16,
        sni: Option<&str>,
        full_verify: bool,
        alpn: Option<&[u8]>,
        target: &str,
        extra: &str,
    ) -> TlsReply {
        let mut cb = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
            .expect("client ctx");
        cb.set_ca_file(fixtures().join("ca.crt")).expect("ca");
        cb.set_verify(openssl::ssl::SslVerifyMode::PEER);
        if let Some(a) = alpn {
            cb.set_alpn_protos(a).expect("alpn");
        }
        let ctx = cb.build();
        let mut ssl = openssl::ssl::Ssl::new(&ctx).expect("ssl");
        ssl.set_connect_state();
        match (sni, full_verify) {
            (Some(h), true) => {
                ssl.set_hostname(h).expect("hostname");
            }
            (Some(h), false) => {
                ssl.set_hostname(h).expect("tlsext");
            }
            _ => {}
        }
        let tcp = tokio::time::timeout(
            Duration::from_secs(5),
            net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .expect("连接超时")
        .expect("环回连接");
        let mut s = SslStream::new(ssl, tcp).expect("SslStream");
        tokio::time::timeout(Duration::from_secs(5), Pin::new(&mut s).do_handshake())
            .await
            .expect("握手超时")
            .expect("握手失败");
        let alpn = s
            .ssl()
            .selected_alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let peer_der = s
            .ssl()
            .peer_certificate()
            .map(|c| c.to_der().unwrap_or_default())
            .unwrap_or_default();
        s.write_all(format!(
            "{target} HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}Connection: close\r\n\r\n"
        )
        .as_bytes())
        .await
        .expect("发送");
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw))
            .await
            .expect("读超时")
            .expect("读取");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("状态行");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned();
        TlsReply {
            status,
            head: text.split("\r\n\r\n").next().unwrap_or_default().to_ascii_lowercase(),
            body,
            alpn,
            peer_der,
        }
    }

    use std::net::TcpStream as _net_TcpStream;
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net;

    fn table() -> Arc<CertTable> {
        CertTable::load(&fixtures()).expect("fixture 装载")
    }

    #[ntex::test]
    async fn 环回握手_host保真与query透传() {
        let (be, hits, last) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18401, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let r = tls_request(18401, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        assert!(r.body.contains("/p?q=1"), "路径+query 透传: {:?}", r.body);
        assert!(r.body.contains("HOST localhost:18401"), "Host 保真: {:?}", r.body);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(last.lock().unwrap().contains("GET /p?q=1"));
        sp.stop(18401).await.expect("停");
    }

    #[ntex::test]
    async fn 后端拒连_502中文体() {
        let sp = TlsSpawner::new(table());
        sp.start_rule(18402, &format!("127.0.0.1:{}", dead_port()), false)
            .expect("起监听");
        let r = tls_request(18402, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 502);
        assert!(r.body.contains("回源连接失败"), "{:?}", r.body);
        sp.stop(18402).await.expect("停");
    }

    #[ntex::test]
    async fn 黑洞后端_504中文体() {
        let be = sink_backend();
        let sp = TlsSpawner::with_timeout(table(), Duration::from_millis(300));
        sp.start_rule(18403, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let r = tls_request(18403, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 504);
        assert!(r.body.contains("超时"), "{:?}", r.body);
        sp.stop(18403).await.expect("停");
    }

    #[ntex::test]
    async fn upgrade头_501不触后端() {
        let (be, hits, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18404, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let r = tls_request(
            18404,
            Some("localhost"),
            true,
            None,
            "Upgrade: websocket\r\n",
        )
        .await;
        assert_eq!(r.status, 501);
        assert!(r.body.contains("501"), "{:?}", r.body);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "不触后端");
        sp.stop(18404).await.expect("停");
    }

    #[ntex::test]
    async fn 双绑同口_中文Err首个仍服务() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18405, &format!("127.0.0.1:{be}"), false).expect("首绑");
        let e = sp
            .start_rule(18405, &format!("127.0.0.1:{be}"), false)
            .err()
            .expect("重复 outer 应拒");
        assert!(e.contains("已在服务"), "{e}");
        let r = tls_request(18405, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200);
        sp.stop(18405).await.expect("停");
    }

    #[ntex::test]
    async fn stop后拒连且可再start() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18407, &format!("127.0.0.1:{be}"), false).expect("起监听");
        sp.stop(18407).await.expect("graceful 停");
        // 宽容轮询 ≤250ms 内必须拒连
        let mut refused = false;
        for _ in 0..25 {
            if _net_TcpStream::connect(("127.0.0.1", 18407)).is_err() {
                refused = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(refused, "stop 后应拒连");
        sp.start_rule(18407, &format!("127.0.0.1:{be}"), false).expect("再 start");
        let r = tls_request(18407, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200);
        sp.stop(18407).await.expect("停");
    }

    #[ntex::test]
    async fn sni分流_默认证书与localhost叶() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18408, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let want_default = std::fs::read(fixtures().join("default.crt")).expect("默认叶");
        let want_local = std::fs::read(fixtures().join("localhost.crt")).expect("localhost 叶");
        let openssl_pem_der = |pem: &[u8]| {
            openssl::x509::X509::from_pem(pem)
                .expect("pem")
                .to_der()
                .expect("der")
        };
        // 无 SNI → 默认 context（链验证，不比主机名）
        let r = tls_request(18408, None, false, None, "").await;
        assert_eq!(r.peer_der, openssl_pem_der(&want_default), "无 SNI 拿默认");
        // 未知 SNI → 默认
        let r2 = tls_request(18408, Some("nope.lan"), false, None, "").await;
        assert_eq!(r2.peer_der, openssl_pem_der(&want_default), "未知 SNI 拿默认");
        // localhost SNI → 叶证书（全 hostname 校验）
        let r3 = tls_request(18408, Some("localhost"), true, None, "").await;
        assert_eq!(r3.peer_der, openssl_pem_der(&want_local), "localhost 拿叶");
        assert_ne!(r3.peer_der, r.peer_der, "两证书须可区分");
        sp.stop(18408).await.expect("停");
    }

    #[ntex::test]
    async fn alpn协商非空() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18409, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let r = tls_request(
            18409,
            Some("localhost"),
            true,
            Some(b"\x08http/1.1"),
            "",
        )
        .await;
        assert!(r.alpn.is_some(), "ALPN 非空（接受 ntex 注入）");
        assert_eq!(r.status, 200);
        sp.stop(18409).await.expect("停");
    }

    #[ntex::test]
    async fn 整表swap_inflight旧快照存活() {
        let (be, _, _) = echo_backend();
        let tb = table();
        let sp = TlsSpawner::new(Arc::clone(&tb));
        sp.start_rule(18410, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let old = tb.snapshot(); // in-flight 拟持旧表
        let fresh = table(); // 另一独立活表的快照（等价新表内容）
        tb.swap(fresh.snapshot());
        let r = tls_request(18410, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200, "换表后续航");
        // 旧快照仍被持有（old 存活即证 in-flight 续命语义；SslContext 无 PartialEq，
        // 以换表后握手成功为行为证据）
        let _ = &old;
        sp.stop(18410).await.expect("停");
    }

    #[ntex::test]
    async fn 事件缝_启停与未注册中文错() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        let seam = into_spawner(&sp);
        seam(&super::super::ProxyEvent::Start {
            outer: 18411,
            backend: format!("127.0.0.1:{be}"),
            auth: Auth::None,
        })
        .expect("缝启动");
        let r = tls_request(18411, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200);
        seam(&super::super::ProxyEvent::Stop { outer: 18411 }).expect("缝停止");
        let e = seam(&super::super::ProxyEvent::Stop { outer: 18411 })
            .err()
            .expect("重复停止应中文 Err");
        assert!(e.contains("未注册"), "{e}");
    }

    /// ws 回显后端（原始 TCP 线程，逐连接）：101 握手（accept 由 ntex
    /// `hash_key` 计算）、Text/Binary 原样回显、Ping→Pong、Close 回 Close；
    /// 记录握手原文、连接数与收敛（EOF/Close 后）计数。
    fn ws_echo_backend() -> (u16, Arc<AtomicUsize>, Arc<Mutex<String>>, Arc<AtomicUsize>) {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("ws 绑定");
        let port = lst.local_addr().expect("local").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(String::new()));
        let closed = Arc::new(AtomicUsize::new(0));
        let (h, l, c) = (Arc::clone(&hits), Arc::clone(&last), Arc::clone(&closed));
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                let (h, l, c) = (Arc::clone(&h), Arc::clone(&l), Arc::clone(&c));
                std::thread::spawn(move || {
                    use std::io::Read;
                    let mut rd = BufReader::new(inc.try_clone().expect("dup"));
                    let mut dump = String::new();
                    let mut line = String::new();
                    rd.read_line(&mut line).ok();
                    dump.push_str(&line);
                    let mut key = String::new();
                    loop {
                        let mut hdr = String::new();
                        if rd.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                            break;
                        }
                        dump.push_str(&hdr);
                        if hdr.to_ascii_lowercase().starts_with("sec-websocket-key:") {
                            key = hdr[18..].trim().to_owned();
                        }
                    }
                    *l.lock().expect("ws 锁") = dump;
                    h.fetch_add(1, Ordering::SeqCst);
                    let accept = ntex::ws::hash_key(key.as_bytes()).expect("accept 计算");
                    let mut w = inc;
                    let _ = w.write_all(
                        format!(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                    let _ = w.flush();
                    loop {
                        let mut head = [0u8; 2];
                        if rd.read_exact(&mut head).is_err() {
                            break;
                        }
                        let opcode = head[0] & 0x0f;
                        let masked = head[1] & 0x80 != 0;
                        let mut len = (head[1] & 0x7f) as usize;
                        if len == 126 {
                            let mut ext = [0u8; 2];
                            if rd.read_exact(&mut ext).is_err() {
                                break;
                            }
                            len = u16::from_be_bytes(ext) as usize;
                        }
                        let mut mask = [0u8; 4];
                        if masked && rd.read_exact(&mut mask).is_err() {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if rd.read_exact(&mut payload).is_err() {
                            break;
                        }
                        if masked {
                            for (i, b) in payload.iter_mut().enumerate() {
                                *b ^= mask[i % 4];
                            }
                        }
                        match opcode {
                            0x1 | 0x2 | 0x9 => {
                                let reply = if opcode == 0x9 { 0x0a } else { opcode };
                                let mut out = vec![0x80 | reply, payload.len() as u8];
                                out.extend_from_slice(&payload);
                                let _ = w.write_all(&out);
                                let _ = w.flush();
                            }
                            0x8 => {
                                let mut out = vec![0x88, payload.len() as u8];
                                out.extend_from_slice(&payload);
                                let _ = w.write_all(&out);
                                let _ = w.flush();
                                break;
                            }
                            _ => {}
                        }
                    }
                    c.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        (port, hits, last, closed)
    }

    /// 拒升级后端（原始 TCP 线程）：读完握手后固定回 401 + JSON，非 101。
    fn ws_reject_backend(code: u16) -> (u16, Arc<AtomicUsize>) {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("拒升级绑定");
        let port = lst.local_addr().expect("local").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                let h = Arc::clone(&h);
                std::thread::spawn(move || {
                    let mut rd = BufReader::new(inc);
                    let mut line = String::new();
                    rd.read_line(&mut line).ok();
                    loop {
                        let mut hdr = String::new();
                        if rd.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                            break;
                        }
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let body = "{\"error\":\"unauthorized\"}";
                    let mut w = rd.into_inner();
                    let _ = w.write_all(
                        format!(
                            "HTTP/1.1 {code} Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                    let _ = w.flush();
                });
            }
        });
        (port, hits)
    }

    /// 门控用例配置（enabled=true；user/phc 不参与本组读路径——POST /login
    /// 校验面由 auth 包单测覆盖）。OnceLock 给出 &'static 供 Backend 驻留。
    fn gate_cfg() -> &'static AuthCfg {
        static CFG: std::sync::OnceLock<AuthCfg> = std::sync::OnceLock::new();
        CFG.get_or_init(|| AuthCfg {
            enabled: true,
            user: "oem".into(),
            ..AuthCfg::default()
        })
    }

    /// 认证未启用态（与测试机无 auth.json 的全局默认同形）：规则 auth=true 亦直通。
    fn open_cfg() -> &'static AuthCfg {
        static CFG: std::sync::OnceLock<AuthCfg> = std::sync::OnceLock::new();
        CFG.get_or_init(AuthCfg::default)
    }

    #[ntex::test]
    async fn 门控规则_无cookie_API401_HTML303不触后端() {
        let (be, hits, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule_with(18430, &format!("127.0.0.1:{be}"), true, gate_cfg())
            .expect("起监听");
        // API 形态（无 html Accept）→ 401 JSON + no-store
        let r = tls_request(18430, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 401, "{:?}", r.body);
        assert!(r.body.contains("unauthorized"), "{:?}", r.body);
        assert!(r.head.contains("cache-control: no-store"), "{}", r.head);
        assert!(r.head.contains("application/json"), "{}", r.head);
        // 浏览器 HTML GET → 303 本地 /login（next 编码回跳）
        let r2 = tls_request_on(
            18430,
            Some("localhost"),
            true,
            None,
            "GET /p?q=1",
            "Accept: text/html\r\n",
        )
        .await;
        assert_eq!(r2.status, 303, "{:?}", r2.body);
        assert!(
            r2.head.contains("location: /login?next=/p%3fq%3d1"),
            "303 须带编码回跳（head 已小写化，百分号编码同形下比）: {}",
            r2.head
        );
        assert!(r2.head.contains("cache-control: no-store"), "{}", r2.head);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "门拒绝不得触后端");
        sp.stop(18430).await.expect("停");
    }

    #[ntex::test]
    async fn 门控规则_有效cookie中继_登录页本地应答() {
        crate::auth::sessions().issue("oem", "proxy-live-tok", 3600);
        let (be, hits, last) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule_with(18431, &format!("127.0.0.1:{be}"), true, gate_cfg())
            .expect("起监听");
        let r = tls_request(
            18431,
            Some("localhost"),
            true,
            None,
            "Cookie: atlas_session=proxy-live-tok\r\n",
        )
        .await;
        assert_eq!(r.status, 200, "有效会话须过门中继: {:?}", r.body);
        assert!(r.body.contains("/p?q=1"), "过门后照常回源: {:?}", r.body);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(last.lock().unwrap().contains("GET /p?q=1"));
        // GET /login 由 atlas 本地应答：无 cookie 亦 200 登录页，不触后端
        let r2 = tls_request_on(18431, Some("localhost"), true, None, "GET /login", "").await;
        assert_eq!(r2.status, 200, "{:?}", r2.body);
        assert!(
            r2.body.contains("Atlas NetWork 认证页面"),
            "本地登录页缺失: {:?}",
            &r2.body[..r2.body.len().min(120)]
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1, "/login 本地应答不触后端");
        crate::auth::sessions().revoke("proxy-live-tok");
        sp.stop(18431).await.expect("停");
    }

    #[ntex::test]
    async fn 门控规则_升级origin校验_泵起前401() {
        let (be, hits, _, _) = ws_echo_backend();
        crate::auth::sessions().issue("oem", "proxy-ws-tok", 3600);
        let sp = TlsSpawner::new(table());
        sp.start_rule_with(18432, &format!("127.0.0.1:{be}"), true, gate_cfg())
            .expect("起监听");
        // 无 cookie 升级（即使 Origin 同源）→ 门先 401，不触后端
        let (s, head) = tls_ws_open(18432, "Origin: https://localhost:18432\r\n").await;
        assert!(head.starts_with("HTTP/1.1 401"), "ws 同门须 401: {head}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        drop(s);
        // 有效会话 + 跨源 Origin → 泵起前 401（后端零接触）
        let (s, head) = tls_ws_open(
            18432,
            "Cookie: atlas_session=proxy-ws-tok\r\nOrigin: https://evil.example\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 401"), "跨源升级须拒: {head}");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "origin 拒不得触后端");
        drop(s);
        // 有效会话 + 同源 Origin → 过门过泵（101）
        let (s, head) = tls_ws_open(
            18432,
            "Cookie: atlas_session=proxy-ws-tok\r\nOrigin: https://localhost:18432\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 101"), "同源升级须放行: {head}");
        assert!(poll_true(2000, || hits.load(Ordering::SeqCst) >= 1).await);
        drop(s);
        crate::auth::sessions().revoke("proxy-ws-tok");
        sp.stop(18432).await.expect("停");
    }

    #[ntex::test]
    async fn 门控规则_认证未启用态_零直通() {
        let (be, hits, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        // 规则 auth=true 但 cfg enabled=false（缝注入）→ 行为与无门规则一致
        sp.start_rule_with(18433, &format!("127.0.0.1:{be}"), true, open_cfg())
            .expect("起监听");
        let r = tls_request(18433, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200, "未启用态规则 on 亦直通: {:?}", r.body);
        assert!(r.body.contains("/p?q=1"));
        assert_eq!(hits.load(Ordering::SeqCst), 1, "直通须触后端");
        sp.stop(18433).await.expect("停");
    }

    /// 后端非 101 拒绝升级：真实状态码原样透传（401 不被折叠成 502）。
    #[ntex::test]
    async fn ws后端拒绝_状态码透传非502折叠() {
        let (be, hits) = ws_reject_backend(401);
        let sp = TlsSpawner::new(table());
        sp.start_rule(18423, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let (s, head) = tls_ws_open(18423, "").await;
        assert!(head.starts_with("HTTP/1.1 401"), "须透传后端 401，收到: {head}");
        assert!(!head.contains("502"), "不得折叠为 502: {head}");
        drop(s);
        assert_eq!(hits.load(Ordering::SeqCst), 1, "握手须触后端");
        sp.stop(18423).await.expect("停");
    }

    /// 客户端→服务端 ws 帧（必须掩码；掩码键用合法定值 0x12345678）。
    fn ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
        out
    }

    /// 原始 TLS ws 客户端：发完整 v13 握手（key 用 RFC6455 示例值），
    /// 读到 101 响应头结束；返回（流, 响应头原文）。
    async fn tls_ws_open(port: u16, extra: &str) -> (SslStream<net::TcpStream>, String) {
        let mut cb = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls_client())
            .expect("client ctx");
        cb.set_ca_file(fixtures().join("ca.crt")).expect("ca");
        cb.set_verify(openssl::ssl::SslVerifyMode::PEER);
        let ctx = cb.build();
        let mut ssl = openssl::ssl::Ssl::new(&ctx).expect("ssl");
        ssl.set_connect_state();
        ssl.set_hostname("localhost").expect("hostname");
        let tcp = tokio::time::timeout(
            Duration::from_secs(5),
            net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .expect("连接超时")
        .expect("环回连接");
        let mut s = SslStream::new(ssl, tcp).expect("SslStream");
        tokio::time::timeout(Duration::from_secs(5), Pin::new(&mut s).do_handshake())
            .await
            .expect("握手超时")
            .expect("握手失败");
        s.write_all(format!(
            "GET /p?q=1 HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .as_bytes())
        .await
        .expect("发送");
        let mut buf: Vec<u8> = Vec::new();
        let mut b = [0u8; 1];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
                .await
                .expect("读超时")
                .expect("读取");
            if n == 0 {
                break;
            }
            buf.push(b[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        (s, String::from_utf8_lossy(&buf).into_owned())
    }

    /// 读一帧（服务端→客户端必须不掩码）；返回 (opcode, payload)。
    async fn ws_read_frame(s: &mut SslStream<net::TcpStream>) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head))
            .await
            .expect("帧头超时")
            .expect("帧头读取");
        let opcode = head[0] & 0x0f;
        assert_eq!(head[1] & 0x80, 0, "服务端帧不得掩码");
        let mut len = (head[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).await.expect("扩展长度");
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut payload = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut payload))
            .await
            .expect("负载超时")
            .expect("负载读取");
        (opcode, payload)
    }

    /// 宽容轮询：≤`ms` 内谓词成立即返回真。
    async fn poll_true(ms: u64, mut f: impl FnMut() -> bool) -> bool {
        for _ in 0..(ms / 50).max(1) {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[ntex::test]
    async fn ws握手_101回显accept与头透传() {
        let (be, hits, last, _) = ws_echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18420, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let (s, resp) = tls_ws_open(
            18420,
            "X-Test: probe\r\nCookie: a=1\r\nCookie: b=2\r\nAuthorization: Bearer t1\r\nOrigin: https://localhost\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 101"), "须 101: {resp}");
        let want_accept = ntex::ws::hash_key(b"dGhlIHNhbXBsZSBub25jZQ==").expect("RFC6455 accept");
        assert!(resp.contains(&want_accept), "accept 须回显前端 key: {resp}");
        assert!(
            poll_true(2000, || !last.lock().expect("ws 锁").is_empty()
                && hits.load(Ordering::SeqCst) >= 1)
            .await,
            "后端须收到握手"
        );
        let dump = last.lock().expect("ws 锁").to_ascii_lowercase();
        assert!(dump.contains("get /p?q=1"), "路径+query 透传: {dump}");
        assert!(dump.contains("host: localhost:18420"), "Host 沿用注入: {dump}");
        assert!(dump.contains("x-test: probe"), "自定义头透传: {dump}");
        assert!(
            dump.contains("cookie: a=1; b=2"),
            "Cookie 透传（多值合并）: {dump}"
        );
        assert!(
            dump.contains("authorization: bearer t1"),
            "Authorization 透传: {dump}"
        );
        assert!(
            dump.contains("origin: https://localhost"),
            "Origin 透传: {dump}"
        );
        assert!(
            dump.contains("sec-websocket-version: 13"),
            "协商头透传: {dump}"
        );
        assert!(dump.contains("upgrade: websocket"), "Upgrade 透传: {dump}");
        assert!(
            dump.contains("connection: upgrade"),
            "Connection: upgrade 须出现: {dump}"
        );
        assert!(
            dump.contains("sec-websocket-key:"),
            "本端客户端自带新 key: {dump}"
        );
        assert!(
            !dump.contains("dghl ihnbxbpszsbub25jq=="),
            "前端 key 不得原样带给后端（本端重新生成）: {dump}"
        );
        drop(s);
        sp.stop(18420).await.expect("停");
    }

    #[ntex::test]
    async fn ws帧双向泵_text_binary_ping与close() {
        let (be, hits, _, closed) = ws_echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18421, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let (mut s, resp) = tls_ws_open(18421, "").await;
        assert!(resp.starts_with("HTTP/1.1 101"), "须 101: {resp}");
        // Text 帧：前端→后端回显→前端
        s.write_all(&ws_client_frame(0x1, b"hi")).await.expect("发 text");
        let (op, payload) = ws_read_frame(&mut s).await;
        assert_eq!((op, payload), (0x1, b"hi".to_vec()), "Text 双向泵");
        // Binary 帧
        s.write_all(&ws_client_frame(0x2, &[0u8, 1, 255]))
            .await
            .expect("发 binary");
        let (op, payload) = ws_read_frame(&mut s).await;
        assert_eq!(
            (op, payload),
            (0x2, vec![0u8, 1, 255]),
            "Binary 双向泵"
        );
        // Ping→Pong 透传（后端应答的 Pong 经泵回前端）
        s.write_all(&ws_client_frame(0x9, b"p")).await.expect("发 ping");
        let (op, payload) = ws_read_frame(&mut s).await;
        assert_eq!((op, payload), (0xa, b"p".to_vec()), "Ping→Pong");
        // Close：前端 Close → 后端收到并回 Close，双泵各自收敛
        s.write_all(&ws_client_frame(0x8, &[0x03, 0xe8]))
            .await
            .expect("发 close");
        let (op, _) = ws_read_frame(&mut s).await;
        assert_eq!(op, 0x8, "Close 回显");
        assert!(
            poll_true(3000, || closed.load(Ordering::SeqCst) >= 1).await,
            "后端连接须收敛（无悬挂）"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1, "单连接");
        drop(s);
        sp.stop(18421).await.expect("停");
    }

    #[ntex::test]
    async fn ws断开传播收敛与非websocket_仍501() {
        let (be, hits, _, closed) = ws_echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18422, &format!("127.0.0.1:{be}"), false).expect("起监听");
        // 非 websocket 的 Upgrade（h2c）仍 501 且后端 hits==0
        let r = tls_request(18422, Some("localhost"), true, None, "Upgrade: h2c\r\n").await;
        assert_eq!(r.status, 501);
        assert!(r.body.contains("501"), "{:?}", r.body);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "h2c 不触后端");
        // ws 连接后前端硬断开（无 Close 帧）→ 后端连接收敛，服务仍可服务
        let (s, resp) = tls_ws_open(18422, "").await;
        assert!(resp.starts_with("HTTP/1.1 101"), "须 101: {resp}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "握手须触后端一次");
        drop(s); // 直接丢弃 TLS 流（无 ws Close）
        assert!(
            poll_true(3000, || closed.load(Ordering::SeqCst) >= 1).await,
            "后端连接须收敛（无悬挂）"
        );
        let (s2, resp2) = tls_ws_open(18422, "").await;
        assert!(resp2.starts_with("HTTP/1.1 101"), "断开后仍可建新 ws: {resp2}");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "第二条 ws 握手");
        drop(s2);
        sp.stop(18422).await.expect("停");
    }

    /// 头回显后端（原始 TCP 线程，逐连接）：读请求行 + 全部请求头，把整段头块
    /// 同时存入 `last` 与响应体，供注入头计数与保真断言。
    fn xf_echo_backend() -> (u16, Arc<Mutex<String>>) {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("xf 绑定");
        let port = lst.local_addr().expect("local").port();
        let last = Arc::new(Mutex::new(String::new()));
        let l = Arc::clone(&last);
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                let mut rd = BufReader::new(inc.try_clone().expect("dup"));
                let mut dump = String::new();
                let mut line = String::new();
                rd.read_line(&mut line).ok();
                dump.push_str(&line);
                loop {
                    let mut hdr = String::new();
                    if rd.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                        break;
                    }
                    dump.push_str(&hdr);
                }
                *l.lock().expect("xf 锁") = dump.clone();
                let body = dump;
                let mut w = inc;
                let _ = w.write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes(),
                );
                let _ = w.flush();
            }
        });
        (port, last)
    }

    /// 计数某请求头在（已转小写的）头块中出现的行数（按行首前缀，避免值内误计）。
    fn hdr_count(dump_lower: &str, name: &str) -> usize {
        dump_lower
            .lines()
            .filter(|l| l.trim_start().starts_with(name))
            .count()
    }

    #[ntex::test]
    async fn http路径_注入XFF且proto覆盖for追加() {
        let (be, last) = xf_echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18425, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let r = tls_request(
            18425,
            Some("localhost"),
            true,
            None,
            "X-Forwarded-Proto: http\r\nX-Forwarded-For: 1.2.3.4\r\n",
        )
        .await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        let dump = last.lock().expect("xf 锁").to_ascii_lowercase();
        // 三个注入头各恰好一条（覆盖/合并，不得因入站自带而翻倍）
        assert_eq!(hdr_count(&dump, "x-forwarded-proto:"), 1, "proto 须单一: {dump}");
        assert_eq!(hdr_count(&dump, "x-forwarded-host:"), 1, "x-host 须单一: {dump}");
        assert_eq!(hdr_count(&dump, "x-forwarded-for:"), 1, "xff 须单一: {dump}");
        // proto 覆盖客户端自带的 http → 恒 https
        assert!(dump.contains("x-forwarded-proto: https"), "proto 须 https: {dump}");
        // x-forwarded-host 与转发 Host 一致（Host 逐字）
        assert!(
            dump.contains("x-forwarded-host: localhost:18425"),
            "x-host=Host: {dump}"
        );
        assert!(dump.contains("host: localhost:18425"), "Host 逐字: {dump}");
        // xff：入站 1.2.3.4 保留并追加对端 IP 127.0.0.1（RFC 7239 列表）
        assert!(dump.contains("1.2.3.4"), "xff 保留入站值: {dump}");
        assert!(dump.contains("127.0.0.1"), "xff 追加对端 IP: {dump}");
        sp.stop(18425).await.expect("停");
    }

    #[ntex::test]
    async fn ws握手_注入XFF且Host逐字() {
        let (be, _, last, _) = ws_echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start_rule(18426, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let (s, resp) = tls_ws_open(
            18426,
            "X-Forwarded-Proto: http\r\nX-Forwarded-For: 9.9.9.9\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 101"), "须 101: {resp}");
        assert!(
            poll_true(2000, || !last.lock().expect("ws 锁").is_empty()).await,
            "后端须收到握手"
        );
        let dump = last.lock().expect("ws 锁").to_ascii_lowercase();
        assert_eq!(hdr_count(&dump, "x-forwarded-proto:"), 1, "proto 单一: {dump}");
        assert_eq!(hdr_count(&dump, "x-forwarded-host:"), 1, "x-host 单一: {dump}");
        assert_eq!(hdr_count(&dump, "x-forwarded-for:"), 1, "xff 单一: {dump}");
        assert!(dump.contains("x-forwarded-proto: https"), "proto 覆盖 https: {dump}");
        assert!(
            dump.contains("x-forwarded-host: localhost:18426"),
            "x-host=Host: {dump}"
        );
        assert!(dump.contains("host: localhost:18426"), "Host 逐字: {dump}");
        assert!(
            dump.contains("9.9.9.9") && dump.contains("127.0.0.1"),
            "xff 保留入站并追加对端 IP: {dump}"
        );
        drop(s);
        sp.stop(18426).await.expect("停");
    }

    #[ntex::test]
    async fn ws保活_空闲发协议ping且空闲超时拆双泵() {
        let (be, _, _, closed_cnt) = ws_echo_backend();
        let sp = TlsSpawner::with_ws(
            table(),
            Duration::from_millis(300),
            Duration::from_millis(200),
            Duration::from_millis(600),
        );
        sp.start_rule(18424, &format!("127.0.0.1:{be}"), false).expect("起监听");
        let (mut s, resp) = tls_ws_open(18424, "").await;
        assert!(resp.starts_with("HTTP/1.1 101"), "须 101: {resp}");
        // 沉默客户端：读帧直至 EOF——须先收到反代协议 Ping(0x9)，再被拆除（EOF）。
        // 反代 Ping 为空负载控制帧（2 字节），读满帧头即可判 opcode。
        let mut saw_ping = false;
        let mut torn = false;
        for _ in 0..10 {
            let mut head = [0u8; 2];
            match tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut head)).await {
                Err(_) => {
                    torn = true;
                    break;
                } // 无帧可读（视被关闭）
                Ok(Err(_)) => {
                    torn = true;
                    break;
                } // EOF：反代已拆除
                Ok(Ok(_)) => {
                    if (head[0] & 0x0f) == 0x9 {
                        saw_ping = true;
                    }
                }
            }
        }
        assert!(saw_ping, "沉默期须收到反代协议 Ping(0x9)");
        assert!(torn, "读空闲超 600ms 须被反代拆除（EOF）");
        assert!(
            poll_true(2000, || closed_cnt.load(Ordering::SeqCst) >= 1).await,
            "后端连接须随前端一起收敛（无悬挂）"
        );
        sp.stop(18424).await.expect("停");
    }
}

#[cfg(test)]
pub mod tests_public {
    use std::sync::Arc;

    use super::CertTable;

    /// QA 伴生用 fixture 表。
    pub fn table_pub() -> Arc<CertTable> {
        CertTable::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/http_proxy/fixtures"),
        )
        .expect("fixture 装载")
    }
}

#[cfg(test)]
mod qa {
    /// 手工 QA 伴生：起 18499 监听 6s（python3 ssl 探测窗口）。
    #[ntex::test]
    #[ignore]
    async fn qa_probe() {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("echo");
        let be = lst.local_addr().expect("a").port();
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                let mut b = [0u8; 4096];
                use std::io::Read;
                let mut inc = inc;
                let _ = inc.read(&mut b);
                use std::io::Write;
                let _ = inc.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let sp = super::TlsSpawner::new(super::tests_public::table_pub());
        sp.start_rule(18499, &format!("127.0.0.1:{be}"), false).expect("start");
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        sp.stop(18499).await.expect("stop");
    }
}
