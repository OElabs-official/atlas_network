//! /v1 中继服务层：model 路由 + 共享 client + tee 直通 + OpenAI 错误壳（计划 openai-proxy T3）。
//!
//! 语义（计划 todo 3 步骤 ⓪..⑨，蓝本 `http_proxy/proxy.rs`）：
//! - ⓪ 顶部 Bearer 授权（调研 §5-R3）：`auth.json relay.enabled` 时 `Authorization:
//!   Bearer <t>` 与 token 集逐个常数时间比对，未命中 → 401（OpenAI 错误壳形态由
//!   auth 模块给出，本层不重壳）；disabled（缺省）= Pass(None) 直通，现网零回归；
//!   命中 token 名仅 `log::debug` 归因（计量按名归因 TODO 见落账处）；
//! - ① 请求体全缓冲 ≤ [`MAX_BODY_BYTES`]（超限 413 中文壳）→ serde 解析（失败 400 壳）；
//! - ② 取 `model` → RwLock 读**快照-克隆-放锁**（锁内零 I/O；在途请求跑克隆快照，
//!   端点中途被删不受影响）→ miss → 404 壳「模型 X 无路由」；
//! - ②.5 上游 URL = `endpoint.url` 去尾斜杠 + `/` + 请求路径剥去前导 `/v1/` 的尾部
//!   （`chat/completions`|`completions`|`embeddings`），query 照蓝本拼接——先剥 `/v1`
//!   防 `.../v1/v1/` 双缀；
//! - ③ 体改写：`model` 换真实名；`"stream":true` 且无 `stream_options` 键 → 注入
//!   `{"include_usage":true}`（客户端显式 `include_usage:false` 尊重不注入）；重序列化
//!   后由整实体重算 Content-Length；`Authorization: Bearer <配置 key>` **替换**客户端
//!   原值（客户端 Authorization 绝不透传上游，A3 决议）；
//! - ④ 共享 [`Client`]（OnceLock 一次构建；openssl feature 下 builder 自带默认 openssl
//!   TLS connector，https 上游免补依赖）；头阶段 `tokio::time::timeout` 默认 30s，
//!   窗口经 [`set_header_timeout`] 注入（镜像 proxy.rs `with_timeout` 先例）；
//! - ⑤ 超时→504 壳、连接失败→502 壳（type=upstream_error，message 中文）；配置凭证
//!   含头值非法字符→500 壳（type=api_error，code=invalid_credential；F2 V-1 纵深，
//!   热路径无 panic 断言依赖）；
//!   **上游任意 4xx/5xx 原样透传状态+体**（不包裹）；
//! - ⑥ 响应 hop-strip 集沿用 proxy.rs:31-36；`content-type` 含 text/event-stream →
//!   [`TeeParser`] 包装 payload → `streaming()`，上游缺 Cache-Control/X-Accel-Buffering
//!   时注入 no-cache/no；非流整读→重发（同时供 usage 提取）；
//! - ⑦ 计量落账：tokens/字节按 T2 优先级 `usage > tokenizer > bytes/4`；record 于流终
//!   /整读后；SSE 体的 [`SseBody`] 包装器在**流终与 Drop 两路均终账（幂等：至多一次）**
//!   ——客户断连/上游早断时以已观测文本 tokenizer、再退 bytes/4 并标 estimated=true，
//!   保证「中断 ≠ token 零记」；
//! - ⑧ **已知限制：半开流无空闲超时**——超时窗只覆盖头阶段（连接+发出请求+响应头），
//!   响应体开始流动后无逐事件/空闲超时；半开 SSE 连接依赖上游或 TCP 层自行收尾。
//! - ⑨ catch-all `/v1/{_tail:.*}` → 404 OpenAI 中文壳（A6 闭环）。**ntex 按注册顺序
//!   匹配（无自动静态优先）——[`config_unknown_tail`] 必须是 config_router 中最后一条
//!   /v1 路由**，T4 的 `/v1/models` 等精确路由须插在 [`config_relay_routes`] 与其之间。
//!
//! `AppState.openai` 为 None（T4 装配前的合法降级态）→ 503 中文壳；空表 = 正常 miss
//! 路径（404 壳），非 503。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream::Stream;
use futures_util::StreamExt as _;
use ntex::client::error::ClientError;
use ntex::client::Client;
use ntex::http::error::PayloadError;
use ntex::http::header::{HeaderName, HeaderValue, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST};
use ntex::http::{Method, StatusCode};
use ntex::util::Bytes;
use ntex::web;
use serde_json::{Value, json};

use crate::auth::{self, AuthCfg, RelayVerdict};
use crate::openai_proxy::metrics::Metrics;
use crate::openai_proxy::usage::{self, TeeParser};
use crate::prelude::AppState;

/// 请求体全缓冲上限（超限 413 中文壳；计划钉死 2MB）。
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// 头阶段超时默认值（仅覆盖 连接+发送+响应头；⑧ 响应体流动后不再受窗约束）。
const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// 头阶段超时窗（毫秒）：生产 = 30s；测试经 [`set_header_timeout`] 注入短窗。
/// 全局单窗（镜像 proxy.rs `TlsSpawner::with_timeout` 语义）；假上游均为进程内
/// 环回、头阶段毫秒级，短窗注入不干扰其余并发用例。
static HEADER_TIMEOUT_MS: AtomicU64 = AtomicU64::new(DEFAULT_HEADER_TIMEOUT.as_millis() as u64);

/// 注入头阶段超时窗（测试面；504 用例驱动，无需墙钟竞态）。
#[cfg_attr(not(test), allow(dead_code, reason = "测试注入面：由 504 用例消费（镜像 with_timeout）"))]
pub fn set_header_timeout(window: Duration) {
    HEADER_TIMEOUT_MS.store(window.max(Duration::from_millis(1)).as_millis() as u64, Ordering::Relaxed);
}

/// 恢复默认头阶段超时窗（注入用例收尾）。
#[cfg_attr(not(test), allow(dead_code, reason = "测试注入面：由 504 用例消费（镜像 with_timeout）"))]
pub fn reset_header_timeout() {
    HEADER_TIMEOUT_MS.store(DEFAULT_HEADER_TIMEOUT.as_millis() as u64, Ordering::Relaxed);
}

fn header_timeout() -> Duration {
    Duration::from_millis(HEADER_TIMEOUT_MS.load(Ordering::Relaxed))
}

/// 转发期需剔除的逐跳头名（蓝本 proxy.rs:31-36 同款；请求/响应两侧共用）。
fn is_hop_header(name: &str) -> bool {
    matches!(name, "connection" | "transfer-encoding" | "keep-alive" | "content-length")
}

/// X-Accel-Buffering 头名（nginx 语义反缓冲开关，SSE 缺省时注入 `no`）。
const X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// OpenAI 形错误壳：`{"error":{"message","type","code"}}`（代理生成错误专用）。
fn shell(status: StatusCode, message: String, kind: &str, code: &str) -> web::HttpResponse {
    web::HttpResponse::builder(status).json(&json!({
        "error": { "message": message, "type": kind, "code": code }
    }))
}

/// 共享上游客户端：线程内一次构建（连接池按 worker 线程复用）；openssl feature 下
/// `Client::builder()` 自带默认 openssl TLS connector（https 上游免补装配）。
/// 偏离注记：计划写 OnceLock 一次构建，但 ntex 4.6 `Client` 内部 `Cfg` 携
/// `UnsafeCell`（!Sync）无法进 static —— thread_local 等价兑现「一次构建、
/// 全请求复用」，且免去蓝本 per-request 重建成本（线程数 = workers，恒定小）。
fn shared_client() -> Client {
    thread_local! {
        static CLIENT: OnceLock<Client> = const { OnceLock::new() };
    }
    CLIENT.with(|c| c.get_or_init(|| Client::builder().build(ntex::service::cfg::SharedCfg::default())).clone())
}

/// ① 请求体全缓冲：> 2MB → 413 壳；读流错误 → 400 壳（原始 `Payload` 抽取器无内置限额）。
async fn read_capped(mut payload: web::types::Payload) -> Result<Vec<u8>, web::HttpResponse> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = payload.next().await {
        let chunk = chunk.map_err(|_| {
            shell(StatusCode::BAD_REQUEST, "请求体读取失败（400）".into(), "invalid_request_error", "invalid_request")
        })?;
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(shell(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("请求体超过 {}MB 上限（413）", MAX_BODY_BYTES / (1024 * 1024)),
                "invalid_request_error",
                "request_too_large",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// 上游响应体整读（非流/透传路径）：读断以已收部分交付（状态头已定，截断如实呈现）。
async fn read_full(mut payload: ntex::http::Payload) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = payload.next().await {
        match chunk {
            Ok(b) => out.extend_from_slice(&b),
            Err(e) => {
                log::warn!("上游响应体读取中断: {e:?}");
                break;
            }
        }
    }
    out
}

/// 非流响应完成侧兜底文本：`choices[].message.content` 串接（字符串形）。
/// 无 choices / 非 JSON / 全非字符串 → None（由 resolve 退 bytes/4）。
fn completion_text_json(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let arr = v.get("choices")?.as_array()?;
    let mut out = String::new();
    for c in arr {
        if let Some(Value::String(s)) = c.get("message").and_then(|m| m.get("content")) {
            out.push_str(s);
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

/// SSE 终账上下文：落账凭据（请求侧字节/原文）+ 至多一次门闩。
struct Account {
    metrics: Arc<Metrics>,
    /// 原始客户端请求体（usage 缺席时锁外 prompt_side 兜底分词用）。
    body: Vec<u8>,
    in_bytes: u64,
    done: bool,
}

/// ⑥⑦ SSE 直通体：TeeParser 逐 chunk 恒等直通（TTFB 零损伤），流终与 Drop 两路
/// 经 [`SseBody::finalize`] 幂等终账（至多一次；Drop 路 usage 缺席必标 estimated）。
struct SseBody<S>
where
    S: Stream<Item = Result<Bytes, PayloadError>> + Unpin,
{
    tee: TeeParser<S>,
    account: Account,
}

impl<S> SseBody<S>
where
    S: Stream<Item = Result<Bytes, PayloadError>> + Unpin,
{
    fn new(tee: TeeParser<S>, metrics: Arc<Metrics>, body: Vec<u8>, in_bytes: u64) -> Self {
        SseBody { tee, account: Account { metrics, body, in_bytes, done: false } }
    }

    /// 终账（幂等）：优先级 `usage > tokenizer > bytes/4` 由 T2 [`usage::resolve`] 裁决；
    /// Drop 路（客户端断连/上游早断）且上游未报 usage → 强制 estimated=true（中断的
    /// 完成侧必然不完整），保证「中断 ≠ token 零记」。
    fn finalize(&mut self, from_drop: bool) {
        if self.account.done {
            return;
        }
        self.account.done = true;
        let upstream_usage = self.tee.usage();
        let out_bytes = self.tee.bytes_out();
        let prompt_text = if upstream_usage.is_some() {
            String::new()
        } else {
            usage::prompt_side(&self.account.body)
        };
        let mut rec = usage::resolve(
            upstream_usage,
            &prompt_text,
            self.tee.completion_side(),
            self.account.in_bytes,
            out_bytes,
        );
        if from_drop && upstream_usage.is_none() {
            rec.estimated = true;
        }
        self.account.metrics.record(&rec);
    }
}

impl<S> Stream for SseBody<S>
where
    S: Stream<Item = Result<Bytes, PayloadError>> + Unpin,
{
    type Item = Result<Bytes, PayloadError>;

    fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();
        match me.tee.poll_next_unpin(cx) {
            Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
            Poll::Ready(None) => {
                me.finalize(false);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> Drop for SseBody<S>
where
    S: Stream<Item = Result<Bytes, PayloadError>> + Unpin,
{
    fn drop(&mut self) {
        self.finalize(true);
    }
}

/// 中继主链入口：判定配置 = 生效的 `auth::config()`（与 [`auth::relay_authorize`]
/// 判定源恒等）；完整语义（⓪..⑨）见 [`relay_with`]。
async fn relay(
    op: &'static str,
    state: &AppState,
    req: web::HttpRequest,
    payload: web::types::Payload,
) -> web::HttpResponse {
    relay_with(op, state, req, payload, auth::config()).await
}

/// 中继主链（三端点共用，`op` = 剥去 `/v1/` 前缀后的上游路径尾）。cfg 注入切口
/// （镜像 [`set_header_timeout`] 测试缝语义）：生产经 [`relay`] 注 `auth::config()`，
/// 测试注入测试 cfg 直接驱动 relay.enabled 矩阵。
async fn relay_with(
    op: &'static str,
    state: &AppState,
    req: web::HttpRequest,
    payload: web::types::Payload,
    cfg: &AuthCfg,
) -> web::HttpResponse {
    // ⓪ Bearer 授权：Reject 短路直回（401 的 OpenAI 错误壳形态由 auth 模块给出，
    // 本层不重壳）；Pass(name) 续航，name 仅 debug 归因。
    let token_name = match auth::relay_authorize_with(&req, cfg) {
        RelayVerdict::Reject(r) => return r,
        RelayVerdict::Pass(name) => name,
    };
    if let Some(name) = &token_name {
        log::debug!("[relay] Bearer 授权命中: token={name}");
    }
    // 降级面：T4 装配前 None → 503 中文壳（空表 = 正常 miss 路径，非本支）。
    let Some(store) = &state.openai else {
        return shell(
            StatusCode::SERVICE_UNAVAILABLE,
            "AI 代理面不可用（503）".into(),
            "api_error",
            "proxy_unavailable",
        );
    };
    // ① 体全缓冲 + 解析
    let body = match read_capped(payload).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Ok(Value::Object(mut doc)) = serde_json::from_slice::<Value>(&body) else {
        return shell(
            StatusCode::BAD_REQUEST,
            "请求体不是合法 JSON 对象（400）".into(),
            "invalid_request_error",
            "invalid_json",
        );
    };
    let Some(model) = doc.get("model").and_then(Value::as_str) else {
        return shell(
            StatusCode::BAD_REQUEST,
            "请求体缺少 model 字段（400）".into(),
            "invalid_request_error",
            "missing_model",
        );
    };
    // ② 快照-克隆-放锁（锁内零 I/O；guard 随语句结束释放，克隆体锁外使用）
    //    v2 桥接波：路由值已是目标池（ResolvedPool），执行语义暂保持单目标 =
    //    池首成员（targets[0]）；池内切换/升档/容灾执行流归 Todo 2 重做。
    let snapshot = { store.read().await.snapshot() };
    let Some(route) = snapshot.routes.get(model).and_then(|p| p.targets.first()).cloned() else {
        return shell(
            StatusCode::NOT_FOUND,
            format!("模型 {model} 无路由（404）"),
            "invalid_request_error",
            "model_not_found",
        );
    };
    drop(snapshot);
    // ②.5 上游 URL：base 去尾斜杠 + 剥 /v1 前缀的路径尾（防双缀）+ query 照蓝本拼接
    let base = route.url.trim_end_matches('/');
    let url = match req.uri().query() {
        Some(q) => format!("{base}/{op}?{q}"),
        None => format!("{base}/{op}"),
    };
    // ③ 体改写：真实模型名 + 缺省注入 include_usage（显式 false 尊重）
    doc.insert("model".into(), Value::String(route.model.clone()));
    let wants_stream = doc.get("stream").is_some_and(|s| matches!(s, Value::Bool(true)));
    if wants_stream && !doc.contains_key("stream_options") {
        doc.insert("stream_options".into(), json!({ "include_usage": true }));
    }
    // 重序列化（紧凑形；整实体发送 → CL 由体量重算）
    let upstream_body = serde_json::to_string(&doc).expect("Map 源自合法 JSON，序列化不失败");
    let in_bytes = upstream_body.len() as u64;
    // ④ 共享 client + 头直拷（剔逐跳/Host/客户端 Authorization）+ 凭证替换
    let client = shared_client();
    let mut rb = client.request(Method::POST, url.as_str());
    for (name, value) in req.headers() {
        let n = name.as_str();
        if !is_hop_header(n) && n != "host" && n != "authorization" {
            rb.headers_mut().append(name.clone(), value.clone());
        }
    }
    // 上游 Host 恒由配置 url 的权威域派生（客户端 Host 不泄漏；SNI 由 ntex 按 URL 处理）
    let authority = route
        .url
        .split_once("://")
        .map_or_else(String::new, |(_, rest)| rest.split('/').next().unwrap_or_default().to_string());
    if let Ok(hv) = HeaderValue::try_from(authority.as_str()) {
        rb.headers_mut().insert(HOST, hv);
    }
    // apikey 头值纵深（F2 V-1）：store 校验（endpoint_add）+ load_from skip 已拒非法
    // 字符，此处 match 兜住任意配置来路（含手编文件的窄窗）→ 中文 500 壳，热路径零 panic。
    match HeaderValue::from_shared(Bytes::from(format!("Bearer {}", route.apikey))) {
        Ok(hv) => rb.headers_mut().insert(AUTHORIZATION, hv),
        Err(_) => {
            return shell(
                StatusCode::INTERNAL_SERVER_ERROR,
                "端点凭证含非法字符（500）".into(),
                "api_error",
                "invalid_credential",
            );
        }
    }
    // ④' 头阶段超时窗 + ⑤ 错误映射
    let sent = tokio::time::timeout(header_timeout(), rb.send_body(Bytes::from(upstream_body.into_bytes()))).await;
    let res = match sent {
        Err(_elapsed) => {
            return shell(
                StatusCode::GATEWAY_TIMEOUT,
                format!("上游响应超时（504，头阶段 {:?} 窗）", header_timeout()),
                "upstream_error",
                "upstream_timeout",
            );
        }
        Ok(Err(e)) if matches!(&*e, ClientError::Timeout) => {
            return shell(StatusCode::GATEWAY_TIMEOUT, "上游响应超时（504）".into(), "upstream_error", "upstream_timeout");
        }
        Ok(Err(_)) => {
            return shell(StatusCode::BAD_GATEWAY, "上游连接失败（502）".into(), "upstream_error", "upstream_connect");
        }
        Ok(Ok(res)) => res,
    };
    // ⑥ 响应：hop-strip 透传；4xx/5xx 原样不包裹；SSE → tee 直通；其余整读重发
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let upstream_headers = res.headers();
    let sse = upstream_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"));
    let mut ob = web::HttpResponse::builder(status);
    for (name, value) in upstream_headers {
        if !is_hop_header(name.as_str()) {
            ob.set_header(name.clone(), value.clone());
        }
    }
    if status.is_client_error() || status.is_server_error() {
        // 上游自身错误：状态+体原样透传；计量按已观测字节兜底（错误体不作完成侧分词）。
        let resp_body = read_full(res.take_payload()).await;
        let out_bytes = resp_body.len() as u64;
        // TODO(attribution): 计量记录（透传/SSE 流终/整读三路 record）按 Bearer
        // token 名（token_name）归因，本装配包未接。
        let rec = usage::resolve(
            usage::extract_usage(&resp_body),
            "",
            usage::CompletionSide { text: None, bytes: out_bytes },
            in_bytes,
            out_bytes,
        );
        state.openai_metrics.record(&rec);
        return ob.body(resp_body);
    }
    if sse {
        if !res.headers().contains_key(CACHE_CONTROL) {
            ob.set_header(CACHE_CONTROL, "no-cache");
        }
        if !res.headers().contains_key(X_ACCEL_BUFFERING) {
            ob.set_header(X_ACCEL_BUFFERING, "no");
        }
        let tee = TeeParser::new(res.take_payload());
        return ob.streaming(SseBody::new(tee, Arc::clone(&state.openai_metrics), body, in_bytes));
    }
    // 非流：整读重发（供 usage 提取）
    let resp_body = read_full(res.take_payload()).await;
    let out_bytes = resp_body.len() as u64;
    let extracted = usage::extract_usage(&resp_body);
    let completion = if extracted.is_some() { None } else { completion_text_json(&resp_body) };
    let prompt_text = if extracted.is_some() { String::new() } else { usage::prompt_side(&body) };
    let rec = usage::resolve(
        extracted,
        &prompt_text,
        usage::CompletionSide { text: completion.as_deref(), bytes: out_bytes },
        in_bytes,
        out_bytes,
    );
    state.openai_metrics.record(&rec);
    ob.body(resp_body)
}

/// POST `/v1/chat/completions` — 功能：中继到端点上游 `chat/completions`
/// （主链 [`relay`]，改写/透传/计量语义见模块头 ①..⑨）。
/// 请求：JSON 对象体 ≤2MB，`model`:str 必填（= 路由名，查表后改写为真实名，
/// 其余字段透传）；query 原样拼接上游；客户端 Authorization 不透传、换配置键。
/// 响应：上游状态+体透传（SSE tee 直通；上游 4xx/5xx 原样不包裹）；
/// 代理生成错误走 OpenAI 中文壳：400 invalid_json/missing_model、413
/// request_too_large、404 model_not_found、502 upstream_connect、504
/// upstream_timeout、500 invalid_credential（F2 V-1）、503 proxy_unavailable（降级）。
async fn chat_completions(
    state: &AppState,
    _rs: (),
    req: web::HttpRequest,
    payload: web::types::Payload,
) -> web::HttpResponse {
    relay("chat/completions", state, req, payload).await
}

/// POST `/v1/completions` — 功能/请求/响应同 [`chat_completions`]，
/// 仅上游路径尾换为 `completions`。
async fn completions(
    state: &AppState,
    _rs: (),
    req: web::HttpRequest,
    payload: web::types::Payload,
) -> web::HttpResponse {
    relay("completions", state, req, payload).await
}

/// POST `/v1/embeddings` — 功能/请求/响应同 [`chat_completions`]，
/// 仅上游路径尾换为 `embeddings`（上游不报 completion_tokens，计量按 0 计）。
async fn embeddings(
    state: &AppState,
    _rs: (),
    req: web::HttpRequest,
    payload: web::types::Payload,
) -> web::HttpResponse {
    relay("embeddings", state, req, payload).await
}

/// ⑨ catch-all `/v1/{_tail}*`（方法 ANY）— 功能：兜住前述路由未命中的全部 /v1
/// 路径（防 ntex 裸 404 破 IS-7「全壳」）。
/// 请求：任意方法、任意体/头（一律不解析，只读 method 与 path）。
/// 响应：恒 404 OpenAI 中文壳 `{"error":{"message":"未知路径 <方法> <路径>（404）",
/// "type":"invalid_request_error","code":"unknown_path"}}`。
async fn unknown_path(state: &AppState, _rs: (), req: web::HttpRequest) -> web::HttpResponse {
    let _ = state;
    shell(
        StatusCode::NOT_FOUND,
        format!("未知路径 {} {}（404）", req.method(), req.uri().path()),
        "invalid_request_error",
        "unknown_path",
    )
}

/// /v1 中继三条 POST 路由（平铺追加；注册次序先于 catch-all）。
/// **T4 接线约定：本函数之后、[`config_unknown_tail`] 之前插入 `/v1/models` 等
/// 精确路由（ntex 按注册顺序匹配，精确必须在前）。**
pub fn config_relay_routes(cfg: &mut web::ServiceConfig<AppState>) {
    cfg.route("/v1/chat/completions", web::post().to_with_state(chat_completions));
    cfg.route("/v1/completions", web::post().to_with_state(completions));
    cfg.route("/v1/embeddings", web::post().to_with_state(embeddings));
}

/// ⑨ catch-all 注册：**必须保持为 config_router 中最后一条 /v1 路由**
/// （`{_tail}*` 跨斜杠，深路径未命中同落 404 壳）。
///
/// 语法偏离注记（语义恒等）：计划钉死 `/v1/{_tail:.*}`，但 ntex-router 2.1 的
/// 自定义正则段仅匹配单段（跨斜杠 = `{name}*` 尾段语法，且尾段禁自定义正则，
/// 见 ntex-router resource.rs `parse_segment`），故等价改写为 `/v1/{_tail}*`
/// （正则展开恒为 `(?P<_tail>.*)` 匹配剩余全路径）。`/v1` 本体（空尾）同落壳。
pub fn config_unknown_tail(cfg: &mut web::ServiceConfig<AppState>) {
    cfg.route("/v1/{_tail}*", web::route().to_with_state(unknown_path));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config_router;
    use crate::http_proxy::domain::DomainStore;
    use crate::openai_proxy::metrics::Metrics;
    use crate::openai_proxy::{OpenaiStore, RouteTarget};
    use crate::port_forwards::Forwards;
    use crate::prelude::{self, Identity};
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::sync::Mutex;
    use tokio::sync::RwLock;

    const PROMPT_BODY: &[u8] = r#"{"model":"gpt-a","messages":[{"role":"user","content":"你好世界"}]}"#.as_bytes();
    const CFG_KEY: &str = "cfg-secret-key-001";
    const SENTINEL: &str = "Bearer client-sentinel-key-999";

    const EV1: &[u8] = "data: {\"choices\":[{\"delta\":{\"content\":\"你好\"},\"index\":0}]}\n\n".as_bytes();
    const EV2: &[u8] = "data: {\"choices\":[{\"delta\":{\"content\":\"，世界\"},\"index\":0}]}\n\n".as_bytes();
    const EV_USAGE: &[u8] =
        b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\n";
    const EV_DONE: &[u8] = b"data: [DONE]\n\n";

    fn fixture_sse() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(EV1);
        v.extend_from_slice(EV2);
        v.extend_from_slice(EV_USAGE);
        v.extend_from_slice(EV_DONE);
        v
    }

    // ────────────────────────── 进程内假上游（克隆 proxy.rs:219-267） ──────────────────────────

    struct FakeCfg {
        status: u16,
        content_type: &'static str,
        body: &'static [u8],
        sse_parts: Option<Vec<Vec<u8>>>,
        delay_before: Option<Duration>,
        hold_after: Option<Duration>,
        silent: bool,
        extra_head: &'static str,
        /// true = 响应体回显 `{请求行}||{Authorization}||{CL}||{请求体}`（改写/注入/拼接可观测）
        echo: bool,
    }

    impl Default for FakeCfg {
        fn default() -> Self {
            FakeCfg {
                status: 200,
                content_type: "application/json",
                body: br#"{"ok":true}"#,
                sse_parts: None,
                delay_before: None,
                hold_after: None,
                silent: false,
                extra_head: "",
                echo: false,
            }
        }
    }

    /// 万能假上游（std 线程，逐连接 Connection: close）：捕获请求行/Authorization/
    /// Content-Length/请求体（echo 面），按 cfg 应答。`last` = `{line}||{auth}||{clen}||{body}`。
    fn fake_upstream(cfg: FakeCfg) -> (u16, Arc<AtomicUsize>, Arc<Mutex<String>>) {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("假上游绑定");
        let port = lst.local_addr().expect("local").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let last = Arc::new(Mutex::new(String::new()));
        let (h, l) = (Arc::clone(&hits), Arc::clone(&last));
        std::thread::spawn(move || {
            for inc in lst.incoming().flatten() {
                if cfg.silent {
                    // 黑洞：收连接后 1s 静默（外窗先到 → 504 路径）
                    std::thread::sleep(Duration::from_millis(1000));
                    continue;
                }
                let mut rd = BufReader::new(inc.try_clone().expect("dup"));
                let mut line = String::new();
                let mut auth = String::new();
                let mut clen = 0usize;
                rd.read_line(&mut line).ok();
                loop {
                    let mut hdr = String::new();
                    if rd.read_line(&mut hdr).unwrap_or(0) == 0 || hdr.trim().is_empty() {
                        break;
                    }
                    let low = hdr.to_ascii_lowercase();
                    if low.strip_prefix("authorization:").is_some() {
                        // v 与低写形等长 → 原值切片 = 头名长度起步
                        auth = hdr["authorization:".len()..].trim().to_owned();
                    } else if let Some(v) = low.strip_prefix("content-length:") {
                        clen = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; clen];
                if clen > 0 {
                    rd.read_exact(&mut body).ok();
                }
                h.fetch_add(1, AtomicOrdering::SeqCst);
                let line = line.trim_end().to_string();
                let captured = format!("{line}||{auth}||{clen}||{}", String::from_utf8_lossy(&body));
                *l.lock().expect("假上游锁") = captured.clone();
                let resp_body: Vec<u8> = if cfg.echo { captured.into_bytes() } else { cfg.body.to_vec() };
                if let Some(d) = cfg.delay_before {
                    std::thread::sleep(d);
                }
                let mut w = inc;
                if let Some(parts) = &cfg.sse_parts {
                    let head = format!(
                        "HTTP/1.1 {} OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n{}\r\n",
                        cfg.status, cfg.extra_head
                    );
                    if w.write_all(head.as_bytes()).is_err() {
                        continue;
                    }
                    for p in parts {
                        if w.write_all(p).and_then(|_| w.flush()).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    if let Some(hold) = cfg.hold_after {
                        std::thread::sleep(hold);
                    }
                } else {
                    let head = format!(
                        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
                        cfg.status,
                        if cfg.status == 200 { "OK" } else { "Err" },
                        cfg.content_type,
                        resp_body.len(),
                        cfg.extra_head
                    );
                    let _ = w.write_all(head.as_bytes()).and_then(|_| w.write_all(&resp_body));
                }
                let _ = w.flush();
            }
        });
        (port, hits, last)
    }

    /// 已开即关的端口（拒连，克隆 proxy.rs dead_port）。
    fn dead_port() -> u16 {
        let lst = std::net::TcpListener::bind("127.0.0.1:0").expect("dead 绑定");
        lst.local_addr().expect("local").port()
    }

    // ────────────────────────── 全量表进程内服务（克隆 api.rs:321-414） ──────────────────────────

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = prelude::project_dir().join(format!("openai_relay_{tag}"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("selftest 目录");
        dir
    }

    /// 全量路由表（api::config_router → 含中继三条 + catch-all）挂环回 HTTP。
    async fn serve(
        tag: &str,
        port: u16,
        openai: Option<Arc<RwLock<OpenaiStore>>>,
    ) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        let dir = tmp_dir(tag);
        let st = prelude::AppState {
            identity: Identity { identity: "relay-test".to_string() },
            peers: Arc::new(RwLock::new(HashMap::new())),
            forwards: Arc::new(tokio::sync::Mutex::new(Forwards::new_with_path(dir.join("port.json")))),
            proxies: None,
            domains: Arc::new(DomainStore::new(
                dir.join("certs"),
                dir.join("ssldomain.json"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
            )),
            proxy_spawner: None,
            openai,
            openai_metrics: Arc::new(Metrics::default()),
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
        .expect("relay 环回绑定")
        .run();
        // 就绪轮询（有界 ≤5s）：connect + 一次真实 GET 200
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() && call(port, "GET", "/", &[], None).0 == 200 {
                return (st, dir, handle);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("relay 服务 5s 未就绪");
    }

    fn empty_store() -> Arc<RwLock<OpenaiStore>> {
        Arc::new(RwLock::new(OpenaiStore::new_with_path(
            prelude::project_dir().join("openai_relay_disposable.json"),
        )))
    }

    async fn route_on(store: &Arc<RwLock<OpenaiStore>>, url: &str, route: &str, model: &str) -> u32 {
        let mut st = store.write().await;
        let e = st.endpoint_add(url, CFG_KEY).expect("endpoint_add");
        st.route_add(route, vec![RouteTarget { endpoint: e.id, model: model.to_owned() }])
            .expect("route_add");
        e.id
    }

    /// 环回裸 HTTP（克隆 api.rs http() + chunked 解码）：返回 (状态, 小写头块, 体)。
    fn call(port: u16, method: &str, path: &str, extra: &[(&str, String)], body: Option<&str>) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("连接 relay");
        s.set_read_timeout(Some(Duration::from_millis(5000))).expect("超时");
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n");
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        match body {
            Some(b) => {
                req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n\r\n", b.len()));
                req.push_str(b);
            }
            None => req.push_str("\r\n"),
        }
        s.write_all(req.as_bytes()).expect("发送");
        let mut raw: Vec<u8> = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
        let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            // 未就绪窗口的空响应（api.rs http() 同款宽容）：状态 0 交断言面报可读错误
            return (0, String::new(), Vec::new());
        };
        let head = String::from_utf8_lossy(&raw[..sep]).to_ascii_lowercase();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let body_raw = &raw[sep + 4..];
        let body_out = if head.contains("transfer-encoding: chunked") {
            dechunk(body_raw)
        } else {
            body_raw.to_vec()
        };
        (status, head, body_out)
    }

    fn find_crlf(d: &[u8]) -> Option<usize> {
        d.windows(2).position(|w| w == b"\r\n")
    }

    fn dechunk(mut data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(pos) = find_crlf(data) {
            let Ok(n) = usize::from_str_radix(
                std::str::from_utf8(&data[..pos]).unwrap_or("").trim().split(';').next().unwrap_or(""),
                16,
            ) else {
                break;
            };
            if n == 0 {
                break;
            }
            data = &data[pos + 2..];
            if data.len() < n + 2 {
                break;
            }
            out.extend_from_slice(&data[..n]);
            data = &data[n + 2..];
        }
        out
    }

    async fn wait_reqs(m: &Metrics, want: u64, budget: Duration) -> bool {
        let ticks = (budget.as_millis() as u32 / 100).max(1);
        for _ in 0..ticks {
            if m.totals().reqs >= want {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        m.totals().reqs >= want
    }

    fn seg4(text: &str) -> Vec<&str> {
        text.splitn(4, "||").collect()
    }

    // ────────────────────────── 用例 ──────────────────────────

    #[ntex::test]
    async fn miss_404中文壳与空表同径_非503() {
        let store = empty_store();
        let (_st, dir, handle) = serve("miss", 18740, Some(Arc::clone(&store))).await;
        route_on(&store, "http://127.0.0.1:1/v1", "known-route", "real-m").await;
        let (code, _, body) = call(18740, "POST", "/v1/chat/completions", &[("Authorization", SENTINEL.into())], Some(r#"{"model":"gpt-x","messages":[]}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 404, "{text}");
        assert!(text.contains("模型 gpt-x 无路由"), "中文壳: {text}");
        assert!(text.contains(r#""type":"invalid_request_error""#) && text.contains(r#""code":"model_not_found""#), "{text}");
        // 空表 = 正常 A1 miss 路径（非 503 降级）
        let empty = empty_store();
        let (code, _, _) = call(18740, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"any"}"#));
        let _ = &empty;
        assert_eq!(code, 404, "空表仍 404 壳非 503");
        // 无 store → 503 中文壳
        handle.stop(true).await;
        let (_st2, dir2, handle2) = serve("none503", 18741, None).await;
        let (code, _, body) = call(18741, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"any"}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 503, "{text}");
        assert!(text.contains("AI 代理面不可用"), "{text}");
        handle2.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }

    #[ntex::test]
    async fn 坏JSON与缺model各400壳_unicode边界不误伤() {
        let (_st, dir, handle) = serve("badjson", 18742, Some(empty_store())).await;
        let (code, _, body) = call(18742, "POST", "/v1/chat/completions", &[], Some("not json {{"));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 400);
        assert!(text.contains(r#""code":"invalid_json""#) && text.contains("合法 JSON"), "{text}");
        let (code, _, body) = call(18742, "POST", "/v1/chat/completions", &[], Some(r#"{"messages":[]}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 400);
        assert!(text.contains("model"), "缺 model 400 壳: {text}");
        // unicode 边界合法体：多字节 content 正常解析（落 miss 404 而非 400）
        let (code, _, _) = call(
            18742,
            "POST",
            "/v1/chat/completions",
            &[],
            Some(r#"{"model":"🚀世界","messages":[{"role":"user","content":"中🚀文"}]}"#),
        );
        assert_eq!(code, 404, "unicode 合法 JSON 须过解析落到 miss");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 体超2MB_413中文壳() {
        let (_st, dir, handle) = serve("too_big", 18743, Some(empty_store())).await;
        let huge = " ".repeat(MAX_BODY_BYTES + 64); // JSON 顶层空白合法，但体量先行触限
        let (code, _, body) = call(18743, "POST", "/v1/chat/completions", &[], Some(&huge));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 413, "{text}");
        assert!(text.contains("超过") && text.contains(r#""code":"request_too_large""#), "{text}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn dead_port_502壳上游错误型() {
        let store = empty_store();
        let (_st, dir, handle) = serve("dead", 18744, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{}/v1", dead_port()), "gpt-a", "real-m").await;
        let (code, _, body) = call(18744, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 502, "{text}");
        assert!(text.contains("上游连接失败"), "{text}");
        assert!(text.contains(r#""type":"upstream_error""#) && text.contains(r#""code":"upstream_connect""#), "{text}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 注入300ms窗_静默上游504壳() {
        let (be, _, _) = fake_upstream(FakeCfg { silent: true, ..Default::default() });
        let store = empty_store();
        let (_st, dir, handle) = serve("timeout", 18745, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        set_header_timeout(Duration::from_millis(300));
        let (code, _, body) = call(18745, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        reset_header_timeout();
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 504, "{text}");
        assert!(text.contains("超时"), "{text}");
        assert!(text.contains(r#""type":"upstream_error""#) && text.contains(r#""code":"upstream_timeout""#), "{text}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn model改写_凭证替换_URL防双缀_query透传与计量() {
        let (be, hits, last) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store();
        let (st, dir, handle) = serve("echo", 18746, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-gpt-9").await;
        let (code, _, body) = call(
            18746,
            "POST",
            "/v1/chat/completions?tag=x1",
            &[("Authorization", SENTINEL.into())],
            Some(std::str::from_utf8(PROMPT_BODY).unwrap()),
        );
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 200, "{text}");
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 1);
        let _ = &last;
        // 上游收到（echo 回显）：请求行 = <配置 url 前缀>/chat/completions?query（防 /v1/v1 双缀）
        assert!(text.contains("POST /v1/chat/completions?tag=x1"), "请求行: {text}");
        assert!(!text.contains("/v1/v1/"), "双缀回归: {text}");
        // Authorization 替换（客户端哨兵键不透传；上游收配置键）
        assert!(text.contains(&format!("Bearer {CFG_KEY}")), "配置键注入: {text}");
        assert!(!text.contains("client-sentinel"), "客户端 Authorization 泄漏: {text}");
        // model 改写生效（回显体含真实名、无路由名）
        assert!(text.contains(r#""model":"real-gpt-9""#), "model 改写: {text}");
        assert!(!text.contains(r#""model":"gpt-a""#), "旧模型名残留: {text}");
        // 非流整读计量：假上游 200 无 usage → tokenizer/字节兜底 + 字节轴
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert!(t.in_bytes > 0 && t.out_bytes > 0);
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn stream无options注入include_usage且CL恒等_false不注入() {
        let (be, _, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store();
        let (_st, dir, handle) = serve("inject", 18747, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (code, _, body) = call(
            18747,
            "POST",
            "/v1/chat/completions",
            &[],
            Some(r#"{"model":"gpt-a","stream":true,"messages":[]}"#),
        );
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 200, "{text}");
        let seg = seg4(&text);
        assert_eq!(seg.len(), 4, "echo 四段: {text}");
        assert!(seg[3].contains(r#""stream_options":{"include_usage":true}"#), "注入缺失: {}", seg[3]);
        assert_eq!(
            seg[2].parse::<usize>().expect("上游收到的 Content-Length 是数字"),
            seg[3].len(),
            "改写后 CL 必须 == 实际发出字节（段3 CL / 段4 体长）"
        );
        // 客户端显式 include_usage:false → 尊重不注入（原样保留）
        let (code, _, body) = call(
            18747,
            "POST",
            "/v1/chat/completions",
            &[],
            Some(r#"{"model":"gpt-a","stream":true,"stream_options":{"include_usage":false}}"#),
        );
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 200);
        assert!(text.contains(r#""include_usage":false"#), "显式 false 被改写: {text}");
        assert_eq!(text.match_indices("stream_options").count(), 1, "不得二次注入: {text}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 上游400体原样透传_不被壳包裹() {
        const RAW: &[u8] = r#"{"error":{"message":"上游说不行","type":"provider_error"},"request_id":"raw-400"}"#.as_bytes();
        let (be, _, _) = fake_upstream(FakeCfg { status: 400, body: RAW, ..Default::default() });
        let store = empty_store();
        let (st, dir, handle) = serve("passthru", 18748, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (code, head, body) = call(18748, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 400, "{head}");
        assert_eq!(body, RAW, "上游 4xx 体必须逐字节原样");
        assert!(head.contains("content-type: application/json"), "上游头透传: {head}");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "透传请求同样落账");
        assert_eq!(t.out_bytes, RAW.len() as u64);
        assert_eq!(t.estimated_count, 1, "错误体无 usage → 字节兜底 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn SSE端到端字节恒等_头注入_usage计量() {
        let fx = fixture_sse();
        let mid = fx.windows(5).position(|w| w == b"usage").expect("夹具含 usage") + 2;
        let parts = vec![fx[..EV1.len()].to_vec(), fx[EV1.len()..mid].to_vec(), fx[mid..].to_vec()];
        let (be, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(parts),
            content_type: "text/event-stream",
            ..Default::default()
        });
        let store = empty_store();
        let (st, dir, handle) = serve("sse", 18749, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (code, head, body) = call(
            18749,
            "POST",
            "/v1/chat/completions",
            &[],
            Some(r#"{"model":"gpt-a","stream":true,"messages":[]}"#),
        );
        assert_eq!(code, 200);
        assert_eq!(body, fx, "客户端所收 == 假上游所发（含末块+[DONE]）");
        assert!(head.contains("content-type: text/event-stream"), "{head}");
        assert!(head.contains("cache-control: no-cache"), "缺省注入 no-cache: {head}");
        assert!(head.contains("x-accel-buffering: no"), "缺省注入反缓冲: {head}");
        // 流终路径：usage 末块三值直采、不标 estimated
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert_eq!((t.prompt_tokens, t.completion_tokens, t.total_tokens), (11, 7, 18), "usage 三值落账: {t:?}");
        assert_eq!(t.estimated_count, 0);
        assert_eq!(t.out_bytes, fx.len() as u64, "直通字节轴");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn SSE上游自有缓存头不被覆写() {
        let (be, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec(), EV_DONE.to_vec()]),
            content_type: "text/event-stream",
            extra_head: "Cache-Control: max-age=7\r\n",
            ..Default::default()
        });
        let store = empty_store();
        let (_st, dir, handle) = serve("sse_hdr", 18750, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (code, head, _) = call(18750, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a","stream":true}"#));
        assert_eq!(code, 200);
        assert!(head.contains("cache-control: max-age=7"), "上游自有头保留: {head}");
        assert!(!head.contains("max-age=7\r\nmax-age") && head.match_indices("cache-control").count() == 1, "不得双头: {head}");
        assert!(head.contains("x-accel-buffering: no"), "缺省项仍注入: {head}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn SSE无usage_stream终走tokenizer不标estimated() {
        let (be, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec(), EV2.to_vec(), EV_DONE.to_vec()]),
            content_type: "text/event-stream",
            ..Default::default()
        });
        let store = empty_store();
        let (st, dir, handle) = serve("sse_tok", 18751, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (code, _, _) = call(18751, "POST", "/v1/chat/completions", &[], Some(std::str::from_utf8(PROMPT_BODY).unwrap()));
        assert_eq!(code, 200);
        let t = st.openai_metrics.totals();
        let want_p = usage::token_count("你好世界\n").expect("词表内嵌");
        let want_c = usage::token_count("你好，世界").expect("词表内嵌");
        assert_eq!(t.reqs, 1);
        assert_eq!((t.prompt_tokens, t.completion_tokens), (want_p, want_c), "delta 累积 tokenizer: {t:?}");
        assert_eq!(t.estimated_count, 0, "tokenizer 在场不标 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn catchall_深路径与任意方法404壳跨斜杠() {
        let (_st, dir, handle) = serve("catchall", 18752, Some(empty_store())).await;
        let (code, _, body) = call(18752, "POST", "/v1/foo/bar", &[], Some(r#"{"model":"x"}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 404, "{text}");
        assert!(text.contains("未知路径") && text.contains("/v1/foo/bar"), "跨斜杠 catch-all: {text}");
        assert!(text.contains(r#""type":"invalid_request_error""#) && text.contains(r#""code":"unknown_path""#), "{text}");
        let (code, _, _) = call(18752, "GET", "/v1/whatever/deep", &[], None);
        assert_eq!(code, 404, "GET 亦落壳");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn drop早断终账_流终已记Drop不重记() {
        // Drop 路径：消费两 chunk 即弃（客户端断连/上游早断的确定性替身）
        let m = Arc::new(Metrics::default());
        let parts: Vec<Result<Bytes, PayloadError>> =
            vec![Ok(Bytes::from(EV1)), Ok(Bytes::from(EV2)), Ok(Bytes::from(EV_USAGE)), Ok(Bytes::from(EV_DONE))];
        let mut body = SseBody::new(
            TeeParser::new(futures_util::stream::iter(parts)),
            Arc::clone(&m),
            PROMPT_BODY.to_vec(),
            40,
        );
        assert!(body.next().await.is_some());
        assert!(body.next().await.is_some());
        drop(body);
        let t = m.totals();
        assert_eq!(t.reqs, 1, "Drop 路径必须终账");
        assert_eq!(t.estimated_count, 1, "中断且上游未报 usage → estimated");
        assert!(t.completion_tokens > 0 && t.total_tokens > 0, "中断 ≠ token 零记: {t:?}");
        assert_eq!(t.in_bytes, 40);
        // 流终路径：usage 直采；随后 Drop 至多一次
        let m2 = Arc::new(Metrics::default());
        let parts2: Vec<Result<Bytes, PayloadError>> =
            vec![Ok(Bytes::from(EV1)), Ok(Bytes::from(EV2)), Ok(Bytes::from(EV_USAGE)), Ok(Bytes::from(EV_DONE))];
        let mut b2 = SseBody::new(TeeParser::new(futures_util::stream::iter(parts2)), Arc::clone(&m2), PROMPT_BODY.to_vec(), 40);
        while b2.next().await.is_some() {}
        let t2 = m2.totals();
        assert_eq!(t2.reqs, 1);
        assert_eq!((t2.prompt_tokens, t2.completion_tokens, t2.total_tokens), (11, 7, 18), "流终 usage: {t2:?}");
        assert_eq!(t2.estimated_count, 0, "流终 usage 路径不标 estimated");
        drop(b2);
        assert_eq!(m2.totals().reqs, 1, "流终已记 → Drop 不重记（幂等）");
    }

    #[ntex::test]
    async fn 客户端断连_半流中止仍落账不panic() {
        let (be, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec(), EV2.to_vec()]),
            content_type: "text/event-stream",
            hold_after: Some(Duration::from_millis(1500)), // 上游吊链不早终 → 唯一终账路 = 断连 Drop
            ..Default::default()
        });
        let store = empty_store();
        let (st, dir, handle) = serve("disconnect", 18753, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let mut s = TcpStream::connect(("127.0.0.1", 18753)).expect("连接");
        s.set_read_timeout(Some(Duration::from_millis(5000))).ok();
        let req_body = r#"{"model":"gpt-a","stream":true,"messages":[]}"#;
        s.write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{req_body}",
                req_body.len()
            )
            .as_bytes(),
        )
        .expect("发送");
        let mut buf = [0u8; 4096];
        let n = s.read(&mut buf).expect("首块到达");
        assert!(n > 0, "断连前已见流字节");
        drop(s); // 客户早断
        assert!(wait_reqs(&st.openai_metrics, 1, Duration::from_millis(4000)).await, "断连后必须终账");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert!(t.in_bytes > 0 && t.out_bytes > 0, "断连不落零字节: {t:?}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn CRUD中途变更_在途请求跑克隆快照() {
        let (be, _, _) = fake_upstream(FakeCfg {
            delay_before: Some(Duration::from_millis(300)), // 响应头前留变更窗
            echo: true,
            ..Default::default()
        });
        let store = empty_store();
        let (_st, dir, handle) = serve("inflight", 18754, Some(Arc::clone(&store))).await;
        let eid = route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let store2 = Arc::clone(&store);
        let caller = std::thread::spawn(move || call(18754, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#)));
        tokio::time::sleep(Duration::from_millis(100)).await;
        // 在途删路由+删端点（在途请求持克隆快照，须无感续航）
        {
            let mut st = store2.write().await;
            assert!(st.route_remove("gpt-a"), "配置变更窗内路由在表");
            st.endpoint_remove(eid).expect("清引用后端点可删");
        }
        let (code, _, body) = caller.join().expect("线程收尾");
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 200, "端点中途被删在途不受影响: {text}");
        assert!(text.contains("POST /v1/chat/completions"), "echo 回显: {text}");
        // 删后新请求落 404 miss 壳
        let (code, _, _) = call(18754, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 404, "路由删后新请求 miss");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn embeddings路径参数化_usage无completion按零计() {
        const EMB: &[u8] = br#"{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.5]}],"model":"real-emb","usage":{"prompt_tokens":5,"total_tokens":5}}"#;
        let (be, _, last) = fake_upstream(FakeCfg { body: EMB, ..Default::default() });
        let store = empty_store();
        let (st, dir, handle) = serve("embed", 18755, Some(Arc::clone(&store))).await;
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "emb-a", "real-emb").await;
        let (code, _, body) = call(18755, "POST", "/v1/embeddings", &[], Some(r#"{"model":"emb-a","input":"hi"}"#));
        assert_eq!(code, 200);
        assert_eq!(body, EMB, "embeddings 响应原样重发");
        let last = last.lock().expect("假上游锁").clone();
        assert!(last.starts_with("POST /v1/embeddings"), "路径参数化: {last}");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert_eq!((t.prompt_tokens, t.completion_tokens, t.total_tokens), (5, 0, 5), "无 completion 按 0 计: {t:?}");
        assert_eq!(t.estimated_count, 0, "usage 在场不 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    #[ignore = "真面 QA：python3 SSE 上游 + 全量 App（手动/证据采集专用）"]
    async fn qa_真面SSE演示_python上游与计量对账() {
        use std::process::{Command, Stdio};
        let (st, dir, handle) = serve("qa_sse", 18760, Some(empty_store())).await;
        let store = st.openai.clone().expect("QA 装配含 store");
        // python3 假上游：POST 任意路径回固定 SSE（两条 delta + usage 末块 + [DONE]）
        let mut child = Command::new("python3")
            .arg("-c")
            .arg(QA_PY)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("python3 假上游启动");
        let py_port: u16 = {
            let mut rd = BufReader::new(child.stdout.take().expect("stdout 管道"));
            let mut s = String::new();
            rd.read_line(&mut s).expect("读端口行");
            s.trim().parse().expect("端口号")
        };
        route_on(&store, &format!("http://127.0.0.1:{py_port}/v1"), "qa-gpt", "qa-real").await;
        let (code, head, body) = call(18760, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"qa-gpt","stream":true}"#));
        println!("QA_STATUS={code}");
        println!("QA_HEAD={head}");
        println!("QA_BODY_BYTES={}", body.len());
        println!("QA_BODY={}", String::from_utf8_lossy(&body));
        // 二次请求（非流 JSON echo 形态由 python 上游同形承接）后打印计量快照
        let snap = st.openai_metrics.snapshot();
        println!(
            "QA_METRICS totals={} window={} estimated_count={}",
            serde_json::to_string(&snap.totals).expect("totals json"),
            serde_json::to_string(&snap.window).expect("window json"),
            snap.totals.estimated_count
        );
        assert_eq!(code, 200);
        assert_eq!(st.openai_metrics.totals().total_tokens, 18, "假上游 usage 对账");
        // 清理收据：kill python + 停服务 + 删 selftest 目录
        child.kill().expect("python 清理");
        let status = child.wait().expect("python 收尾");
        println!("QA_PYTHON_CLEANUP={status}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
        println!("QA_CLEANUP_DIR_REMOVED={}", !dir.exists());
    }

    // ────────────────────────── ⓪ Bearer 授权（装配包 2；cfg 缝注入） ──────────────────────────

    /// relay.enabled=true + 单 token {name:"t1", token:"sk-test"}（§5-R3 形态）。
    fn bearer_cfg() -> AuthCfg {
        AuthCfg {
            relay: crate::auth::RelayCfg {
                enabled: true,
                tokens: vec![crate::auth::RelayToken {
                    name: "t1".into(),
                    token: "sk-test".into(),
                }],
            },
            ..AuthCfg::default()
        }
    }

    /// 无服务端进程内 AppState（handler 主链直驱）。
    fn unit_state(tag: &str, openai: Option<Arc<RwLock<OpenaiStore>>>) -> (prelude::AppState, PathBuf) {
        let dir = tmp_dir(tag);
        let st = prelude::AppState {
            identity: Identity { identity: "relay-gate-test".to_string() },
            peers: Arc::new(RwLock::new(HashMap::new())),
            forwards: Arc::new(tokio::sync::Mutex::new(Forwards::new_with_path(dir.join("port.json")))),
            proxies: None,
            domains: Arc::new(DomainStore::new(
                dir.join("certs"),
                dir.join("ssldomain.json"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
            )),
            proxy_spawner: None,
            openai,
            openai_metrics: Arc::new(Metrics::default()),
        };
        (st, dir)
    }

    fn resp_body_text(resp: &mut web::HttpResponse) -> String {
        use ntex::http::body::{Body, ResponseBody};
        match resp.take_body() {
            ResponseBody::Body(Body::Bytes(b)) | ResponseBody::Other(Body::Bytes(b)) => {
                String::from_utf8(b.to_vec()).expect("utf-8 body")
            }
            ResponseBody::Body(Body::Empty | Body::None)
            | ResponseBody::Other(Body::Empty | Body::None) => String::new(),
            _ => panic!("测试响应应为 Bytes/空形态"),
        }
    }

    #[ntex::test]
    async fn Bearer缺失或错token_401_OpenAI壳不触上游() {
        let (be, hits, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store();
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-m").await;
        let (st, dir) = unit_state("bearer", Some(Arc::clone(&store)));
        let cfg = bearer_cfg();
        for (label, auth) in [("缺头", None), ("错token", Some("Bearer sk-nope"))] {
            let mut tr = ntex::web::test::TestRequest::post().uri("/v1/chat/completions");
            if let Some(a) = auth {
                tr = tr.header(AUTHORIZATION, a);
            }
            let (req, payload, _) = tr
                .payload(r#"{"model":"gpt-a","messages":[]}"#)
                .to_http_parts();
            let mut resp = relay_with("chat/completions", &st, req, web::types::Payload(payload), &cfg).await;
            assert_eq!(resp.status(), 401, "{label}");
            assert_eq!(
                resp.headers().get(ntex::http::header::WWW_AUTHENTICATE).unwrap().to_str().unwrap(),
                "Bearer",
                "{label}"
            );
            let text = resp_body_text(&mut resp);
            assert!(
                text.contains(r#""type":"invalid_request_error""#)
                    && text.contains(r#""code":"invalid_api_key""#),
                "{label} 须 OpenAI 错误壳: {text}"
            );
        }
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 0, "门拒不触上游");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn Bearer正确token达既有主链_改写与凭证替换照常() {
        let (be, hits, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store();
        route_on(&store, &format!("http://127.0.0.1:{be}/v1"), "gpt-a", "real-gpt-9").await;
        let (st, dir) = unit_state("bearer_ok", Some(Arc::clone(&store)));
        let (req, payload, _) = ntex::web::test::TestRequest::post()
            .uri("/v1/chat/completions")
            .header(AUTHORIZATION, "Bearer sk-test")
            .payload(std::str::from_utf8(PROMPT_BODY).unwrap())
            .to_http_parts();
        let mut resp = relay_with("chat/completions", &st, req, web::types::Payload(payload), &bearer_cfg()).await;
        let text = resp_body_text(&mut resp);
        assert_eq!(resp.status(), 200, "{text}");
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 1, "过门后照常回源");
        assert!(text.contains(r#""model":"real-gpt-9""#), "model 改写照常: {text}");
        assert!(text.contains(&format!("Bearer {CFG_KEY}")), "配置键注入照常: {text}");
        assert_eq!(st.openai_metrics.totals().reqs, 1, "过门请求照常落账");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn relay关闭态_Pass直通_落既有miss路径() {
        // relay.enabled=false（缝注默认 cfg）→ 无 Authorization 不 401，
        // 行为与既往逐字一致：空表 miss 落 404 壳。
        let (st, dir) = unit_state("relay_off", Some(empty_store()));
        let (req, payload, _) = ntex::web::test::TestRequest::post()
            .uri("/v1/chat/completions")
            .payload(r#"{"model":"any"}"#)
            .to_http_parts();
        let resp = relay_with("chat/completions", &st, req, web::types::Payload(payload), &AuthCfg::default()).await;
        assert_eq!(resp.status(), 404, "关闭态须直通至 miss 路径");
        std::fs::remove_dir_all(&dir).ok();
    }

    const QA_PY: &str = r#"
import http.server, sys, threading
SSE = (b'data: {"choices":[{"delta":{"content":"QA-\\u4e2d\\u6587"}}]}\n\n'
       b'data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}\n\n'
       b'data: [DONE]\n\n')
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get('content-length', 0)))
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(SSE)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(('127.0.0.1', 0), H)
print(srv.server_address[1], flush=True)
srv.handle_request()
"#;
}
