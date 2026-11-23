//! /v1 中继服务层：路由池执行器 + 空闲升档 + 容灾链 + 共享 client + tee 直通 +
//! OpenAI 错误壳（计划 openai-pool-upscale Todo 2，蓝本 `http_proxy/proxy.rs`）。
//!
//! 语义（⓪..⑩，语义即法律）：
//! - ⓪ 顶部 Bearer 授权（调研 §5-R3）：`auth.json relay.enabled` 时 `Authorization:
//!   Bearer <t>` 与 token 集逐个常数时间比对，未命中 → 401（OpenAI 错误壳形态由
//!   auth 模块给出，本层不重壳）；disabled（缺省）= Pass(None) 直通，现网零回归；
//!   命中 token 名仅 `log::debug` 归因（计量按名归因 TODO 见落账处）；
//! - ① 请求体全缓冲 ≤ [`MAX_BODY_BYTES`]（超限 413 中文壳）→ serde 解析（失败 400 壳）；
//! - ② 取 `model` → RwLock 读**快照-克隆-放锁**（锁内零 I/O；在途请求跑克隆快照，
//!   端点中途被删不受影响）→ miss → 404 壳「模型 X 无路由」；链前错误（400 坏 JSON /
//!   缺 model、404 无路由、413 超限、503 降级、401）不入池、单发响应、不落账；
//! - ③ 请求预备（每请求一次）：`"stream":true` 且无 `stream_options` 键 → 注入
//!   `{"include_usage":true}`（客户端显式 `include_usage:false` 尊重不注入），**仅注入
//!   一次**；客户端 Authorization 绝不透传上游（A3 决议）、Host/逐跳头剔除；
//! - ④ 执行流（池按序，对每目标 T=(端点E, model)）：
//!   - ④.1 **升档探测**（仅当 E 配升档组）：组序 × 组内 RR（游标键 `(E, 组序)`，
//!     每成员恰一次）；空闲判定 = `gauge.try_admit(成员端点, 该端点 active_limit)`
//!     —— **并发闸仅在此路径生效**；准入→改写转发：成功=服务（`count_upscale`，
//!     guard 随响应生命周期）；Unavailable→guard 落、探下一候选；Rejected→即停透传
//!     [指令7]。**升档成员自身的升档/容灾不递归（一层）**。全成员不可用/无空闲 →
//!     `count_fallback` → ④.2。
//!   - ④.2 **基座强发**：`try_admit(E, 0)`（计数不受闸，loads 如实可超阈）转发 T。
//!   - ④.3 **容灾链**（仅当探测与基座均 Unavailable）：`cur=T.端点`；预算 = T 端点配置
//!     `failover_hops`（**按单链独立计数**）；`visited` 每链初始化含基座端点；循环
//!     ≤预算：`ptr=cur.failover`（`Option<RouteTarget>`，**指针自带 model**，容灾模型
//!     可递归容灾）；None→链尽；`ptr.endpoint` 已 visited→停（**环收敛**）；否则
//!     visited 插入、`cur=ptr.endpoint`、目标=(ptr.endpoint, ptr.model) 强发
//!     `try_admit(cur,0)`；成功=服务（`count_failover`）。
//!   - ④.4 链尽 → 池下一目标（visited/预算重新初始化；最坏总尝试 = 池长×(1+hops)）。
//! - ⑤ **失败分类器（单点 [`fail_once`]）**：`Unavailable` = 连接失败 / 头阶段超时
//!   （**每跳独立** [`header_timeout`] 窗，默认 30s，经 [`set_header_timeout`] 注入）/
//!   上游 5xx / 上游 429 / 本地 invalid_credential（配置缺陷可被池救）；`Rejected` =
//!   上游 4xx（非 429）→ **立即原样透传结束**（不进池下一目标、不升档回退、不计
//!   fallback，既有回归 `上游400体原样透传_不被壳包裹` 语义不变）。
//! - ⑥ **全池耗尽出壳**：最后观察 = 上游 5xx/429 → **原样透传该上游响应**（状态+头+
//!   体逐字节，不包裹）；否则本地壳（超时→504 / 连接败→502 / 凭证→500，
//!   type=upstream_error/api_error）。
//! - ⑦ 响应 hop-strip 集沿用 proxy.rs:31-36；`content-type` 含 text/event-stream →
//!   [`TeeParser`] 包装 payload → `streaming()`，上游缺 Cache-Control/X-Accel-Buffering
//!   时注入 no-cache/no；非流整读→重发（同时供 usage 提取）。SSE **出头后不回退**：
//!   流已开始直通后上游断流只透传收尾，不换目标重放。
//! - ⑧ **计量：每客户端请求恰一条 [`UsageRecord`](metrics::UsageRecord)**。服务成功
//!   → usage/完成侧文本/out_bytes 全取自**实际服务端点**的响应（SSE 沿用 TeeParser +
//!   finalize 机制；断流无 usage 且未见 `[DONE]` → 必标 estimated）；Rejected → 透传
//!   落账路径一条（不变）；全链耗尽未获服务 → 一条 bytes/4 兜底 record
//!   （estimated=true、out_bytes=0、in_bytes=最后一次尝试体长）。**failed-hop 的响应体
//!   只 log 不入账**（不 tokenize、不计 out_bytes、不增 estimated、reqs 不重复计）。
//!   准入 [`pool::Guard](super::pool::Guard)` 入响应生命周期：SseBody 随 Account
//!   Drop 释放、非流于 read_full 完成点释放、早败/换跳即时释放（三路径配平）。
//! - ⑨ 事件计数（[`Metrics::count_upscale`]/`count_failover`/`count_fallback`，
//!   独立于 record）：升档转发成功 / failover 跳成功承接 / 升档败退回基座各 +1。
//!   `GET /openai/metrics` 响应 additive 携带三计数（loads 视图由 api 层合成，
//!   本域零 store 依赖）。
//! - ⑩ catch-all `/v1/{_tail:.*}` → 404 OpenAI 中文壳（A6 闭环）。**ntex 按注册顺序
//!   匹配（无自动静态优先）——[`config_unknown_tail`] 必须是 config_router 中最后一条
//!   /v1 路由**，T4 的 `/v1/models` 等精确路由须插在 [`config_relay_routes`] 与其之间。
//!
//! 每跳独立规则：model 按目标改写（容灾指针自带 model）、CL 重算、Host 由目标 url
//! authority、Authorization=Bearer 目标 apikey。共享 [`Client`] thread-local 一次
//! 构建（openssl feature 下自带 TLS connector）。
//!
//! `AppState.openai` 为 None（T4 装配前的合法降级态）→ 503 中文壳；空表 = 正常 miss
//! 路径（404 壳），非 503。

use std::collections::HashSet;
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
use crate::openai_proxy::metrics::{Metrics, UsageRecord};
use crate::openai_proxy::pool;
use crate::openai_proxy::usage::{self, TeeParser};
use crate::openai_proxy::ResolvedTarget;
use crate::prelude::AppState;

/// 请求体全缓冲上限（超限 413 中文壳；计划钉死 2MB）。
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// 头阶段超时默认值（仅覆盖 连接+发送+响应头；⑧ 响应体流动后不再受窗约束）。
const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// 头阶段超时窗（毫秒）：生产 = 30s；测试经 [`set_header_timeout`] 注入短窗。
/// 全局单窗（镜像 proxy.rs `TlsSpawner::with_timeout` 语义）；窗改是进程级共享态，
/// 注入用例（set→call→reset）一律经测试面 `window_lock()` 全程序列化，防窗泄漏 /
/// 复原互踩打进并发用例（f3 收口：并行 harness 下曾观测跨用例串扰 flake）。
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

/// SSE 终账上下文：落账凭据（请求侧字节/原文）+ 至多一次门闩 + 在途准入守卫。
/// [`pool::Guard`] 随本结构进出：SseBody 正常终读后由服务层 Drop、客户断连由 abort
/// Drop —— 两条释放路径与早败路径（guard 在 fail_once 返回前落）共同构成三路径配平。
struct Account {
    metrics: Arc<Metrics>,
    /// 原始客户端请求体（usage 缺席时锁外 prompt_side 兜底分词用）。
    body: Vec<u8>,
    in_bytes: u64,
    done: bool,
    /// 本跳在途准入守卫（Drop 即对所属端点计数 −1，随响应生命周期）。
    _guard: pool::Guard,
}

/// ⑦⑧ SSE 直通体：TeeParser 逐 chunk 恒等直通（TTFB 零损伤），流终与 Drop 两路
/// 经 [`SseBody::finalize`] 幂等终账（至多一次；Drop 路或断流未见 `[DONE]` 且上游
/// 未报 usage → 必标 estimated——完成侧必然不完整）。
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
    fn new(
        tee: TeeParser<S>,
        metrics: Arc<Metrics>,
        body: Vec<u8>,
        in_bytes: u64,
        guard: pool::Guard,
    ) -> Self {
        SseBody { tee, account: Account { metrics, body, in_bytes, done: false, _guard: guard } }
    }

    /// 终账（幂等）：优先级 `usage > tokenizer > bytes/4` 由 T2 [`usage::resolve`] 裁决；
    /// Drop 路（客户端断连/上游早断）**或**流终但未见 `data: [DONE]`（上游出头断流，
    /// 直通不回退）且上游未报 usage → 强制 estimated=true（中断的完成侧必然不完整），
    /// 保证「中断 ≠ token 零记」。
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
        if upstream_usage.is_none() && (from_drop || !self.tee.saw_done()) {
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
    let Some(model) = doc.get("model").and_then(Value::as_str).map(str::to_owned) else {
        return shell(
            StatusCode::BAD_REQUEST,
            "请求体缺少 model 字段（400）".into(),
            "invalid_request_error",
            "missing_model",
        );
    };
    // ② 快照-克隆-放锁（锁内零 I/O；guard 随语句结束释放，克隆体锁外使用）。
    //    路由值 = 有序目标池（ResolvedPool），执行流 ④.1..④.4 见模块头。
    let snapshot = { store.read().await.snapshot() };
    let Some(route) = snapshot.routes.get(model.as_str()).cloned() else {
        return shell(
            StatusCode::NOT_FOUND,
            format!("模型 {model} 无路由（404）"),
            "invalid_request_error",
            "model_not_found",
        );
    };
    // ③ 请求预备（每请求一次）：缺省注入 include_usage（显式 false 尊重）+ 头预筛
    let wants_stream = doc.get("stream").is_some_and(|s| matches!(s, Value::Bool(true)));
    if wants_stream && !doc.contains_key("stream_options") {
        doc.insert("stream_options".into(), json!({ "include_usage": true }));
    }
    let mut shared_headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for (name, value) in req.headers() {
        let n = name.as_str();
        if !is_hop_header(n) && n != "host" && n != "authorization" {
            shared_headers.push((name.clone(), value.clone()));
        }
    }
    let shared = SharedReq { op, query: req.uri().query().map(|q| q.to_string()), headers: shared_headers };
    let gauge = &state.openai_loads;
    let metrics = &state.openai_metrics;
    let rule_of = |id: u32| snapshot.endpoints.iter().find(|e| e.id == id);
    // ⑤/⑥ 链上末位观察（耗尽出口形态与兜底 record 的 in_bytes 凭据）
    let mut last_fail: Option<ShellInfo> = None;
    let mut last_in_bytes: u64 = 0;
    // ④ 池按序执行（最坏总尝试 = 池长 × (1 + hops)）
    for t in &route.targets {
        // ④.1 升档探测（并发闸仅此路径生效；组序 × 组内 RR，每成员恰一次）
        if let Some(base_rule) = rule_of(t.endpoint_id).filter(|r| !r.upscale.is_empty()) {
            for (gi, group) in base_rule.upscale.iter().enumerate() {
                let cursor = gauge.rr_cursor(t.endpoint_id, gi);
                for _ in 0..group.len() {
                    let m = &group[cursor.next(group.len())];
                    let Some(mrule) = rule_of(m.endpoint) else { continue };
                    // 空闲判定 = 受闸准入（limit 取被转入端点自身配置；满员跳下一成员）
                    let Some(guard) = gauge.try_admit(m.endpoint, mrule.active_limit) else { continue };
                    let mt = ResolvedTarget {
                        endpoint_id: m.endpoint,
                        url: mrule.url.clone(),
                        apikey: mrule.apikey.clone(),
                        model: m.model.clone(),
                    };
                    match fail_once(&mt, &shared, &mut doc, &body, metrics, guard, &mut last_in_bytes).await {
                        Ok(resp) => {
                            metrics.count_upscale();
                            return resp;
                        }
                        // [指令7] 探测成员 4xx = 即停透传：不回退基座、不加 fallback
                        Err(Fail::Rejected(resp)) => return resp,
                        // 败跳不记末位观察：④.2 基座恒随后执行并覆写（或已 return）
                        Err(Fail::Unavailable(_)) => {}
                    }
                }
            }
            // 全成员不可用/无空闲 → 计退回，转 ④.2 基座强发
            metrics.count_fallback();
        }
        // ④.2 基座强发（limit=0 计数不受闸；loads 如实可超阈呈现）
        let hops = rule_of(t.endpoint_id).map_or(0, |r| r.failover_hops);
        let guard = gauge.try_admit(t.endpoint_id, 0).expect("limit=0 恒准入");
        match fail_once(t, &shared, &mut doc, &body, metrics, guard, &mut last_in_bytes).await {
            Ok(resp) => return resp,
            Err(Fail::Rejected(resp)) => return resp,
            Err(Fail::Unavailable(s)) => {
                last_fail = Some(s);
                // ④.3 容灾链：预算/visited 按单链独立；visited 初始化含基座（自指即断）
                let mut visited: HashSet<u32> = HashSet::new();
                visited.insert(t.endpoint_id);
                let mut cur = t.endpoint_id;
                for _ in 0..hops {
                    let Some(ptr) = rule_of(cur).and_then(|r| r.failover.clone()) else { break };
                    if !visited.insert(ptr.endpoint) {
                        break; // 环收敛：已走过即停
                    }
                    let Some(crule) = rule_of(ptr.endpoint) else { break };
                    cur = ptr.endpoint;
                    let hop_t = ResolvedTarget {
                        endpoint_id: cur,
                        url: crule.url.clone(),
                        apikey: crule.apikey.clone(),
                        model: ptr.model, // 容灾指针自带 model（可递归容灾）
                    };
                    let g = gauge.try_admit(cur, 0).expect("limit=0 恒准入");
                    match fail_once(&hop_t, &shared, &mut doc, &body, metrics, g, &mut last_in_bytes).await {
                        Ok(resp) => {
                            metrics.count_failover();
                            return resp;
                        }
                        Err(Fail::Rejected(resp)) => return resp,
                        Err(Fail::Unavailable(s2)) => last_fail = Some(s2),
                    }
                }
                // ④.4 链尽 → 池下一目标（visited/预算随下一轮重新初始化）
            }
        }
    }
    // ⑤ 全池耗尽：恰一条兜底 record（tokens bytes/4、estimated、out_bytes=0、
    //    in_bytes=最后一次尝试体长；failed-hop 字节不入账、错误体不分词、reqs 计请求）
    metrics.record(&UsageRecord {
        prompt_tokens: last_in_bytes / 4,
        completion_tokens: Some(0),
        total_tokens: last_in_bytes / 4,
        in_bytes: last_in_bytes,
        out_bytes: 0,
        estimated: true,
    });
    // ⑥ 末位观察出响应：上游 5xx/429 原样透传，否则本地壳
    exhaustion_shell(last_fail)
}

/// 单点失败分类（模块头 ⑤）：`fail_once` 本跳未获服务时的两路结局。
enum Fail {
    /// 暂不可用（连接败 / 头超时 / 上游 5xx / 上游 429 / 本地凭证非法）→ 可被池救。
    Unavailable(ShellInfo),
    /// 上游 4xx（非 429）：成品响应（已按透传路径落账）原样结束——不进池下一目标、
    /// 不升档回退、不计 fallback。
    Rejected(web::HttpResponse),
}

/// 链耗尽出口形态凭据（模块头 ⑥）：末位观察为上游错误体时逐字节原样透传，
/// 否则按类别出本地壳。
enum ShellInfo {
    /// 上游 5xx/429：状态 + hop-strip 后响应头 + 整读体（只 log 不入账）。
    Upstream { status: StatusCode, headers: Vec<(HeaderName, HeaderValue)>, body: Vec<u8> },
    /// 头阶段超时（该跳独立窗到期）。
    Timeout,
    /// 连接失败。
    Connect,
    /// 本地凭证含头值非法字符（配置缺陷，可被池救）。
    Credential,
}

/// 全跳共享的请求侧数据（一次抽取）：上游路径尾 + query + 预筛头集
/// （已剔逐跳头 / Host / 客户端 Authorization）。
struct SharedReq {
    op: &'static str,
    query: Option<String>,
    headers: Vec<(HeaderName, HeaderValue)>,
}

/// ⑥ 池耗尽出口：末位观察 = 上游 5xx/429 → 状态+头+体原样透传；否则本地壳
/// （超时 504 / 凭证 500 / 连接败 502；None 防御态按连接败出壳）。
fn exhaustion_shell(last: Option<ShellInfo>) -> web::HttpResponse {
    match last {
        Some(ShellInfo::Upstream { status, headers, body }) => {
            let mut ob = web::HttpResponse::builder(status);
            for (name, value) in headers {
                ob.set_header(name, value);
            }
            ob.body(body)
        }
        Some(ShellInfo::Timeout) => shell(
            StatusCode::GATEWAY_TIMEOUT,
            format!("上游响应超时（504，头阶段 {:?} 窗）", header_timeout()),
            "upstream_error",
            "upstream_timeout",
        ),
        Some(ShellInfo::Credential) => shell(
            StatusCode::INTERNAL_SERVER_ERROR,
            "端点凭证含非法字符（500）".into(),
            "api_error",
            "invalid_credential",
        ),
        Some(ShellInfo::Connect) | None => shell(
            StatusCode::BAD_GATEWAY,
            "上游连接失败（502）".into(),
            "upstream_error",
            "upstream_connect",
        ),
    }
}

/// 单跳转发（模块头 ②.5/③/④/⑤/⑦/⑧）：model 按目标改写（容灾指针自带 model）→
/// 整实体重序列化（CL 重算）→ Host 由目标 url authority → Authorization=Bearer 目标
/// apikey（F2 V-1 纵深同前）→ 该跳独立头阶段窗 → 分类返回。
/// `guard`：本跳在途准入守卫——SSE 随 [`SseBody`] 生命周期落、非流于整读完成点落、
/// 一切失败路径随本函数返回立即落（三路径配平，模块头 ⑧）。
/// `last_in_bytes`：本跳改写后体长（池耗尽兜底 record 的 in_bytes 凭据）。
async fn fail_once(
    target: &ResolvedTarget,
    shared: &SharedReq,
    doc: &mut serde_json::Map<String, Value>,
    client_body: &[u8],
    metrics: &Arc<Metrics>,
    guard: pool::Guard,
    last_in_bytes: &mut u64,
) -> Result<web::HttpResponse, Fail> {
    // ③ 每跳改写：model 换目标真实名；重序列化（紧凑形；整实体发送 → CL 由体量重算）
    doc.insert("model".into(), Value::String(target.model.clone()));
    let upstream_body = serde_json::to_string(doc).expect("Map 源自合法 JSON，序列化不失败");
    let in_bytes = upstream_body.len() as u64;
    *last_in_bytes = in_bytes;
    // ②.5 上游 URL：base 去尾斜杠 + 剥 /v1 前缀的路径尾（防双缀）+ query 照蓝本拼接
    let base = target.url.trim_end_matches('/');
    let url = match &shared.query {
        Some(q) => format!("{base}/{}?{q}", shared.op),
        None => format!("{base}/{}", shared.op),
    };
    // ④ 共享 client + 头直拷（预筛集）+ Host/凭证按目标重建
    let client = shared_client();
    let mut rb = client.request(Method::POST, url.as_str());
    for (name, value) in &shared.headers {
        rb.headers_mut().append(name.clone(), value.clone());
    }
    // 上游 Host 恒由目标 url 的权威域派生（客户端 Host 不泄漏；SNI 由 ntex 按 URL 处理）
    let authority = target
        .url
        .split_once("://")
        .map_or_else(String::new, |(_, rest)| rest.split('/').next().unwrap_or_default().to_string());
    if let Ok(hv) = HeaderValue::try_from(authority.as_str()) {
        rb.headers_mut().insert(HOST, hv);
    }
    // apikey 头值纵深（F2 V-1）：store 校验 + load_from skip 已拒非法字符，此处
    // match 兜住任意配置来路 → 本跳 Unavailable（凭证缺陷可被池救，模块头 ⑤）。
    match HeaderValue::from_shared(Bytes::from(format!("Bearer {}", target.apikey))) {
        Ok(hv) => {
            rb.headers_mut().insert(AUTHORIZATION, hv);
        }
        Err(_) => return Err(Fail::Unavailable(ShellInfo::Credential)),
    }
    // ⑤ 该跳独立头阶段超时窗 + 错误映射
    let sent = tokio::time::timeout(header_timeout(), rb.send_body(Bytes::from(upstream_body.into_bytes()))).await;
    let res = match sent {
        Err(_elapsed) => return Err(Fail::Unavailable(ShellInfo::Timeout)),
        Ok(Err(e)) if matches!(&*e, ClientError::Timeout) => {
            return Err(Fail::Unavailable(ShellInfo::Timeout));
        }
        Ok(Err(_)) => return Err(Fail::Unavailable(ShellInfo::Connect)),
        Ok(Ok(res)) => res,
    };
    let status = StatusCode::from_u16(res.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let upstream_headers = res.headers();
    let sse = upstream_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"));
    let mut ob = web::HttpResponse::builder(status);
    let mut kept: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for (name, value) in upstream_headers {
        if !is_hop_header(name.as_str()) {
            ob.set_header(name.clone(), value.clone());
            kept.push((name.clone(), value.clone()));
        }
    }
    // ⑤ Rejected：上游 4xx（非 429）→ 即停原样透传 + 既有透传落账路径一条
    if status.is_client_error() && status.as_u16() != 429 {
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
        metrics.record(&rec);
        return Err(Fail::Rejected(ob.body(resp_body)));
    }
    // ⑤ Unavailable：上游 5xx / 429 → 体整读只 log 不入账（failed-hop 字节不入账）
    if status.is_server_error() || status.as_u16() == 429 {
        let resp_body = read_full(res.take_payload()).await;
        log::warn!(
            "[relay] 上游暂不可用（可切换）: endpoint={} status={} body_bytes={}",
            target.endpoint_id,
            status.as_u16(),
            resp_body.len()
        );
        return Err(Fail::Unavailable(ShellInfo::Upstream { status, headers: kept, body: resp_body }));
    }
    // ⑦ 获服务：SSE → tee 直通（guard 入 Account 随响应生命周期，流终/Drop 双路释放）
    if sse {
        if !res.headers().contains_key(CACHE_CONTROL) {
            ob.set_header(CACHE_CONTROL, "no-cache");
        }
        if !res.headers().contains_key(X_ACCEL_BUFFERING) {
            ob.set_header(X_ACCEL_BUFFERING, "no");
        }
        let tee = TeeParser::new(res.take_payload());
        return Ok(ob.streaming(SseBody::new(
            tee,
            Arc::clone(metrics),
            client_body.to_vec(),
            in_bytes,
            guard,
        )));
    }
    // 非流：整读重发（供 usage 提取）；read_full 完成点即 guard 释放点
    let resp_body = read_full(res.take_payload()).await;
    let out_bytes = resp_body.len() as u64;
    let extracted = usage::extract_usage(&resp_body);
    let completion = if extracted.is_some() { None } else { completion_text_json(&resp_body) };
    let prompt_text = if extracted.is_some() { String::new() } else { usage::prompt_side(client_body) };
    let rec = usage::resolve(
        extracted,
        &prompt_text,
        usage::CompletionSide { text: completion.as_deref(), bytes: out_bytes },
        in_bytes,
        out_bytes,
    );
    metrics.record(&rec);
    drop(guard);
    Ok(ob.body(resp_body))
}

/// POST `/v1/chat/completions` — 功能：中继到端点池上游 `chat/completions`
/// （主链 [`relay`]，池执行/升档/容灾/改写/透传/计量语义见模块头 ⓪..⑩）。
/// 请求：JSON 对象体 ≤2MB，`model`:str 必填（= 路由名，每跳改写为目标真实名，
/// 其余字段透传）；query 原样拼接上游；客户端 Authorization 不透传、逐跳换目标配置键。
/// 响应：获服务 = 上游状态+体透传（SSE tee 直通）；上游 4xx（非429）即停透传；
/// 全池耗尽 = 末位上游 5xx/429 原样透传或本地壳：400 invalid_json/missing_model、
/// 413 request_too_large、404 model_not_found、502 upstream_connect、504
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

    /// 窗改用例的过程级锁（f3 收口）：`HEADER_TIMEOUT_MS` 是进程级单窗，并行 harness
    /// 允许他用例在 set→call 间读到短窗或被并发复原互踩。所有改窗用例全程持有本锁，
    /// set→call→reset 全序列化。tokio 异步锁：跨 await 持锁是本用例的常态（全程持有），
    /// 且无中毒态——持锁者 panic 由 Guard::Drop 放锁，序列化语义自愈。
    async fn window_lock() -> tokio::sync::MutexGuard<'static, ()> {
        static WINDOW: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        WINDOW.lock().await
    }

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
            net: Arc::new(tokio::sync::Mutex::new(crate::net_store::Net::empty_over(
                dir.join("net.json"),
            ))),
            domains: Arc::new(DomainStore::new(
                dir.join("certs"),
                dir.join("ssldomain.json"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
            )),
            proxy_spawner: None,
            openai,
            openai_metrics: Arc::new(Metrics::default()),
            openai_loads: pool::LoadGauge::new(),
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
        // 就绪轮询（有界 ≤5s）：connect + 一次真实 GET 200。探针挂 `/devices`
        //（恒 200 空数组、零状态耦合）；`/` 自 261123 起恒 303 不可作就绪信号。
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() && call(port, "GET", "/devices", &[], None).0 == 200 {
                return (st, dir, handle);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("relay 服务 5s 未就绪");
    }

    /// 空存储夹具：落 serve()/unit_state() 的 per-test 目录内（测试产物不得落真实 config 目录，夹具随 per-test 目录整体清理）。
    /// tag 须与同用例 serve()/unit_state() 的 tag 一致；新建目录仅作防御，serve()/unit_state() 会先清后建同一路径。
    fn empty_store(tag: &str) -> Arc<RwLock<OpenaiStore>> {
        let dir = prelude::project_dir().join(format!("openai_relay_{tag}"));
        std::fs::create_dir_all(&dir).ok();
        Arc::new(RwLock::new(OpenaiStore::new_with_path(dir.join("store.json"))))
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
        let store = empty_store("miss");
        let (_st, dir, handle) = serve("miss", 18740, Some(Arc::clone(&store))).await;
        route_on(&store, "http://127.0.0.1:1/v1", "known-route", "real-m").await;
        let (code, _, body) = call(18740, "POST", "/v1/chat/completions", &[("Authorization", SENTINEL.into())], Some(r#"{"model":"gpt-x","messages":[]}"#));
        let text = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(code, 404, "{text}");
        assert!(text.contains("模型 gpt-x 无路由"), "中文壳: {text}");
        assert!(text.contains(r#""type":"invalid_request_error""#) && text.contains(r#""code":"model_not_found""#), "{text}");
        // 空表 = 正常 A1 miss 路径（非 503 降级）
        let empty = empty_store("miss");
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
        let (_st, dir, handle) = serve("badjson", 18742, Some(empty_store("badjson"))).await;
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
        let (_st, dir, handle) = serve("too_big", 18743, Some(empty_store("too_big"))).await;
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
        let store = empty_store("dead");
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
        let _w = window_lock().await;
        let (be, _, _) = fake_upstream(FakeCfg { silent: true, ..Default::default() });
        let store = empty_store("timeout");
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
        let store = empty_store("echo");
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
        let store = empty_store("inject");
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
        let store = empty_store("passthru");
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
        let store = empty_store("sse");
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
        let store = empty_store("sse_hdr");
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
        let store = empty_store("sse_tok");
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
        let (_st, dir, handle) = serve("catchall", 18752, Some(empty_store("catchall"))).await;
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
        let gauge = pool::LoadGauge::new();
        let parts: Vec<Result<Bytes, PayloadError>> =
            vec![Ok(Bytes::from(EV1)), Ok(Bytes::from(EV2)), Ok(Bytes::from(EV_USAGE)), Ok(Bytes::from(EV_DONE))];
        let mut body = SseBody::new(
            TeeParser::new(futures_util::stream::iter(parts)),
            Arc::clone(&m),
            PROMPT_BODY.to_vec(),
            40,
            gauge.try_admit(1, 0).expect("准入"),
        );
        assert!(body.next().await.is_some());
        assert!(body.next().await.is_some());
        assert_eq!(gauge.active(1), 1, "在流期间 guard 占位在途");
        drop(body);
        assert_eq!(gauge.active(1), 0, "Drop 路 guard 随 SseBody 释放");
        let t = m.totals();
        assert_eq!(t.reqs, 1, "Drop 路径必须终账");
        assert_eq!(t.estimated_count, 1, "中断且上游未报 usage → estimated");
        assert!(t.completion_tokens > 0 && t.total_tokens > 0, "中断 ≠ token 零记: {t:?}");
        assert_eq!(t.in_bytes, 40);
        // 流终路径：usage 直采；随后 Drop 至多一次
        let m2 = Arc::new(Metrics::default());
        let parts2: Vec<Result<Bytes, PayloadError>> =
            vec![Ok(Bytes::from(EV1)), Ok(Bytes::from(EV2)), Ok(Bytes::from(EV_USAGE)), Ok(Bytes::from(EV_DONE))];
        let mut b2 = SseBody::new(
            TeeParser::new(futures_util::stream::iter(parts2)),
            Arc::clone(&m2),
            PROMPT_BODY.to_vec(),
            40,
            gauge.try_admit(2, 0).expect("准入"),
        );
        while b2.next().await.is_some() {}
        let t2 = m2.totals();
        assert_eq!(t2.reqs, 1);
        assert_eq!((t2.prompt_tokens, t2.completion_tokens, t2.total_tokens), (11, 7, 18), "流终 usage: {t2:?}");
        assert_eq!(t2.estimated_count, 0, "流终 usage 路径不标 estimated");
        assert_eq!(gauge.active(2), 1, "流终后未 Drop 前仍占位（响应生命周期）");
        drop(b2);
        assert_eq!(m2.totals().reqs, 1, "流终已记 → Drop 不重记（幂等）");
        assert_eq!(gauge.active(2), 0, "流终后 Drop 路 guard 释放（三路径配平①②）");
    }

    #[ntex::test]
    async fn 客户端断连_半流中止仍落账不panic() {
        let (be, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec(), EV2.to_vec()]),
            content_type: "text/event-stream",
            hold_after: Some(Duration::from_millis(1500)), // 上游吊链不早终 → 唯一终账路 = 断连 Drop
            ..Default::default()
        });
        let store = empty_store("disconnect");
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
        let store = empty_store("inflight");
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
        let store = empty_store("embed");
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
        let (st, dir, handle) = serve("qa_sse", 18760, Some(empty_store("qa_sse"))).await;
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
            net: Arc::new(tokio::sync::Mutex::new(crate::net_store::Net::empty_over(
                dir.join("net.json"),
            ))),
            domains: Arc::new(DomainStore::new(
                dir.join("certs"),
                dir.join("ssldomain.json"),
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
            )),
            proxy_spawner: None,
            openai,
            openai_metrics: Arc::new(Metrics::default()),
            openai_loads: pool::LoadGauge::new(),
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
        let store = empty_store("bearer");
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
        let store = empty_store("bearer_ok");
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
        let (st, dir) = unit_state("relay_off", Some(empty_store("relay_off")));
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

    #[ntex::test]
    #[ignore = "真面 QA：双 python 假上游（18800 拒 / 18801 服务）+ 全量 App（手动/证据采集专用）"]
    async fn qa_真面池切换_双python上游() {
        use std::process::{Command, Stdio};
        // python 假上游工厂：固定端口、状态码/体可配；就绪探测（connect/GET）不耗配额，
        // 首个 POST 打 HIT 行作证 hits 后收尾退出。
        const PY_FN: &str = "
import http.server, sys, threading
port, status, body = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3].encode()
done = threading.Event()
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get('content-length', 0)))
        print('HIT ' + sys.argv[1] + ' ' + self.requestline, flush=True)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        done.set()
    def log_message(self, *a): pass
srv = http.server.HTTPServer(('127.0.0.1', port), H)
while not done.is_set():
    srv.handle_request()
";
        let (st, dir, handle) = serve("qa_pool", 18802, Some(empty_store("qa_pool"))).await;
        let store = st.openai.clone().expect("QA 装配含 store");
        let mut ka = Command::new("python3")
            .args(["-c", PY_FN, "18800", "503", "{\"first\":\"503\"}"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("python 上游A 启动");
        let mut kb = Command::new("python3")
            .args(["-c", PY_FN, "18801", "200", "{\"served\":\"second-upstream\"}"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("python 上游B 启动");
        // 就绪轮询（有界 ≤5s）：两口 connect 成功
        for _ in 0..100 {
            let r = std::net::TcpStream::connect("127.0.0.1:18800").is_ok()
                && std::net::TcpStream::connect("127.0.0.1:18801").is_ok();
            if r {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let e1 = add_ep(&store, "http://127.0.0.1:18800/v1").await;
        let e2 = add_ep(&store, "http://127.0.0.1:18801/v1").await;
        route_pool(&store, "qa-gpt", &[(e1, "qa-real-1"), (e2, "qa-real-2")]).await;
        let (code, head, body) = call(
            18802,
            "POST",
            "/v1/chat/completions",
            &[("Authorization", "Bearer qa-client-key".into())],
            Some(r#"{"model":"qa-gpt","messages":[{"role":"user","content":"QA池切换"}]}"#),
        );
        println!("QA_REQ = POST /v1/chat/completions model=qa-gpt（池 [18800=503, 18801=200]）");
        println!("QA_STATUS={code}");
        println!("QA_HEAD={head}");
        println!("QA_BODY={}", String::from_utf8_lossy(&body));
        let snap = st.openai_metrics.snapshot();
        println!(
            "QA_METRICS totals={} upscale={} failover={} fallback={}",
            serde_json::to_string(&snap.totals).expect("totals json"),
            snap.totals.upscale_count,
            snap.totals.failover_count,
            snap.totals.fallback_count
        );
        // 上游 hits 凭据：两 python 进程 stdout HIT 行 + 收尾状态
        let oa = ka.wait_with_output().expect("python A 收尾");
        let ob = kb.wait_with_output().expect("python B 收尾");
        println!(
            "QA_UPSTREAM_A(18800/503) stdout={} exit_ok={}",
            String::from_utf8_lossy(&oa.stdout).trim(),
            oa.status.success()
        );
        println!(
            "QA_UPSTREAM_B(18801/200) stdout={} exit_ok={}",
            String::from_utf8_lossy(&ob.stdout).trim(),
            ob.status.success()
        );
        assert_eq!(code, 200, "池切换：首个 503 应切次目标");
        assert!(String::from_utf8_lossy(&body).contains("second-upstream"), "次目标体交付");
        assert_eq!(st.openai_metrics.totals().reqs, 1, "恒一 record");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
        println!("QA_CLEANUP_DIR_REMOVED={}", !dir.exists());
    }

    // ────────────────────────── ④ 池执行器（Todo 2；端口带 18780–18830 [指令5]） ──────────────────────────

    use crate::openai_proxy::EndpointPatch;

    /// 只加端点（v2 默认字段），返回 id。
    async fn add_ep(store: &Arc<RwLock<OpenaiStore>>, url: &str) -> u32 {
        store.write().await.endpoint_add(url, CFG_KEY).expect("endpoint_add").id
    }

    /// 以 (端点id, 上游真实模型) 序对成池注册路由。
    async fn route_pool(store: &Arc<RwLock<OpenaiStore>>, route: &str, targets: &[(u32, &str)]) {
        let ts = targets
            .iter()
            .map(|(id, m)| RouteTarget { endpoint: *id, model: m.to_string() })
            .collect();
        store.write().await.route_add(route, ts).expect("route_add");
    }

    async fn patch_ep(store: &Arc<RwLock<OpenaiStore>>, id: u32, p: EndpointPatch) {
        store.write().await.endpoint_update(id, &p).expect("endpoint_update");
    }

    fn ptr(endpoint: u32, model: &str) -> RouteTarget {
        RouteTarget { endpoint, model: model.to_string() }
    }

    /// 在途读数收敛等待（有界轮询，非墙钟竞态断言）。
    async fn wait_active(g: &pool::LoadGauge, ep: u32, want: u64, budget: Duration) -> bool {
        let ticks = (budget.as_millis() as u32 / 50).max(1);
        for _ in 0..ticks {
            if g.active(ep) == want {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        g.active(ep) == want
    }

    #[ntex::test]
    async fn 池切换_连接败首死次活_200且改写落次目标() {
        let (b2, hits2, last2) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("pool_dead");
        let (st, dir, handle) = serve("pool_dead", 18780, Some(Arc::clone(&store))).await;
        let d = add_ep(&store, &format!("http://127.0.0.1:{}/v1", dead_port())).await;
        let a = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(d, "real-m"), (a, "real-m")]).await;
        let (code, _, body) = call(18780, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200, "首目标连接败 → 池切换次目标服务: {text}");
        assert!(text.contains(r#""model":"real-m""#), "次目标改写: {text}");
        assert_eq!(hits2.load(AtomicOrdering::SeqCst), 1, "次目标恰一次承接");
        let _ = &last2;
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "池切换恒一 record");
        assert_eq!((t.upscale_count, t.failover_count, t.fallback_count), (0, 0, 0), "池切换不触发三事件计数");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 池切换_头超时首静默次活_200() {
        // 首跳静默上游（收连接 1s 后不响应即断）+ 500ms 注入窗 → 该跳头阶段超时。
        // 全程持窗锁且收尾复原（f3 收口）：500ms 短窗不再泄漏给并发/后继用例。
        let _w = window_lock().await;
        let (b1, hits1, _) = fake_upstream(FakeCfg { silent: true, ..Default::default() });
        let (b2, hits2, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("pool_timeout");
        let (_st, dir, handle) = serve("pool_timeout", 18781, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        set_header_timeout(Duration::from_millis(500));
        let (code, _, body) = call(18781, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        reset_header_timeout();
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200, "{text}");
        assert_eq!(hits1.load(AtomicOrdering::SeqCst), 0, "黑洞上游收连接不解析（首跳已尝试但无计数）");
        assert_eq!(hits2.load(AtomicOrdering::SeqCst), 1, "超时跳过后次目标服务");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 池切换_上游500首败次活_200且败跳体不入账() {
        let (b1, hits1, _) = fake_upstream(FakeCfg { status: 500, body: b"hop-500", ..Default::default() });
        let (b2, hits2, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("pool_500");
        let (st, dir, handle) = serve("pool_500", 18782, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        let (code, _, body) = call(18782, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200, "上游 5xx 可切换: {text}");
        assert!(!text.contains("hop-500"), "败跳体不透传: {text}");
        assert_eq!(hits1.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(hits2.load(AtomicOrdering::SeqCst), 1);
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert!(t.out_bytes > 0 && t.out_bytes < 500, "out_bytes 只计服务跳响应体（不含 hop-500）: {t:?}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 池切换_上游429触发切换_200() {
        let (b1, hits1, _) = fake_upstream(FakeCfg { status: 429, body: b"slow-down", ..Default::default() });
        let (b2, hits2, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("pool_429");
        let (_st, dir, handle) = serve("pool_429", 18783, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        let (code, _, _) = call(18783, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 200, "429 = Unavailable 可切换");
        assert_eq!(hits1.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(hits2.load(AtomicOrdering::SeqCst), 1, "429 后池切换次目标");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 上游5xx链尽原样透传_末跳体逐字节_单record兜底() {
        const RAW: &[u8] = "上游503中文错误体".as_bytes();
        let (b1, hits1, last) = fake_upstream(FakeCfg { status: 503, body: RAW, ..Default::default() });
        let store = empty_store("pool_503x");
        let (st, dir, handle) = serve("pool_503x", 18784, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m")]).await;
        let (code, _, body) = call(18784, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 503, "末观察=上游 5xx → 原样透传");
        assert_eq!(body, RAW, "末跳体逐字节原样（不被壳包裹）");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "耗尽未服务 = 恰一条 record");
        assert_eq!(t.out_bytes, 0, "错误体不计 out_bytes");
        assert_eq!(t.estimated_count, 1, "tokens 走 bytes/4 兜底 → estimated");
        let seen = last.lock().expect("假上游锁").clone();
        let seg = seg4(&seen);
        let cl: u64 = seg[2].parse().expect("上游收 CL 数字");
        assert_eq!(t.in_bytes, cl, "in_bytes = 最后一次尝试体长（= 上游所见 CL）");
        assert_eq!(hits1.load(AtomicOrdering::SeqCst), 1);
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 升档成员回400即停透传_不回退基座_不计fallback() {
        // [指令7] Rejected 语义钉死：探测成员 4xx = 即停原样透传，基座不再发。
        const RAW: &[u8] = r#"{"error":{"message":"上游拒了"}}"#.as_bytes();
        let (bh, _, _) = fake_upstream(FakeCfg { status: 400, body: RAW, ..Default::default() });
        let (bb, hitsb, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("ups_400");
        let (st, dir, handle) = serve("ups_400", 18785, Some(Arc::clone(&store))).await;
        let base = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        let hi = add_ep(&store, &format!("http://127.0.0.1:{bh}/v1")).await;
        patch_ep(&store, base, EndpointPatch { upscale: Some(vec![vec![ptr(hi, "pro")]]), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(base, "real-m")]).await;
        let (code, _, body) = call(18785, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 400, "升档成员 4xx = Rejected 即停");
        assert_eq!(body, RAW, "原样透传");
        assert_eq!(hitsb.load(AtomicOrdering::SeqCst), 0, "基座不再发");
        let t = st.openai_metrics.totals();
        assert_eq!((t.fallback_count, t.upscale_count), (0, 0), "Rejected 不计 fallback/upscale");
        assert_eq!(t.reqs, 1, "透传落账路径一条（不变）");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 升档空闲优先_升档服务_upscale_count一() {
        let (bh, hits_h, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let (bb, hits_b, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("ups_idle");
        let (st, dir, handle) = serve("ups_idle", 18786, Some(Arc::clone(&store))).await;
        let base = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        let hi = add_ep(&store, &format!("http://127.0.0.1:{bh}/v1")).await;
        patch_ep(&store, base, EndpointPatch { upscale: Some(vec![vec![ptr(hi, "pro")]]), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(base, "real-m")]).await;
        let (code, _, body) = call(18786, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200);
        assert!(text.contains(r#""model":"pro""#), "升档成员按自带 model 改写: {text}");
        assert_eq!(hits_h.load(AtomicOrdering::SeqCst), 1, "空闲升档即走高档");
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 0, "升档成功基座不转发");
        let t = st.openai_metrics.totals();
        assert_eq!((t.upscale_count, t.fallback_count, t.reqs), (1, 0, 1), "升档成功计 upscale、不计 fallback");
        assert!(wait_active(&st.openai_loads, hi, 0, Duration::from_millis(3000)).await, "响应完成后 guard 释放");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 升档满员_走基座_fallback_count一() {
        let (bh, hits_h, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let (bb, hits_b, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("ups_busy");
        let (st, dir, handle) = serve("ups_busy", 18787, Some(Arc::clone(&store))).await;
        let base = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        let hi = add_ep(&store, &format!("http://127.0.0.1:{bh}/v1")).await;
        patch_ep(
            &store,
            base,
            EndpointPatch { upscale: Some(vec![vec![ptr(hi, "pro")]]), ..Default::default() },
        )
        .await;
        patch_ep(&store, hi, EndpointPatch { active_limit: Some(1), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(base, "real-m")]).await;
        // 外部占位把升档成员灌满（同 AppState gauge，服务端所见即此 Arc）
        let pre = st.openai_loads.try_admit(hi, 1).expect("预占升档成员");
        let (code, _, body) = call(18787, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200);
        assert!(text.contains(r#""model":"real-m""#), "基座按目标 model 改写: {text}");
        assert_eq!(hits_h.load(AtomicOrdering::SeqCst), 0, "满员成员不受闸试发");
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 1, "退回基座强发");
        let t = st.openai_metrics.totals();
        assert_eq!((t.fallback_count, t.upscale_count, t.reqs), (1, 0, 1), "退回计 fallback 恰一次、恒一 record");
        drop(pre);
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 升档成员全503_退基座_败跳guard即落() {
        let (bh, hits_h, _) = fake_upstream(FakeCfg { status: 503, body: b"hi-503", ..Default::default() });
        let (bb, hits_b, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("ups_503");
        let (st, dir, handle) = serve("ups_503", 18787 + 1, Some(Arc::clone(&store))).await;
        let base = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        let hi = add_ep(&store, &format!("http://127.0.0.1:{bh}/v1")).await;
        patch_ep(&store, base, EndpointPatch { upscale: Some(vec![vec![ptr(hi, "pro")]]), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(base, "real-m")]).await;
        let (code, _, _) = call(18788, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 200, "升档败 → 基座服务");
        assert_eq!(hits_h.load(AtomicOrdering::SeqCst), 1, "升档成员被试发过一次");
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 1);
        let t = st.openai_metrics.totals();
        assert_eq!((t.fallback_count, t.upscale_count, t.reqs), (1, 0, 1));
        assert!(wait_active(&st.openai_loads, hi, 0, Duration::from_millis(3000)).await, "Unavailable 跳 guard 即时释放（三路径配平③）");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn SSE升档在途占用_慢流中active一_终后归零() {
        let (bh, _, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec(), EV_DONE.to_vec()]),
            hold_after: Some(Duration::from_millis(900)), // 慢流窗：断言在途占用的确定性区间
            ..Default::default()
        });
        let (bb, hits_b, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("ups_sse");
        let (st, dir, handle) = serve("ups_sse", 18789, Some(Arc::clone(&store))).await;
        let base = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        let hi = add_ep(&store, &format!("http://127.0.0.1:{bh}/v1")).await;
        patch_ep(&store, base, EndpointPatch { upscale: Some(vec![vec![ptr(hi, "pro")]]), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(base, "real-m")]).await;
        let req_body = r#"{"model":"gpt-a","stream":true,"messages":[]}"#;
        let mut s = TcpStream::connect(("127.0.0.1", 18789)).expect("连接");
        s.set_read_timeout(Some(Duration::from_millis(5000))).ok();
        s.write_all(
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{req_body}",
                req_body.len()
            )
            .as_bytes(),
        )
        .expect("发送");
        let mut buf = [0u8; 8192];
        let n = s.read(&mut buf).expect("首块到达");
        assert!(n > 0, "出头即有字节");
        assert_eq!(st.openai_loads.active(hi), 1, "慢流在途期间升档端点占用恰 1（含 SSE 全程）");
        while s.read(&mut buf).unwrap_or(0) > 0 {} // 读完至上游收尾断连
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 0, "升档成功基座不转发");
        let t = st.openai_metrics.totals();
        assert_eq!((t.upscale_count, t.reqs), (1, 1));
        assert!(wait_active(&st.openai_loads, hi, 0, Duration::from_millis(4000)).await, "流终后 guard 释放归零");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 环容灾ABA_visited第二跳止_不重试基座() {
        let (ba, hits_a, _) = fake_upstream(FakeCfg { status: 500, body: b"hop-A", ..Default::default() });
        let (bb, hits_b, _) = fake_upstream(FakeCfg { status: 500, body: b"hop-B", ..Default::default() });
        let store = empty_store("fo_ring");
        let (_st, dir, handle) = serve("fo_ring", 18790, Some(Arc::clone(&store))).await;
        let a = add_ep(&store, &format!("http://127.0.0.1:{ba}/v1")).await;
        let b = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        patch_ep(&store, a, EndpointPatch { failover: Some(Some(ptr(b, "fb"))), ..Default::default() }).await;
        patch_ep(&store, b, EndpointPatch { failover: Some(Some(ptr(a, "fb"))), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(a, "real-m")]).await;
        let (code, _, body) = call(18790, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 500, "链尽末观察（B 的 5xx）原样透传");
        assert_eq!(body, b"hop-B".to_vec(), "末跳体逐字节");
        assert_eq!(hits_a.load(AtomicOrdering::SeqCst), 1, "A 只走基座一次（第 2 跳指回 A 由 visited 止环）");
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 1, "B 承接一跳");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 五端点链_hops四触顶止于E_F不可达() {
        let (ba, ha, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-A", ..Default::default() });
        let (bb, hb, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-B", ..Default::default() });
        let (bc, hc, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-C", ..Default::default() });
        let (bd, hd, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-D", ..Default::default() });
        let (be, he, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-E", ..Default::default() });
        let (bf, hf, _) = fake_upstream(FakeCfg { status: 503, body: b"hop-F", ..Default::default() });
        let store = empty_store("fo_chain5");
        let (st, dir, handle) = serve("fo_chain5", 18791, Some(Arc::clone(&store))).await;
        let mut eps = Vec::new();
        for p in [ba, bb, bc, bd, be, bf] {
            eps.push(add_ep(&store, &format!("http://127.0.0.1:{p}/v1")).await);
        }
        for pair in eps.iter().zip(eps.iter().skip(1)) {
            patch_ep(&store, *pair.0, EndpointPatch { failover: Some(Some(ptr(*pair.1, "fb"))), ..Default::default() }).await;
        }
        patch_ep(&store, eps[0], EndpointPatch { failover_hops: Some(4), ..Default::default() }).await;
        route_pool(&store, "gpt-a", &[(eps[0], "real-m")]).await;
        let (code, _, body) = call(18791, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        assert_eq!(code, 503, "链尽止于 E → 末观察（E 的 503）原样透传");
        assert_eq!(body, b"hop-E".to_vec(), "止于 E：末跳体是 E 而非 F");
        for (h, name) in [(&ha, "A"), (&hb, "B"), (&hc, "C"), (&hd, "D"), (&he, "E")] {
            assert_eq!(h.load(AtomicOrdering::SeqCst), 1, "{name} 恰一跳");
        }
        assert_eq!(hf.load(AtomicOrdering::SeqCst), 0, "hops=4 触顶：F 不可达");
        assert_eq!(st.openai_metrics.totals().failover_count, 0, "链上无服务跳不计 failover");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 容灾指针用自带model改写_真实回源名可观测() {
        let (ba, _, _) = fake_upstream(FakeCfg { status: 500, body: b"hop-A", ..Default::default() });
        let (bb, hb, last) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("fo_model");
        let (st, dir, handle) = serve("fo_model", 18792, Some(Arc::clone(&store))).await;
        let a = add_ep(&store, &format!("http://127.0.0.1:{ba}/v1")).await;
        let b = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        patch_ep(
            &store,
            a,
            EndpointPatch { failover: Some(Some(ptr(b, "real-back-model"))), ..Default::default() },
        )
        .await;
        route_pool(&store, "gpt-a", &[(a, "real-m")]).await;
        let (code, _, body) = call(18792, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        let text = String::from_utf8_lossy(&body).to_string();
        assert_eq!(code, 200);
        assert!(text.contains(r#""model":"real-back-model""#), "容灾跳用指针自带 model: {text}");
        assert!(!text.contains(r#""model":"real-m""#), "旧目标名不残留: {text}");
        assert_eq!(hb.load(AtomicOrdering::SeqCst), 1);
        let t = st.openai_metrics.totals();
        assert_eq!((t.failover_count, t.reqs), (1, 1), "failover 跳成功承接计一次、恒一 record");
        let _ = last;
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 容灾指针单record_out_bytes为服务跳体长_502体不入账() {
        // 容灾指针链（route 单目标 + failover 指针）的终账形：首跳 502 / 次跳 200 →
        // 恒一 record、out_bytes = 服务跳体长（502 错误体不入账）。与池链同形用例
        // （池切换单record）互补：指针链此前只钉了 failover_count/reqs，缺 out_bytes 轴。
        const OK: &[u8] = br#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let (ba, _, _) = fake_upstream(FakeCfg { status: 502, body: b"hop-502", ..Default::default() });
        let (bb, _, _) = fake_upstream(FakeCfg { body: OK, ..Default::default() });
        let store = empty_store("fo_rec");
        let (st, dir, handle) = serve("fo_rec", 18796, Some(Arc::clone(&store))).await;
        let a = add_ep(&store, &format!("http://127.0.0.1:{ba}/v1")).await;
        let b = add_ep(&store, &format!("http://127.0.0.1:{bb}/v1")).await;
        patch_ep(
            &store,
            a,
            EndpointPatch { failover: Some(Some(ptr(b, "real-m"))), ..Default::default() },
        )
        .await;
        route_pool(&store, "gpt-a", &[(a, "real-m")]).await;
        let (code, _, body) = call(18796, "POST", "/v1/chat/completions", &[], Some(std::str::from_utf8(PROMPT_BODY).unwrap()));
        assert_eq!(code, 200);
        assert_eq!(body, OK, "服务跳体交付");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "容灾链恒一 record（计请求不计尝试）");
        assert_eq!(t.failover_count, 1, "容灾跳成功承接计一次");
        assert_eq!(t.out_bytes, OK.len() as u64, "out_bytes = 服务跳体长（502 错误体不入账）");
        assert_eq!(t.estimated_count, 0, "服务跳文本可分词 → 不 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 混合失败链_终壳502或504_type上游错误_单record兜底() {
        // 全程持窗锁且收尾复原（f3 收口）：与其余改窗用例全序列化，短窗不外漏。
        let _w = window_lock().await;
        let (b1, _, _) = fake_upstream(FakeCfg { silent: true, ..Default::default() });
        let store = empty_store("pool_mix");
        let (st, dir, handle) = serve("pool_mix", 18793, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{}/v1", dead_port())).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        set_header_timeout(Duration::from_millis(500));
        let (code, _, body) = call(18793, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a"}"#));
        reset_header_timeout();
        let text = String::from_utf8_lossy(&body).to_string();
        assert!([502, 504].contains(&code), "混合失败终壳 ∈{{502,504}}: {code} {text}");
        assert!(text.contains(r#""type":"upstream_error""#), "{text}");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "全链耗尽恒一 record");
        assert_eq!(t.out_bytes, 0, "未获服务 out_bytes=0");
        assert_eq!(t.estimated_count, 1, "bytes/4 兜底 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn SSE出头断流不回退_透传加estimated_无二次hits() {
        let (b1, h1, _) = fake_upstream(FakeCfg {
            sse_parts: Some(vec![EV1.to_vec()]), // 无 usage 无 [DONE] 即断 = 出头断流
            ..Default::default()
        });
        let (b2, h2, _) = fake_upstream(FakeCfg { echo: true, ..Default::default() });
        let store = empty_store("sse_break");
        let (st, dir, handle) = serve("sse_break", 18794, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        let (code, head, body) = call(18794, "POST", "/v1/chat/completions", &[], Some(r#"{"model":"gpt-a","stream":true}"#));
        assert_eq!(code, 200, "出头后断流 = 直通收尾，不改状态码");
        assert!(head.contains("text/event-stream"), "SSE 头透传: {head}");
        assert_eq!(body, EV1, "首块字节原样交付（不重放不补壳）");
        assert_eq!(h1.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(h2.load(AtomicOrdering::SeqCst), 0, "SSE 出头后不回退池下一目标");
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1);
        assert_eq!(t.out_bytes, EV1.len() as u64);
        assert_eq!(t.estimated_count, 1, "未见 [DONE] 且无 usage → 完成侧不完整必标 estimated");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 池切换单record_out_bytes为服务跳体长() {
        const OK: &[u8] = br#"{"choices":[{"message":{"content":"ok"}}]}"#;
        let (b1, h1, _) = fake_upstream(FakeCfg { status: 502, body: b"hop-502", ..Default::default() });
        let (b2, h2, _) = fake_upstream(FakeCfg { body: OK, ..Default::default() });
        let store = empty_store("pool_rec");
        let (st, dir, handle) = serve("pool_rec", 18795, Some(Arc::clone(&store))).await;
        let e1 = add_ep(&store, &format!("http://127.0.0.1:{b1}/v1")).await;
        let e2 = add_ep(&store, &format!("http://127.0.0.1:{b2}/v1")).await;
        route_pool(&store, "gpt-a", &[(e1, "real-m"), (e2, "real-m")]).await;
        let (code, _, body) = call(18795, "POST", "/v1/chat/completions", &[], Some(std::str::from_utf8(PROMPT_BODY).unwrap()));
        assert_eq!(code, 200);
        assert_eq!(body, OK, "服务跳体交付");
        assert_eq!(h1.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(h2.load(AtomicOrdering::SeqCst), 1);
        let t = st.openai_metrics.totals();
        assert_eq!(t.reqs, 1, "首跳 502 次跳 200：reqs 计请求不計尝试");
        assert_eq!(t.out_bytes, OK.len() as u64, "out_bytes = 服务跳体长（首跳错误体不入账）");
        assert_eq!(t.estimated_count, 0, "服务跳文本可分词 → 不 estimated");
        assert!(t.completion_tokens > 0);
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }
}
