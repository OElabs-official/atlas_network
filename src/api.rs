//! HTTP 接口层（端口 1026，控制面 + openai 中继面）。
//!
//! 路由清单（按 [`config_router`] 注册序 = ntex 匹配序，catch-all 恒末位；
//! 全要素「路由/功能/请求/响应」见各处理函数 /// 注释；★ = 处理者在
//! `openai_proxy/relay.rs`，本表仍为唯一权威清单）：
//!
//! | 路由                      | 方法   | 请求 → 响应摘要 |
//! |---------------------------|--------|-----------------|
//! | `/login`                  | GET    | 无请求体 → 200 内嵌登录页（`text/html`，no-store；处理者 `auth::login_get`） |
//! | `/login`                  | POST   | JSON `{user,pass}` 或表单 `user`,`pass` → 302（`?next=` 白名单）/ 200 `{"ok":true}` + `Set-Cookie: atlas_session`；401/503/415 错误壳（`auth::login_post`） |
//! | `/logout`                 | POST   | 无 body 要求 → 204 + 过期式 Set-Cookie 清会话（幂等；`auth::logout`） |
//! | `/`                       | GET    | 无请求体 → 200 `{"program","version","identity"}` 名片 |
//! | `/devices`                | GET    | 无请求体 → 200 PeerView 数组（对端身份列表） |
//! | `/forward`                | GET    | 无请求体 → 200 RuleState 数组（逐端口 ok/error） |
//! | `/forward/add`            | POST   | `{"spec":str}` → 200 RuleState（部分成功含 ports[].error）/ 400 `{"error"}` |
//! | `/forward/remove`         | POST   | `{"id":u32}` → 200 被删 RuleState / 404 `{"error"}` |
//! | `/proxy`                  | GET    | 无请求体 → 200 ProxyView 数组（降级态 `[]`） |
//! | `/proxy/add`              | POST   | `{"spec":str}` → 200 ProxyView / 400 `{"error"}` |
//! | `/proxy/remove`           | POST   | `{"id":u32}` → 200 被删 ProxyView / 404 `{"error"}` |
//! | `/proxy/domains`          | GET    | 无请求体 → 200 字符串数组（去重/小写/排序） |
//! | `/proxy/domain/add`       | POST   | `{"domain":str}` → 200 入库域名 / 400 `{"error"}` |
//! | `/proxy/domain/remove`    | POST   | `{"domain":str}` → 200 被删域名 / 404 `{"error"}` |
//! | `/v1/chat/completions` ★  | POST   | JSON（`model` 必填，≤2MB）→ 上游透传（含 SSE）/ 代理错误 OpenAI 中文壳 |
//! | `/v1/completions` ★       | POST   | 同上（上游路径尾 = `completions`） |
//! | `/v1/embeddings` ★        | POST   | 同上（上游路径尾 = `embeddings`） |
//! | `/openai`                 | GET    | 无请求体 → 200 脱敏 v2 视图 `{"endpoints":[{id,url,apikey,active_limit,failover_hops,failover,upscale}],"routes":{名:{"targets":[..]}}}`（降级同形空态） |
//! | `/openai/endpoint/add`    | POST   | v2 `{"url","apikey","active_limit"?,"failover_hops"?,"failover"?:{endpoint,model}|null,"upscale"?:[[{endpoint,model}]]}`（可选缺/null=默认；形错=400）→ 200 脱敏快照 / 400 / 404（failover/upscale 悬空引用）/ 503（OpenAI 壳；Bytes 手解码，非 JSON 对象亦 400 中文壳） |
//! | `/openai/endpoint/update` | POST   | `{"id","active_limit"?,"failover_hops"?,"upscale"?(null=清空),"failover"?(null=清除)}`（缺=不改；url/apikey 不可改，删除重加为已知限制）→ 200 脱敏快照 / 400 / 404 / 503 |
//! | `/openai/endpoint/remove` | POST   | `{"id":u32}` → 200 脱敏快照 / 400 被引用（列全部引用方）/ 404 不存在 / 503 |
//! | `/openai/route/add`       | POST   | v2 `{"route"|"name","targets":[{"endpoint":u32,"model":str}]}`（整池 ≥1）→ 200 脱敏快照 / 400（含 v1 旧形无 targets）/ 404 / 503 |
//! | `/openai/route/update`    | POST   | `{"route","new_name"?,"targets"?}`（改名 + 整池替换；皆缺=空补丁成功）→ 200 脱敏快照 / 400（重名/空池/形错）/ 404（路由或端点不存在）/ 503 |
//! | `/openai/route/remove`    | POST   | `{"name":str}` → 200 脱敏快照 / 404 / 503 |
//! | `/openai/metrics`         | GET    | 无请求体 → 200 `{totals, window, slots[60], loads:{"<端点id>":u64}, now:u64(ms)}`（totals 含 upscale/failover/fallback 计数；loads 每端点在途实时数；恒 200，含降级态=loads 空对象） |
//! | `/v1/models`              | GET    | 无请求体 → 200 `{"object":"list","data":[..]}`（routes 键合成，不转发） |
//! | `/dashboard/ai.html`      | GET    | 无请求体 → 200 内嵌 AI 仪表板页（`resources/ai.html` include_str!；`text/html` + no-store；受 cookie 门管辖不豁免） |
//! | `/v1/{_tail}*` ★          | ANY    | catch-all：以上未命中的 /v1 任意路径 → 404 OpenAI 中文壳 |
//!
//! **认证门控**（auth.json `auth.enabled=true` 且 `gate.api=true` 时生效）：
//! main.rs 单一 `from_fn` 中间件对**本表除 `/login`、`/logout`、`/v1` 前缀外的
//! 全部路由**（含 `/dashboard/ai.html`）做 cookie 会话校验——未认证 HTML GET
//! （`Accept: text/html`）→ 303 `/login?next=…`、其余 → 401
//! `{"error":"unauthorized"}`；`/v1` 面豁免 cookie 门，改由
//! `auth::relay_authorize` 自查 `Authorization: Bearer`（下一装配包接线 relay.rs）。

use ntex::http::header;
use ntex::util::Bytes;
use ntex::web;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::operator::discovery;
use crate::openai_proxy::RouteTarget;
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

/// GET `/` — 功能：本机名片，其它设备据此识别“这是谁、什么版本”。
/// 请求：无请求体、无 query。
/// 响应：恒 200 `{"program":str,"version":str,"identity":str}`。
async fn index(state: &AppState, _request_state: ()) -> web::HttpResponse {
    web::HttpResponse::Ok().json(&Welcome {
        program: prelude::PROGRAM,
        version: prelude::VERSION,
        identity: &state.identity.identity,
    })
}

/// GET `/devices` — 功能：局域网内同程序设备的探测发现列表。
/// 请求：无请求体、无 query。
/// 响应：恒 200 PeerView 数组
/// `[{"identity":str,"program":str,"version":str,"address":str,"port":u16,
/// "seen_seconds_ago":u64}]`。
async fn devices(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let peers = discovery::list_live_peers(&state.peers).await;
    web::HttpResponse::Ok().json(&peers)
}

/// GET `/forward` — 功能：转发规则登记快照（互斥锁仅覆盖取快照，不跨响应持有）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 RuleState 数组
/// `[{"id":u32,"spec":str,"ports":[{"listen":u16,"bind":str,"target":str,
/// "ok":bool,"error":str|null}]}]`（error 仅绑定失败端口非 null）。
async fn forward_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let snapshot = { state.forwards.lock().await.view() };
    web::HttpResponse::Ok().json(&snapshot)
}

/// POST `/forward/add` — 功能：按 DSL 登记转发规则；成功/部分成功同走 200
/// （失败端口在 ports[].error 内携带），并做对称跨表预检（N1：先读 Proxies
/// 占用快照即释锁，再动 Forwards）。
/// 请求：`{"spec":str}`（转发 DSL）。
/// 响应：200 RuleState（形同 GET /forward 元素，部分成功含 ports[].error）；
/// 400 `{"error":str}`（spec 非法 / 监听端口已被反向代理占用）。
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

/// POST `/forward/remove` — 功能：按 id 删除转发规则并联动刷新 Proxies 对端占用槽。
/// 请求：`{"id":u32}`。
/// 响应：200 被删 RuleState；404 `{"error":str}`（id 不存在）。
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
    // ── 认证门户三端点（门控 allowlist，注册在业务路由之前；handler 不收
    // AppState，走 ntex 常规 extractor）──
    cfg.service(
        web::resource("/login")
            .route(web::get().to(crate::auth::login_get))
            .route(web::post().to(crate::auth::login_post)),
    );
    cfg.route("/logout", web::post().to(crate::auth::logout));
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
    // ── openai 控制面八端点 + GET /v1/models（T4/T3-v2）+ AI 仪表板页面路由：
    // 全部精确路径，必须注册在 catch-all `/v1/{_tail}*` 之上（ntex 同特异度按
    // 注册顺序裁决，防吞）。──
    cfg.route("/openai", web::get().to_with_state(openai_view));
    cfg.route("/openai/endpoint/add", web::post().to_with_state(openai_endpoint_add));
    cfg.route(
        "/openai/endpoint/update",
        web::post().to_with_state(openai_endpoint_update),
    );
    cfg.route(
        "/openai/endpoint/remove",
        web::post().to_with_state(openai_endpoint_remove),
    );
    cfg.route("/openai/route/add", web::post().to_with_state(openai_route_add));
    cfg.route("/openai/route/update", web::post().to_with_state(openai_route_update));
    cfg.route("/openai/route/remove", web::post().to_with_state(openai_route_remove));
    cfg.route("/openai/metrics", web::get().to_with_state(openai_metrics));
    cfg.route("/v1/models", web::get().to_with_state(openai_models));
    // AI 仪表板页（不收 AppState，走常规 extractor，同 login 门户先例；受 App 上
    // 挂的 cookie 门管辖，allowlist 之外不豁免）。
    cfg.route("/dashboard/ai.html", web::get().to(dashboard_ai));
    crate::openai_proxy::relay::config_unknown_tail(cfg);
}

// ───────────────────────────── openai 控制面（T4）─────────────────────────────
//
// v2 纪律（计划「控制面」条 + 决议账⑦）：openai POST 全部 **Bytes 手解码 + 手动
// serde**（先例 `auth/login.rs::login_post`），杜绝 `web::Json<T>` 提取器默认错误体
// 破壳——非 JSON 对象 / v1 旧形 body 一律落 oai_err 中文 OpenAI 壳（「非法」→400、
// 「不存在」→404 分流不变）。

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

/// v2 POST body → JSON 对象（body 坏 / 顶层非对象 → None，调用方回 400 中文壳）。
fn oai_body_obj(body: &Bytes) -> Option<serde_json::Map<String, Value>> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

/// body 非合法 JSON 对象的统一 400 壳（手解码入口守门，替代 Json 提取器默认体）。
fn oai_bad_json() -> web::HttpResponse {
    oai_shell(
        ntex::http::StatusCode::BAD_REQUEST,
        "请求体必须是合法 JSON 对象（400）".into(),
        "invalid_request_error",
        "invalid_json",
    )
}

/// 写面降级 503 壳（openai=None，镜像 relay 降级语义）。
fn oai_unavailable() -> web::HttpResponse {
    oai_shell(
        ntex::http::StatusCode::SERVICE_UNAVAILABLE,
        "AI 代理面不可用（503）".into(),
        "api_error",
        "proxy_unavailable",
    )
}

/// Target 形手解码：`{"endpoint":u32,"model":str}`；任一件形错 → None
/// （调用方出 400 中文壳）。v1 平铺/标量形（如 `failover:3`）天然落此路。
fn oai_target_of(v: &Value) -> Option<RouteTarget> {
    let endpoint = v
        .get("endpoint")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())?;
    let model = v.get("model").and_then(Value::as_str)?;
    Some(RouteTarget { endpoint, model: model.to_owned() })
}

/// 升档组数组 `[[Target]]` 手解码（整形或 None；内层任一元素形错 → None）。
fn oai_upscale_groups(v: &Value) -> Option<Vec<Vec<RouteTarget>>> {
    let groups = v.as_array()?;
    let mut out = Vec::with_capacity(groups.len());
    for g in groups {
        let items = g.as_array()?;
        let mut group = Vec::with_capacity(items.len());
        for it in items {
            group.push(oai_target_of(it)?);
        }
        out.push(group);
    }
    Some(out)
}

/// 可选 u32 字段解码：缺键/null → `Ok(None)`（store 落默认）；非整数或超 u32 域
/// → `Err(中文)`（调用方 oai_err 400）。
fn oai_opt_u32(doc: &serde_json::Map<String, Value>, key: &str) -> Result<Option<u32>, String> {
    match doc.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| format!("{key} 须为 0..=4294967295 整数（非法）")),
    }
}

/// 路由名字段取用：v2 键 `route`，兼容 v1/T4 键 `name`（route 优先）；
/// 两键皆缺或非字符串 → None（调用方 400）。
fn oai_route_name(doc: &serde_json::Map<String, Value>) -> Option<&str> {
    doc.get("route")
        .or(doc.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

/// `targets` 数组手解码（元素经 [`oai_target_of`]；任一形错 → Err 中文）。
fn oai_targets_of(arr: &Value) -> Result<Vec<RouteTarget>, String> {
    let mut targets = Vec::new();
    if let Value::Array(items) = arr {
        for item in items {
            match oai_target_of(item) {
                Some(t) => targets.push(t),
                None => {
                    return Err(
                        "路由 targets 元素须为 {\"endpoint\":整数,\"model\":字符串}（非法）"
                            .to_string(),
                    );
                }
            }
        }
    }
    Ok(targets)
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

/// GET `/openai` — 功能：脱敏配置 v2 视图（apikey 恒经 mask_apikey：≤8 字符全遮
/// `"***"`，否则前 6 + `…` + 后 4；全 key 永不出面）。
/// 请求：无请求体、无 query。
/// 响应：恒 200
/// `{"endpoints":[{"id":u32,"url":str,"apikey":掩码str,"active_limit":u32,
/// "failover_hops":u32,"failover":{"endpoint":u32,"model":str}|null,"upscale":[[[{endpoint,model}]]]}],
/// "routes":{"<路由名>":{"targets":[{"endpoint":u32,"model":str}]}}}`；
/// 降级态（openai=None）回同形空视图 `{"endpoints":[],"routes":{}}`。
async fn openai_view(state: &AppState, _request_state: ()) -> web::HttpResponse {
    openai_view_json(state).await
}

/// POST `/openai/endpoint/add` — 功能：登记上游端点（v2 全字段；id = max(id)+1
/// 推导分配、落盘，回显恒脱敏）。可选字段缺键/null = store 默认
/// （active_limit=3 / failover_hops=4 / upscale=[] / failover=null）；
/// 出现但形错（v1 平铺、`failover:3` 标量、`upscale:"x"` 等）→ 400，不静默吞。
/// 请求：`{"url":str,"apikey":str,"active_limit"?:u32,"failover_hops"?:u32,
/// "failover"?:{"endpoint":u32,"model":str}|null,"upscale"?:[[{endpoint,model}]]}`
/// （Bytes 手解码；未知字段宽容）。
/// 响应：200 脱敏快照（同 GET /openai 形）；
/// 400 OpenAI 中文壳（body 非 JSON 对象 / url、apikey 缺型 / 可选字段形错 /
/// URL 须 http(s):// 前缀 / apikey 非空、含头值非法控制字符拒存 F2 V-1 /
/// failover_hops 越界 / 引用端点校验前形错，code=invalid_json|invalid_request）；
/// 404 壳（failover/upscale 成员引用不存在端点，「端点 N 不存在」）；
/// 降级 503 壳（type=api_error、code=proxy_unavailable、message「AI 代理面不可用（503）」）。
async fn openai_endpoint_add(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(url) = doc.get("url").and_then(Value::as_str) else {
        return oai_err("端点 url 字段缺失（须为字符串，非法）".to_string());
    };
    let Some(apikey) = doc.get("apikey").and_then(Value::as_str) else {
        return oai_err("端点 apikey 字段缺失（须为字符串，非法）".to_string());
    };
    let (Ok(active_limit), Ok(failover_hops)) = (
        oai_opt_u32(&doc, "active_limit"),
        oai_opt_u32(&doc, "failover_hops"),
    ) else {
        return oai_err("active_limit/failover_hops 须为 0..=4294967295 整数（非法）".to_string());
    };
    // 可选指针/组：缺/null = 默认；出现但形错 → 400（v1 标量形 failover 由此拦下）。
    let failover = match doc.get("failover") {
        None | Some(Value::Null) => None,
        Some(v) => match oai_target_of(v) {
            Some(t) => Some(t),
            None => {
                return oai_err(
                    "端点 failover 字段须为 {\"endpoint\":整数,\"model\":字符串} 或 null（非法）"
                        .to_string(),
                );
            }
        },
    };
    let upscale = match doc.get("upscale") {
        None | Some(Value::Null) => None,
        Some(v) => match oai_upscale_groups(v) {
            Some(g) => Some(g),
            None => {
                return oai_err(
                    "端点 upscale 字段须为 [[{\"endpoint\":整数,\"model\":字符串}]] 或 null（非法）"
                        .to_string(),
                );
            }
        },
    };
    let result = {
        store
            .write()
            .await
            .endpoint_add_full(url, apikey, active_limit, failover_hops, failover, upscale)
    };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST `/openai/endpoint/update` — 功能：补丁端点（url/apikey 不可改，删除重加为
/// 已知限制）。patch 语义：**缺键 = 不改**；`failover:null` = 清除指针；
/// `upscale:null` = 清空全部升档组；`active_limit`/`failover_hops` 形错由 API 出
/// 400、越界由 store 出 400（「非法」分流，条目保留 = store 语义 API 只转发）。
/// 请求：`{"id":u32,"active_limit"?:u32,"failover_hops"?:u32,
/// "failover"?:{endpoint,model}|null,"upscale"?:[[{endpoint,model}]]|null}`。
/// 响应：200 脱敏快照（同 GET /openai 形）；
/// 400 壳（body 非对象 / id 缺型 / 可选字段形错 / hops 越界 / 空模型，
/// code=invalid_request）；
/// 404 壳（「端点不存在」/ 指针与成员悬空「端点 N 不存在」，code=not_found）；
/// 降级 503 壳（code=proxy_unavailable）。
async fn openai_endpoint_update(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(id) = doc
        .get("id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return oai_err("端点 id 字段缺失或越界（须为 u32，非法）".to_string());
    };
    let (Ok(active_limit), Ok(failover_hops)) = (
        oai_opt_u32(&doc, "active_limit"),
        oai_opt_u32(&doc, "failover_hops"),
    ) else {
        return oai_err("active_limit/failover_hops 须为 0..=4294967295 整数（非法）".to_string());
    };
    // failover 三态：缺 = 不改（None）；null = 清除（Some(None)）；对象 = 重指。
    let failover = match doc.get("failover") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(v) => match oai_target_of(v) {
            Some(t) => Some(Some(t)),
            None => {
                return oai_err(
                    "端点 failover 字段须为 {\"endpoint\":整数,\"model\":字符串} 或 null（非法）"
                        .to_string(),
                );
            }
        },
    };
    // upscale 三态：缺 = 不改；null/[] = 清空；数组 = 整组替换。
    let upscale = match doc.get("upscale") {
        None => None,
        Some(Value::Null) => Some(Vec::new()),
        Some(v) => match oai_upscale_groups(v) {
            Some(g) => Some(g),
            None => {
                return oai_err(
                    "端点 upscale 字段须为 [[{\"endpoint\":整数,\"model\":字符串}]] 或 null（非法）"
                        .to_string(),
                );
            }
        },
    };
    let patch = crate::openai_proxy::EndpointPatch {
        active_limit,
        failover_hops,
        upscale,
        failover,
    };
    let result = { store.write().await.endpoint_update(id, &patch) };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST `/openai/endpoint/remove` — 功能：按 id 删除端点；v2 引用闸（路由池成员/
/// 升档成员/容灾指针）不级联。
/// 请求：`{"id":u32}`。
/// 响应：200 脱敏快照（同 GET /openai 形）；
/// 400 壳（端点被引用，message 列全部引用方「路由 a、b；升档@端点5；容灾@端点7」，
/// code=invalid_request）；
/// 404 壳（「端点不存在」，code=not_found）；
/// 降级 503 壳（code=proxy_unavailable，同 relay 降级语义）。
async fn openai_endpoint_remove(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(id) = doc
        .get("id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return oai_err("端点 id 字段缺失或越界（须为 u32，非法）".to_string());
    };
    let result = { store.write().await.endpoint_remove(id) };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST `/openai/route/add` — 功能：登记路由（v2 整池：路由名 → 有序目标池）。
/// 请求：`{"route":str,"targets":[{"endpoint":u32,"model":str}]}`（池 ≥1；
/// v1/T4 键名 `name` 兼容，`route` 优先；v1 旧形无 targets → 空池 400 中文壳）。
/// 响应：200 脱敏快照（同 GET /openai 形）；
/// 400 壳（重名「路由 X 已存在」/ 空池「非法」/ targets 元素形错，code=invalid_request）；
/// 404 壳（「端点 N 不存在」，code=not_found）；
/// 降级 503 壳（code=proxy_unavailable）。
async fn openai_route_add(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(name) = oai_route_name(&doc) else {
        return oai_err("路由名字段缺失（route/name，须为非空字符串，非法）".to_string());
    };
    // targets 缺失/null/非数组 → 空 vector，由 store 空池校验统一拒（400「非法」壳）。
    let targets = match doc.get("targets") {
        Some(v) => match oai_targets_of(v) {
            Ok(t) => t,
            Err(msg) => return oai_err(msg),
        },
        None => Vec::new(),
    };
    let result = { store.write().await.route_add(name, targets) };
    match result {
        Ok(_) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST `/openai/route/update` — 功能：改名 + 整池替换（store
/// [`route_update`](crate::openai_proxy::OpenaiStore::route_update)：remove+insert
/// 同一写锁内完成）。`new_name`/`targets` 皆缺 = 空补丁成功 200（不改不动盘语义由
/// store 保证）；两操作可单发可一体。
/// 请求：`{"route":str(或 name),"new_name"?:str,"targets"?:[{endpoint,model}]}`。
/// 响应：200 脱敏快照（改名后视图含新键）；
/// 400 壳（重名「已存在」/ 空池「非法」/ targets 元素形错 / new_name 非字符串）；
/// 404 壳（「路由 X 不存在」/ 成员「端点 N 不存在」）；
/// 降级 503 壳（code=proxy_unavailable）。
async fn openai_route_update(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(name) = oai_route_name(&doc) else {
        return oai_err("路由名字段缺失（route/name，须为非空字符串，非法）".to_string());
    };
    let new_name = match doc.get("new_name") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str() {
            Some(s) => Some(s),
            None => return oai_err("new_name 须为字符串（非法）".to_string()),
        },
    };
    let targets = match doc.get("targets") {
        None | Some(Value::Null) => None,
        Some(v) => match oai_targets_of(v) {
            Ok(t) => Some(t),
            Err(msg) => return oai_err(msg),
        },
    };
    let result = { store.write().await.route_update(name, new_name, targets) };
    match result {
        Ok(()) => openai_view_json(state).await,
        Err(msg) => oai_err(msg),
    }
}

/// POST `/openai/route/remove` — 功能：按路由名删除映射（整池移除）。
/// 请求：`{"name":str}`。
/// 响应：200 脱敏快照（同 GET /openai 形）；
/// 404 壳（「路由 X 不存在」，code=not_found）；降级 503 壳（code=proxy_unavailable）。
async fn openai_route_remove(
    state: &AppState,
    _request_state: (),
    body: Bytes,
) -> web::HttpResponse {
    let Some(store) = &state.openai else {
        return oai_unavailable();
    };
    let Some(doc) = oai_body_obj(&body) else {
        return oai_bad_json();
    };
    let Some(name) = doc.get("name").and_then(Value::as_str) else {
        return oai_err("路由名字段缺失（须为字符串，非法）".to_string());
    };
    if !{ store.write().await.route_remove(name) } {
        return oai_err(format!("路由 {name} 不存在"));
    }
    openai_view_json(state).await
}

/// GET `/openai/metrics` — 功能：计量快照 + 每端点在途 loads 实时视图（api 层
/// 合成，MetricsSnapshot 结构不动[指令 O6]：store 锁内只取端点 id 快照克隆，
/// gauge 读数在锁外——原子量读与 store 锁正交）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 `{totals(含 upscale_count/failover_count/fallback_count 事件轴),
/// window, slots[60], "loads":{"<端点id>":u64,…}, "now":u64(epoch-ms)}`；
/// loads 键随端点建/删增减、值 = `LoadGauge::active(id)`（可超 active_limit，
/// 基座/容灾/池强发不受闸）；降级态（openai=None）loads 为空对象。
async fn openai_metrics(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let ids: Vec<u32> = match &state.openai {
        // 快照-克隆-放锁：只取 id 集，响应组装全在锁外。
        Some(store) => {
            let view = { store.read().await.view() };
            view.endpoints.iter().map(|e| e.id).collect()
        }
        None => Vec::new(),
    };
    let mut loads = serde_json::Map::with_capacity(ids.len());
    for id in ids {
        loads.insert(
            id.to_string(),
            serde_json::json!(state.openai_loads.active(id)),
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let mut body = serde_json::to_value(state.openai_metrics.snapshot())
        .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
    if let Some(obj) = body.as_object_mut() {
        obj.insert("loads".to_string(), Value::Object(loads));
        obj.insert("now".to_string(), serde_json::json!(now));
    }
    web::HttpResponse::Ok().json(&body)
}

/// AI 中继仪表板页（编译期内嵌，单二进制哲学同 [`crate::auth::login_get`]；
/// v2 配置区返工归 Todo 4，本路由只负责落位与投递，页面内容不动）。
const AI_DASHBOARD: &str = include_str!("../resources/ai.html");

/// GET `/dashboard/ai.html` — 功能：AI 中继仪表板页（内嵌单文件；受 App 上挂的
/// cookie 门管辖，allowlist 之外不豁免——未认证 HTML GET 到不了本处理者）。
/// 请求：无请求体；响应头镜像登录页（`auth/login.rs::login_get` 样板）。
/// 响应：恒 200（门后）`text/html; charset=utf-8` + `Cache-Control: no-store`
/// + 页面全文；未认证由门控中间件回 303÷401。
async fn dashboard_ai(_req: web::HttpRequest) -> web::HttpResponse {
    web::HttpResponse::Ok()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(AI_DASHBOARD)
}

/// GET `/v1/models` — 功能：以 routes 键合成 OpenAI models 列表（本地合成，
/// 不转发上游）。注册位必须在 catch-all 之上（防吞）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 `{"object":"list","data":[{"id":路由名,"object":"model",
/// "created":0,"owned_by":"atlas_network"}]}`；空表/降级态 = 空 data。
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

/// GET `/proxy` — 功能：反代规则登记快照（锁仅覆盖取快照）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 ProxyView 数组
/// `[{"id":u32,"spec":str,"target":str,"enabled":bool,"ports":[{"listen":u16,
/// "ok":bool,"error":str}]}]`（error 在 ok=false 时携带中文原因：spec 解析失败/
/// 已禁用/监听未启动）；降级态（proxies=None）= 空数组 `[]`。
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

/// POST `/proxy/add` — 功能：登记反代规则；跨表预检（N1：先读 Forwards 占用
/// 快照即释锁，再动 Proxies）。
/// 请求：`{"spec":str}`（三段 DSL `地址:内网口:外听口`）。
/// 响应：200 单条 ProxyView（形同 GET /proxy 元素）；
/// 400 `{"error":str}` 中文（spec 解析失败，低端口文案含「推荐8443」/
/// 监听端口已被端口转发占用 / 降级「证书面不可用，反代已降级」）。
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

/// POST `/proxy/remove` — 功能：按 id 删除反代规则（graceful 停监听后端口即刻释放）。
/// 请求：`{"id":u32}`。
/// 响应：200 被删 ProxyView；404 `{"error":str}`（id 不存在，文案含「不存在」/
/// 降级「证书面不可用，反代已降级」）。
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

/// GET `/proxy/domains` — 功能：已入库域名列表。
/// 请求：无请求体、无 query。
/// 响应：恒 200 字符串数组（去重/小写/排序）。
async fn domain_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let list = state.domains.list().await;
    web::HttpResponse::Ok().json(&list)
}

/// POST `/proxy/domain/add` — 功能：域名入库并签发证书。
/// 请求：`{"domain":str}`。
/// 响应：200 入库域名（JSON 字符串，trim + 小写后回显）；
/// 400 `{"error":str}` 中文（格式校验/重复入库「已存在」/签发失败）。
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

/// POST `/proxy/domain/remove` — 功能：域名移除。
/// 请求：`{"domain":str}`。
/// 响应：200 被删域名（JSON 字符串，trim + 小写后回显）；
/// 404 `{"error":str}`（不存在）。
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
    /// `gated` = true 挂与 main.rs 同形的门控中间件（合成 AuthCfg 过
    /// `auth::gate_impl`，执行指令 2：gate_fn 读盘 OnceLock，测试机无 auth.json）；
    /// 门态就绪探针改用 allowlist 的 GET /login（/proxy 会被门打成 401）。
    async fn serve_full(
        tag: &str,
        port: u16,
        with_openai: bool,
        gated: bool,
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
            openai_loads: crate::openai_proxy::pool::LoadGauge::new(),
        };
        let svc = st.clone();
        if gated {
            gated_ports().lock().expect("门禁端口表锁").insert(port);
        }
        let handle = web::HttpServer::new(async move |_| {
            web::App::<prelude::AppState>::new()
                .middleware(web::middleware::from_fn(test_gate_fn))
                .configure(config_router)
                .build_with::<()>(svc.clone())
        })
        .workers(1)
        .disable_signals()
        .bind(("127.0.0.1", port), ntex::SharedCfg::default())
        .expect("api 环回绑定")
        .run();
        // 就绪轮询：connect + 一次真实 GET 200 才算服务就绪（首连可能撞 backpressure）
        let probe = if gated { "/login" } else { "/proxy" };
        loop {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                if http(port, "GET", probe, None).0 == 200 {
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        (st, dir, handle)
    }

    /// 小工具：http 探针闭包形状收敛（仅端口 + 路径）。
    fn http(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        http_hdr(port, method, path, body, &[])
    }

    fn http_hdr(
        port: u16,
        method: &str,
        path: &str,
        body: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (u16, String) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("连接 api");
        s.set_read_timeout(Some(std::time::Duration::from_millis(2000)))
            .expect("超时");
        let mut head = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                b.len()
            ),
            None => {
                format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n")
            }
        };
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let req = match body {
            Some(b) => format!("{head}{b}"),
            None => head,
        };
        s.write_all(req.as_bytes()).expect("发送");
        // 增量读至 EOF 或 2s 静默（ntex 可能 keep-alive 挂连接）
        let mut acc = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }
        }
        let raw = String::from_utf8_lossy(&acc).into_owned();
        let head = raw.split("\r\n\r\n").next().unwrap_or_default();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        (status, raw)
    }

    /// 既有测试入口：openai 降级态（None = 控制面空形 200）。
    async fn serve(tag: &str, port: u16) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        serve_full(tag, port, false, false).await
    }

    /// openai 注入态（门直通）。
    async fn serve_oai(
        tag: &str,
        port: u16,
        with_openai: bool,
    ) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        serve_full(tag, port, with_openai, false).await
    }

    /// 门控变体（Todo 3 页面路由门测）：合成 AuthCfg.enabled=true 的门。
    async fn serve_gated(
        tag: &str,
        port: u16,
    ) -> (prelude::AppState, PathBuf, ntex::server::Server) {
        serve_full(tag, port, false, true).await
    }

    /// 合成门配置（执行指令 2：gate_fn 读盘 OnceLock 不可注入，测试改走
    /// pub(crate) gate_impl + 自建中间件；enabled=true、gate_api=true、无口令）。
    fn gated_cfg() -> crate::auth::AuthCfg {
        crate::auth::AuthCfg {
            enabled: true,
            user: "oem".to_string(),
            phc: None,
            gate_api: true,
            ..Default::default()
        }
    }

    /// 门态端口登记表（每测试独占端口，按端口键控零竞态）：middleware 形态
    /// 全测试共用一条 App 链（App 的 WebStack 类型随 middleware 变化，if/else
    /// 分支不同型不可归一），门只对本表登记的端口生效。
    fn gated_ports() -> &'static std::sync::Mutex<std::collections::HashSet<u16>> {
        static PORTS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<u16>>> =
            std::sync::OnceLock::new();
        PORTS.get_or_init(Default::default)
    }

    /// main.rs `gate_fn` 同形中间件（allowlist 同三项，其余按合成配置过
    /// `gate_impl`）：门态 303÷401 走生产判定函数，仅配置来源不同。非门态端口
    /// 直通（等同 main.rs auth 未启用路径）。端口取自 Host  authority（http_hdr
    /// 发送 `Host: 127.0.0.1:<port>`）。
    async fn test_gate_fn<S>(
        req: web::WebRequest,
        next: web::middleware::Next<'_, S, prelude::AppState>,
    ) -> Result<web::WebResponse, web::WebError<prelude::AppState, web::DefaultError>>
    where
        S: ntex::service::Service<prelude::AppState, web::WebRequest, Res = web::WebResponse>,
        S::Error: web::WebResponseError<prelude::AppState, web::DefaultError>,
    {
        let gated = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.rsplit(':').next())
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| gated_ports().lock().expect("门禁端口表锁").contains(&p));
        if !gated {
            return next.call(req).await;
        }
        let path = req.path();
        if path == "/login" || path == "/logout" || path.starts_with("/v1") {
            return next.call(req).await;
        }
        let (http_req, payload, rstate) = req.into_parts();
        let verdict = crate::auth::gate_impl(&gated_cfg(), &http_req, true);
        let req = web::WebRequest::from_parts(http_req, payload, rstate);
        match verdict {
            Some(resp) => Ok(req.into_response(resp)),
            None => next.call(req).await,
        }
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
                r#"{{"url":"https://api.example.com/v1","apikey":"{OAI_KEY}"}}"#
            )),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("sk-abc…7890"), "回显须含掩码: {body}");
        assert!(body.contains('…'), "掩码须含「…」: {body}");
        assert!(!body.contains(OAI_KEY), "明文 key 永不出 POST 回显: {body}");
        // v2 视图：新字段随 add 全默认回显。
        assert!(body.contains(r#""active_limit":3"#), "v2 默认 active_limit: {body}");
        assert!(body.contains(r#""failover_hops":4"#), "v2 默认 failover_hops: {body}");
        assert!(body.contains(r#""failover":null"#), "v2 默认 failover: {body}");
        assert!(body.contains(r#""upscale":[]"#), "v2 默认 upscale: {body}");
        let (code, body) = http(P, "GET", "/openai", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("sk-abc…7890") && !body.contains(OAI_KEY),
            "GET 面同样恒脱敏: {body}"
        );
        // 存储侧保留全 key（脱敏只属 HTTP 面）；v2 文件无 next_id/modelnames。
        let raw = std::fs::read_to_string(dir.join("openai.json")).expect("add 即落盘");
        assert!(raw.contains(OAI_KEY), "openai.json 存全 key: {raw}");
        assert!(raw.starts_with(r#"{"version":2,"endpoints":["#), "v2 文件头形: {raw}");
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
            Some(r#"{"name":"gpt-pro","targets":[{"endpoint":1,"model":"real-a"}]}"#),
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
            Some(r#"{"name":"dup","targets":[{"endpoint":1,"model":"m"}]}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"dup","targets":[{"endpoint":1,"model":"m2"}]}"#),
        );
        assert_eq!(code, 400, "重名 400: {body}");
        assert!(body.contains("dup") && body.contains("已存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"x","targets":[{"endpoint":99,"model":"m"}]}"#),
        );
        assert_eq!(code, 404, "未知端点 404: {body}");
        assert!(body.contains("端点 99 不存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"y","targets":[{"endpoint":1,"model":"  "}]}"#),
        );
        assert_eq!(code, 400, "空模型 400: {body}");
        assert!(body.contains("模型"), "{body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_v1旧形body与坏JSON均落400中文壳() {
        // Bytes 手解码防破壳（决议账⑦）：v1 旧形（无 targets / 带 modelnames）与
        // 非 JSON 对象 body 必须落 OpenAI 中文壳 400，而非 Json 提取器默认错误体。
        let (_st, dir, handle) = serve_oai("oai_v1_body", 18777, true).await;
        const P: u16 = 18777;
        http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"https://api.x/v1","apikey":"kkkkkkkkkk"}"#),
        );
        // v1 单目标形 route body（endpoint/model 平铺、无 targets）→ 空池 400「非法」。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"name":"legacy","endpoint":1,"model":"m"}"#),
        );
        assert_eq!(code, 400, "v1 旧形 route body 须 400 壳: {body}");
        assert!(
            body.contains(r#""error""#) && body.contains(r#""type""#) && body.contains(r#""code""#),
            "须 OpenAI 壳形: {body}"
        );
        assert!(body.contains("targets") && body.contains("非法"), "点名 targets: {body}");
        // 坏 JSON body → 400 invalid_json 中文壳。
        let (code, body) = http(P, "POST", "/openai/route/remove", Some("not json {{"));
        assert_eq!(code, 400, "坏 JSON 须 400 壳: {body}");
        assert!(body.contains("JSON"), "{body}");
        // 顶层非对象（数组）同样 400 壳。
        let (code, body) = http(P, "POST", "/openai/endpoint/remove", Some(r#"[1,2]"#));
        assert_eq!(code, 400, "顶层数组须 400 壳: {body}");
        assert!(body.contains(r#""code":"invalid_json""#), "{body}");
        // endpoint/add 带 v1 modelnames 多余键 → 宽容照收（v2 未知字段纪律）。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"https://api.y/v1","apikey":"kkkkkkkkkk","modelnames":["a"]}"#),
        );
        assert_eq!(code, 200, "未知字段宽容: {body}");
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
            Some(r#"{"name":"gpt-5o","targets":[{"endpoint":1,"model":"real"}]}"#),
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

    #[ntex::test]
    async fn openai_v2端点全字段补丁与指标loads与仪表板页() {
        // Todo3 判据组：add 全字段 v2 / v1 failover:u32 旧形 400 / update 三态
        // （null 清除、patch、404、形错、越界转发）/ metrics loads+now / ai.html 页。
        let (_st, dir, handle) = serve_oai("oai_v2_ep", 18778, true).await;
        const P: u16 = 18778;
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"http://base/","apikey":"kkkkkkkkkk"}"#),
        );
        assert_eq!(code, 200, "{body}");
        // add 全字段：自定义 limit/hops + failover 指针对象 + 两组升档。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(
                r#"{"url":"https://hi/","apikey":"sk-abcdefghij1234567890","active_limit":7,
                   "failover_hops":9,"failover":{"endpoint":1,"model":"fb"},
                   "upscale":[[{"endpoint":1,"model":"pro"}],[{"endpoint":1,"model":"mini"}]]}"#,
            ),
        );
        assert_eq!(code, 200, "v2 全字段 add: {body}");
        assert!(body.contains(r#""active_limit":7"#), "limit 回显: {body}");
        assert!(body.contains(r#""failover_hops":9"#), "hops 回显: {body}");
        assert!(
            body.contains(r#""failover":{"endpoint":1,"model":"fb"}"#),
            "容灾指针 {{endpoint,model}} 对象形: {body}"
        );
        assert!(
            body.contains(
                r#""upscale":[[{"endpoint":1,"model":"pro"}],[{"endpoint":1,"model":"mini"}]]"#
            ),
            "升档组×成员回显: {body}"
        );
        assert!(!body.contains("sk-abcdefghij1234567890"), "回显脱敏: {body}");
        // v1 旧形 failover:u32（标量指针）→ 400 中文 OpenAI 壳（不静默吞、不 500）。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/add",
            Some(r#"{"url":"http://x/","apikey":"kkkkkkkkkk","failover":3}"#),
        );
        assert_eq!(code, 400, "v1 failover:u32 旧形须 400: {body}");
        assert!(
            body.contains(r#""error""#)
                && body.contains(r#""type":"invalid_request_error""#)
                && body.contains("failover")
                && body.contains("非法"),
            "400 壳点名 failover: {body}"
        );
        // update：failover:null 清除 + active_limit patch + upscale:null 清空（三态一体）。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/update",
            Some(r#"{"id":2,"failover":null,"active_limit":0,"upscale":null}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""failover":null"#), "null 清除指针: {body}");
        assert!(body.contains(r#""active_limit":0"#), "limit patch 生效: {body}");
        assert!(body.contains(r#""upscale":[]"#), "upscale:null 清空: {body}");
        // update 不存在端点 → 404 壳（not_found）。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/update",
            Some(r#"{"id":99,"active_limit":1}"#),
        );
        assert_eq!(code, 404, "update 不存在须 404: {body}");
        assert!(
            body.contains("不存在") && body.contains(r#""code":"not_found""#),
            "{body}"
        );
        // update 形错（failover 字符串）→ 400；越界 hops（store 出「非法」）→ 400 转发。
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/update",
            Some(r#"{"id":2,"failover":"x"}"#),
        );
        assert_eq!(code, 400, "{body}");
        assert!(body.contains("非法"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/endpoint/update",
            Some(r#"{"id":2,"failover_hops":99}"#),
        );
        assert_eq!(code, 400, "hops 越界走 store 400: {body}");
        assert!(body.contains("非法") && body.contains("1..16"), "{body}");
        // metrics：totals 三新计数 + loads 逐端点零 + now epoch-ms。
        let (code, body) = http(P, "GET", "/openai/metrics", None);
        assert_eq!(code, 200, "{body}");
        for k in [
            "\"upscale_count\"",
            "\"failover_count\"",
            "\"fallback_count\"",
            "\"loads\"",
            "\"now\"",
        ] {
            assert!(body.contains(k), "metrics 须含 {k}: {body}");
        }
        assert!(
            body.contains(r#""1":0"#) && body.contains(r#""2":0"#),
            "loads 每端点在途零值: {body}"
        );
        let now_at = body.find(r#""now":"#).expect("now 在") + r#""now":"#.len();
        assert!(
            body[now_at..].chars().next().is_some_and(|c| c.is_ascii_digit()),
            "now 须数值: {body}"
        );
        // 仪表板页（门直通面）：200 + text/html + no-store + 字节恒等内嵌资源。
        let page = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/resources/ai.html"))
            .expect("resources/ai.html 可读");
        let page = String::from_utf8(page).expect("ai.html utf-8");
        let (code, raw) = http(P, "GET", "/dashboard/ai.html", None);
        assert_eq!(code, 200, "{code}");
        let head = raw.split("\r\n\r\n").next().unwrap_or_default().to_lowercase();
        assert!(head.contains("content-type: text/html"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(
            head.contains(&format!("content-length: {}", page.len())),
            "body 字节数 = 资源文件: {head}"
        );
        assert!(raw.ends_with(&page), "响应体 = include_str! 资源恒等");
        // 清引用（update 已清指针与升档）后端点可删 → loads 条目随删而变。
        let (code, body) = http(P, "POST", "/openai/endpoint/remove", Some(r#"{"id":1}"#));
        assert_eq!(code, 200, "清引用后删端点: {body}");
        let (code, body) = http(P, "GET", "/openai/metrics", None);
        assert_eq!(code, 200, "{body}");
        assert!(!body.contains(r#""1":0"#), "loads 随端点删而少: {body}");
        assert!(body.contains(r#""2":0"#), "loads 其余端点仍在: {body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn openai_v2路由池与重命名与页面门控() {
        // Todo3 判据组：route/add 池 happy+空池 400+悬空 404 / route/update 改名
        // 与换池与错误分流 / 门态页面路由 303÷401（Accept: text/html 才 303[指令2]）。
        let (_st, dir, handle) = serve_oai("oai_v2_route", 18779, true).await;
        const P: u16 = 18779;
        for url in ["http://a/", "http://b/"] {
            let (code, body) = http(
                P,
                "POST",
                "/openai/endpoint/add",
                Some(&format!(r#"{{"url":"{url}","apikey":"kkkkkkkkkk"}}"#)),
            );
            assert_eq!(code, 200, "{body}");
        }
        // v2 route 键 + 两成员有序池。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(
                r#"{"route":"gpt","targets":[{"endpoint":1,"model":"m-a"},{"endpoint":2,"model":"m-b"}]}"#,
            ),
        );
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains(
                r#""gpt":{"targets":[{"endpoint":1,"model":"m-a"},{"endpoint":2,"model":"m-b"}]}"#
            ),
            "池序与 v2 值形: {body}"
        );
        // 空池 400（非法）/ 悬空端点 404 / targets 元素形错 400。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"route":"e","targets":[]}"#),
        );
        assert_eq!(code, 400, "空池 400: {body}");
        assert!(body.contains("非法"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"route":"d","targets":[{"endpoint":99,"model":"m"}]}"#),
        );
        assert_eq!(code, 404, "悬空引用 404: {body}");
        assert!(body.contains("端点 99 不存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"route":"s","targets":[{"endpoint":"1","model":"m"}]}"#),
        );
        assert_eq!(code, 400, "成员形错 400: {body}");
        assert!(body.contains("targets"), "{body}");
        // route/update 改名：旧键去、新键在、池保持。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"gpt","new_name":"gpt2"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""routes":{"gpt2""#), "改名后视图: {body}");
        assert!(!body.contains(r#""gpt":{"targets""#), "旧名已消失: {body}");
        // route/update 整池替换 + 空补丁成功。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"gpt2","targets":[{"endpoint":2,"model":"m-c"}]}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains(r#""m-c""#) && !body.contains("m-b"), "整池替换: {body}");
        let (code, body) = http(P, "POST", "/openai/route/update", Some(r#"{"route":"gpt2"}"#));
        assert_eq!(code, 200, "空补丁成功: {body}");
        // route/update 错误分流：不存在 404 / 重名 400 / 空池 400 / new_name 形错 400。
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"nope","new_name":"x"}"#),
        );
        assert_eq!(code, 404, "改名不存在 404: {body}");
        assert!(body.contains("路由 nope 不存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/add",
            Some(r#"{"route":"other","targets":[{"endpoint":1,"model":"m"}]}"#),
        );
        assert_eq!(code, 200, "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"gpt2","new_name":"other"}"#),
        );
        assert_eq!(code, 400, "改名撞名 400: {body}");
        assert!(body.contains("已存在"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"gpt2","targets":[]}"#),
        );
        assert_eq!(code, 400, "换空池 400: {body}");
        let (code, body) = http(
            P,
            "POST",
            "/openai/route/update",
            Some(r#"{"route":"gpt2","new_name":7}"#),
        );
        assert_eq!(code, 400, "new_name 非串 400: {body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
        // 门控变体（同端口续起）：未认证页面路由 → HTML GET 303、其余 401。
        let (_st2, dir2, handle2) = serve_gated("oai_v2_gate", P).await;
        let (code, raw) = http_hdr(
            P,
            "GET",
            "/dashboard/ai.html",
            None,
            &[("Accept", "text/html,application/xhtml+xml")],
        );
        assert_eq!(code, 303, "未认证 HTML GET 须 303: {raw}");
        let raw_lc = raw.to_lowercase();
        assert!(
            raw_lc.contains("location: /login?next=/dashboard/ai.html"),
            "回跳须指仪表板: {raw}"
        );
        assert!(raw_lc.contains("cache-control: no-store"), "{raw}");
        let (code, raw) = http(P, "GET", "/openai", None);
        assert_eq!(code, 401, "未认证 API 面 401: {raw}");
        assert!(raw.contains("unauthorized"), "{raw}");
        handle2.stop(true).await;
        std::fs::remove_dir_all(&dir2).ok();
    }
}
