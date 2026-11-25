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
//! | `/`                       | GET    | 无请求体 → 303 固定跳转 `Location: /dashboard/net.html`（无 query 透传、无 content 协商；机器读者改读 `/id`） |
//! | `/id`                     | GET    | 无请求体 → 200 `{"program","version","identity"}` 名片（261123 自 `/` 原形迁入，响应逐字节不变） |
//! | `/devices`                | GET    | 无请求体 → 200 PeerView 数组（对端身份列表） |
//! | `/forward`                | GET    | 无请求体 → 200 RuleState 数组（逐端口 ok/error；含 enabled/note 治理回显） |
//! | `/forward/add`            | POST   | `{"spec":str,"auth"?:str,"note"?:str}`（auth 出现且 ≠"none" → 400 防静默吞；note 入库回显）→ 200 RuleState（部分成功含 ports[].error）/ 400 `{"error"}` |
//! | `/forward/remove`         | POST   | `{"id":u32}` → 200 被删 RuleState / 404 `{"error"}` |
//! | `/forward/toggle`         | POST   | `{"id":u32,"enabled":bool}` → 204（Term 拆除保占口 / 重展开重挂，锁内完成）/ 404 `{"error"}`（id 不存在）/ 400（缺字段、非 bool） |
//! | `/proxy`                  | GET    | 无请求体 → 200 ProxyView 数组（含 enabled/auth/note 治理回显；降级态 `[]`） |
//! | `/proxy/add`              | POST   | `{"spec":str,"auth"?:str,"note"?:str}`（auth 缺省 **"portal"**=行为变更钉死；非法值 400）→ 200 ProxyView / 400 `{"error"}` |
//! | `/proxy/remove`           | POST   | `{"id":u32}` → 200 被删 ProxyView / 404 `{"error"}` |
//! | `/proxy/toggle`           | POST   | `{"id":u32,"enabled":bool}` → 204（优雅停→让位确认≤250ms→重挂，重挂失败单次退避后 500，enabled 不回滚）/ 404 `{"error"}` / 400 |
//! | `/proxy/set_auth`         | POST   | `{"id":u32,"auth":"none"\|"portal"}` → 204（同款优雅停编排；冷规则 NoChange 纯落库）/ 404（id 不存在）/ 400（auth 非法值、id 为转发规则「不适用」） |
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
//! | `/dashboard/net.html`     | GET    | 无请求体 → 200 内嵌网络控制台页（`resources/net.html` include_str!；`text/html` + no-store；受 cookie 门管辖不豁免） |
//! | `/dashboard/fonts/maple-mono-regular.woff2` | GET | 无请求体 → 200 内嵌字体（`resources/fonts/maple_mono/maple-mono-regular.woff2` include_bytes!；`font/woff2` + `Cache-Control: public, max-age=31536000, immutable`；**门控 allowlist 豁免**，未登录亦可取——登录页需要） |
//! | `/dashboard/fonts/maple-mono-medium.woff2`  | GET | 同上（medium 字重，`maple-mono-medium.woff2`；门控豁免同） |
//! | `/v1/{_tail}*` ★          | ANY    | catch-all：以上未命中的 /v1 任意路径 → 404 OpenAI 中文壳 |
//!
//! **认证门控**（auth.json `auth.enabled=true` 且 `gate.api=true` 时生效）：
//! main.rs 单一 `from_fn` 中间件对**本表除 allowlist（`/login`、`/logout`、
//! `/v1` 前缀、`/dashboard/fonts` 前缀，判定函数 `auth::gate_allowlisted`）外的
//! 全部路由**（含 `/`、`/id`、`/dashboard/ai.html`、`/dashboard/net.html`）做 cookie 会话校验——未认证 HTML GET
//! （`Accept: text/html`）→ 303 `/login?next=…`、其余 → 401
//! `{"error":"unauthorized"}`；`/v1` 面豁免 cookie 门，改由
//! `auth::relay_authorize` 自查 `Authorization: Bearer`（下一装配包接线 relay.rs）。

use ntex::http::header;
use ntex::util::Bytes;
use ntex::web;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http_proxy::GovChange;
use crate::net_store::{Auth, Kind};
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

/// POST /forward/add 请求体：auth 显式承载（任何非 "none" 值 → 400，防 serde 静默
/// 吞掉误传的 portal 期望）；note 可选入库（note/spec 编辑 = remove+add，IS-4）。
#[derive(Deserialize)]
struct SpecReq {
    spec: String,
    auth: Option<String>,
    note: Option<String>,
}

/// POST /proxy/add 请求体：auth 可选字符串（缺省 **portal**，行为变更钉死测试；
/// "none"|"portal" 之外 → 400）；note 可选入库并随视图回显。
#[derive(Deserialize)]
struct ProxyAddReq {
    spec: String,
    auth: Option<String>,
    note: Option<String>,
}

/// POST /forward/toggle、/proxy/toggle 请求体（enabled 非 bool / 缺字段 → 提取器 400）。
#[derive(Deserialize)]
struct ToggleReq {
    id: u32,
    enabled: bool,
}

/// POST /proxy/set_auth 请求体（auth 手解 [`parse_auth`]，非法值 400 中文壳）。
#[derive(Deserialize)]
struct SetAuthReq {
    id: u32,
    auth: String,
}

/// POST /forward/remove 等请求体
#[derive(Deserialize)]
struct IdReq {
    id: u32,
}

/// 线上 auth 文案 → 枚举（与 `Auth::as_str`/serde 线上名同字的显式手解缝；
/// 未知值回 None 由调用方出 400 中文壳）。
fn parse_auth(s: &str) -> Option<Auth> {
    match s {
        "none" => Some(Auth::None),
        "portal" => Some(Auth::Portal),
        _ => None,
    }
}

/// net 写面错误 → 响应：中文文案含「不存在」→ 404，其余（不适用/校验类）→ 400。
fn net_err(msg: String) -> web::HttpResponse {
    let mut builder = if msg.contains("不存在") {
        web::HttpResponse::NotFound()
    } else {
        web::HttpResponse::BadRequest()
    };
    builder.json(&ErrorBody { error: msg })
}

/// 错误响应体：`{"error":"..."}`
#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

/// GET `/` — 功能：控制台入口固定跳转（运维者敲根路径即达网络控制台）。
/// 请求：无请求体；不透传 query、不做 content 协商（恒 303，机器读者改读
/// [`id_card`]（GET `/id`）取名片）。
/// 响应：恒 303 `Location: /dashboard/net.html` + `Cache-Control: no-store`
/// （门态未认证先到门：303 `/login?next=/`，登录后回跳本处理者再 303 达页）。
async fn root_redirect() -> web::HttpResponse {
    web::HttpResponse::SeeOther()
        .header(header::LOCATION, "/dashboard/net.html")
        .header(header::CACHE_CONTROL, "no-store")
        .build()
}

/// GET `/id` — 功能：本机名片，其它设备据此识别“这是谁、什么版本”
/// （261123 起自 `/` 原形迁入，响应逐字节不变；门控地位 = 旧 `/`，不豁免）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 `{"program":str,"version":str,"identity":str}`。
async fn id_card(state: &AppState, _request_state: ()) -> web::HttpResponse {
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
    let snapshot = { state.net.lock().await.fw.view() };
    web::HttpResponse::Ok().json(&snapshot)
}

/// POST `/forward/add` — 功能：按 DSL 登记转发规则（`Net::apply_add`：id 由 Store
/// 签发、跨表占用互查在同锁内直读反代投影、组合落盘一次完成）；成功/部分成功同走
/// 200（失败端口在 ports[].error 内携带）。
/// 请求：`{"spec":str,"auth"?:str,"note"?:str}`（转发 DSL；auth 出现且 ≠"none" →
/// 400——auth 是反代专有字段，显式拒绝防 serde 静默吞；note 入库随视图回显，
/// note/spec 编辑 = remove+add（id 轮转，IS-4））。
/// 响应：200 RuleState（形同 GET /forward 元素，部分成功含 ports[].error）；
/// 400 `{"error":str}`（spec 非法 / auth 非 none / 监听端口已被反向代理占用）。
async fn forward_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<SpecReq>,
) -> web::HttpResponse {
    if body.auth.as_deref().is_some_and(|a| a != "none") {
        return web::HttpResponse::BadRequest().json(&ErrorBody {
            error: "auth 字段仅反代适用，转发仅接受 \"none\" 或省略".to_string(),
        });
    }
    let mut net = state.net.lock().await;
    let note = body.note.clone().unwrap_or_default();
    match net.apply_add(Kind::Forward, body.spec.clone(), note, Auth::None).await {
        Ok(id) => {
            #[expect(clippy::expect_used, reason = "apply_add Ok ⇒ 注册表已登记该 id，同锁视图必然可见")]
            let rule = net.fw.view().into_iter().find(|r| r.id == id).expect("登记回读");
            web::HttpResponse::Ok().json(&rule)
        }
        Err(msg) => web::HttpResponse::BadRequest().json(&ErrorBody { error: msg }),
    }
}

/// POST `/forward/toggle` — 功能：转发规则运行时启停（`Net::apply_toggle`：锁内
/// 「注册表动作→记录写回→落盘」；停用 = Term 拆除 + 让位确认（≤1s）且
/// RuleState 保留继续占口（D10），重开 = spec 重展开逐映射重绑（部分失败
/// ports[].ok=false 如实回显、规则整体仍 enabled））。
/// 请求：`{"id":u32,"enabled":bool}`。
/// 响应：204（重启保持：enabled 已入 net.json）；404 `{"error":str}`（id 不存在）；
/// 400（缺字段 / enabled 非 bool）。
async fn forward_toggle(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<ToggleReq>,
) -> web::HttpResponse {
    let mut net = state.net.lock().await;
    match net.apply_toggle(Kind::Forward, body.id, body.enabled).await {
        // 转发侧运行期动作已在锁内完成；GovChange 仅反代侧产出。
        Ok(_) => web::HttpResponse::NoContent().build(),
        Err(msg) => net_err(msg),
    }
}

/// POST `/forward/remove` — 功能：按 id 删除转发规则（`Net::apply_remove`：注册表
/// 摘除 + 记录摘除 + 落盘，同锁一次完成）。
/// 请求：`{"id":u32}`。
/// 响应：200 被删 RuleState；404 `{"error":str}`（id 不存在）。
async fn forward_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<IdReq>,
) -> web::HttpResponse {
    let mut net = state.net.lock().await;
    let snapshot = net.fw.view().into_iter().find(|r| r.id == body.id);
    if let Err(msg) = net.apply_remove(Kind::Forward, body.id) {
        return web::HttpResponse::NotFound().json(&ErrorBody { error: msg });
    }
    let Some(rule) = snapshot else {
        return web::HttpResponse::NotFound().json(&ErrorBody { error: "规则不存在".to_string() });
    };
    web::HttpResponse::Ok().json(&rule)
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
    cfg.route("/", web::get().to(root_redirect));
    cfg.route("/id", web::get().to_with_state(id_card));
    cfg.route("/devices", web::get().to_with_state(devices));
    cfg.route("/forward", web::get().to_with_state(forward_list));
    cfg.route("/forward/add", web::post().to_with_state(forward_add));
    cfg.route("/forward/remove", web::post().to_with_state(forward_remove));
    cfg.route("/forward/toggle", web::post().to_with_state(forward_toggle));
    cfg.route("/proxy", web::get().to_with_state(proxy_list));
    cfg.route("/proxy/add", web::post().to_with_state(proxy_add));
    cfg.route("/proxy/remove", web::post().to_with_state(proxy_remove));
    cfg.route("/proxy/toggle", web::post().to_with_state(proxy_toggle));
    cfg.route("/proxy/set_auth", web::post().to_with_state(proxy_set_auth));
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
    cfg.route("/dashboard/net.html", web::get().to(dashboard_net));
    // 内嵌字体资产（woff2 二进制投递；`/dashboard/fonts` 前缀在门控 allowlist
    // 豁免——登录页也要能渲染字体，见 `auth::gate_allowlisted`）。
    cfg.route(
        "/dashboard/fonts/maple-mono-regular.woff2",
        web::get().to(font_maple_mono_regular),
    );
    cfg.route(
        "/dashboard/fonts/maple-mono-medium.woff2",
        web::get().to(font_maple_mono_medium),
    );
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

/// 网络控制台页（编译期内嵌，单二进制哲学同 [`dashboard_ai`]；Todo 1 落契约
/// 骨架，三区交互逻辑属 Todo 2）。
const NET_DASHBOARD: &str = include_str!("../resources/net.html");

/// GET `/dashboard/net.html` — 功能：网络控制台页（内嵌单文件；受 App 上挂的
/// cookie 门管辖，allowlist 之外不豁免——未认证 HTML GET 到不了本处理者）。
/// 请求：无请求体；响应头镜像登录页（`auth/login.rs::login_get` 样板）。
/// 响应：恒 200（门后）`text/html; charset=utf-8` + `Cache-Control: no-store`
/// + 页面全文；未认证由门控中间件回 303÷401。
async fn dashboard_net(_req: web::HttpRequest) -> web::HttpResponse {
    web::HttpResponse::Ok()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(NET_DASHBOARD)
}

/// Maple Mono 字重集（编译期内嵌 woff2 二进制，单二进制哲学同
/// [`dashboard_ai`]；登录页与两仪表板共用代码字体）。
/// 缓存头取 `public, max-age=31536000, immutable`：字体子集内容随二进制版本变化
/// 而 URL 不带版本参数，长 max-age + immutable 在「本地局域网工具 + 版本更新即
/// 换二进制」的前提下可接受——代价是改版后老浏览器最长一年仍用旧字体（视觉回落、
/// 非功能损坏），强刷即自愈，故不为字体引入版本查询参数。
const MAPLE_MONO_REGULAR: &[u8] = include_bytes!("../resources/fonts/maple_mono/maple-mono-regular.woff2");
const MAPLE_MONO_MEDIUM: &[u8] = include_bytes!("../resources/fonts/maple_mono/maple-mono-medium.woff2");

/// 字体投递共用响应形（`font/woff2` + immutable 长缓存，理由见
/// [`MAPLE_MONO_REGULAR`] 注释）。
fn woff2(body: &'static [u8]) -> web::HttpResponse {
    web::HttpResponse::Ok()
        .header(header::CONTENT_TYPE, "font/woff2")
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(body)
}

/// GET `/dashboard/fonts/maple-mono-regular.woff2` — 功能：Maple Mono Regular
/// 字体（内嵌二进制；在门控 allowlist 内，未登录亦 200，见模块头「认证门控」）。
/// 请求：无请求体。响应：恒 200 `font/woff2` + immutable 长缓存头 + 字体全文。
async fn font_maple_mono_regular(_req: web::HttpRequest) -> web::HttpResponse {
    woff2(MAPLE_MONO_REGULAR)
}

/// GET `/dashboard/fonts/maple-mono-medium.woff2` — 功能：Maple Mono Medium
/// 字体（内嵌二进制；门控豁免同 [`font_maple_mono_regular`]）。
/// 请求：无请求体。响应：恒 200 `font/woff2` + immutable 长缓存头 + 字体全文。
async fn font_maple_mono_medium(_req: web::HttpRequest) -> web::HttpResponse {
    woff2(MAPLE_MONO_MEDIUM)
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

/// GET /proxy 单规则形（id/spec/target/enabled/auth/note/ports，镜像 RuleState 惯例；
/// auth="none"|"portal" 经 [`Auth::as_str`]、note 原样——治理字段 additive 回显）。
#[derive(Serialize)]
struct ProxyView {
    id: u32,
    spec: String,
    target: String,
    enabled: bool,
    auth: String,
    note: String,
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
                auth: r.auth.as_str().to_string(),
                note: r.note,
                enabled: r.enabled,
                ports: vec![ProxyPort { listen: outer, ok, error }],
            }
        })
        .collect()
}

/// GET `/proxy` — 功能：反代规则登记快照（锁仅覆盖取快照）。
/// 请求：无请求体、无 query。
/// 响应：恒 200 ProxyView 数组
/// `[{"id":u32,"spec":str,"target":str,"enabled":bool,"auth":"none"|"portal",
/// "note":str,"ports":[{"listen":u16,"ok":bool,"error":str}]}]`（error 在 ok=false
/// 时携带中文原因：spec 解析失败/已禁用/监听未启动）；空表 = 空数组 `[]`
/// （证书面降级由失败缝承载，规则照登）。
async fn proxy_list(state: &AppState, _request_state: ()) -> web::HttpResponse {
    let snapshot = { state.net.lock().await.px.view() };
    let serving: Vec<u16> = state
        .proxy_spawner
        .as_ref()
        .map_or(Vec::new(), |sp| sp.serving());
    web::HttpResponse::Ok().json(&proxy_views(snapshot, &serving))
}

/// POST `/proxy/add` — 功能：登记反代规则（`Net::apply_add`：id 由 Store 签发、
/// 跨表占用互查在同锁内直读转发投影、组合落盘一次完成；auth/note 按枚举/字符串
/// 贯通 `px.add_gated`）。
/// 请求：`{"spec":str,"auth"?:str,"note"?:str}`（三段 DSL `地址:内网口:外听口`；
/// **auth 缺省 = "portal"**——运行期新增默认过登录门，相对旧「缺省不门控」为
/// 钉死测试的行为变更；"none"|"portal" 之外 400；note 原样入库随视图回显）。
/// 响应：200 单条 ProxyView（形同 GET /proxy 元素）；
/// 400 `{"error":str}` 中文（spec 解析失败，低端口文案含「推荐8443」/ auth 非法 /
/// 监听端口已被端口转发占用）。
async fn proxy_add(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<ProxyAddReq>,
) -> web::HttpResponse {
    let auth = match body.auth.as_deref() {
        None => Auth::Portal,
        Some(s) => {
            let Some(a) = parse_auth(s) else {
                return web::HttpResponse::BadRequest().json(&ErrorBody {
                    error: format!("auth 须为 \"none\" 或 \"portal\"，收到 {s:?}"),
                });
            };
            a
        }
    };
    let mut net = state.net.lock().await;
    let note = body.note.clone().unwrap_or_default();
    match net.apply_add(Kind::Proxy, body.spec.clone(), note, auth).await {
        Ok(id) => {
            #[expect(clippy::expect_used, reason = "apply_add Ok ⇒ 注册表已登记该 id，同锁视图必然可见")]
            let rule = net.px.view().into_iter().find(|r| r.id == id).expect("登记回读");
            let serving: Vec<u16> = state
                .proxy_spawner
                .as_ref()
                .map_or(Vec::new(), |sp| sp.serving());
            web::HttpResponse::Ok().json(&proxy_views(vec![rule], &serving).remove(0))
        }
        Err(msg) => web::HttpResponse::BadRequest().json(&ErrorBody { error: msg }),
    }
}

/// POST `/proxy/toggle` — 功能：反代规则运行时启停（`Net::apply_toggle` 锁内改
/// 记录+落库；spawner 属主的优雅停在**锁外**编排，TlsSpawner ⟂ Net 锁正交）：
/// 停用 = `stop(outer).await` + 让位确认（connect-refused ≤250ms），记录留表
/// 继续占口（D10）；重开 = `px.reattach` 直挂（Start 携带记录现值 auth）。
/// 请求：`{"id":u32,"enabled":bool}`。
/// 响应：204；404 `{"error":str}`（id 不存在）；400（缺字段 / enabled 非 bool）；
/// 500（重挂失败经单次 ~50ms 退避重试仍失败——enabled 已持久化**不回滚**，
/// 视图如实回显「监听未启动」，下次挂接机会自然恢复）。
async fn proxy_toggle(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<ToggleReq>,
) -> web::HttpResponse {
    let change = {
        let mut net = state.net.lock().await;
        match net.apply_toggle(Kind::Proxy, body.id, body.enabled).await {
            Ok(change) => change,
            Err(msg) => return net_err(msg),
        }
    };
    gov_orchestrate(state, body.id, change).await
}

/// POST `/proxy/set_auth` — 功能：反代规则改认证方式（`Net::apply_set_auth`：
/// 锁内改记录+落库，热规则经同款「优雅停→让位确认→重挂」编排即时生效；
/// 冷规则（已停用）只落库，NoChange，下次挂接自然携带新值）。
/// 请求：`{"id":u32,"auth":"none"|"portal"}`。
/// 响应：204；404 `{"error":str}`（id 不存在）；400（auth 非法值 / id 为转发规则
/// 「不适用」）；500（重挂失败，语义同 /proxy/toggle）。
async fn proxy_set_auth(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<SetAuthReq>,
) -> web::HttpResponse {
    let Some(auth) = parse_auth(&body.auth) else {
        return web::HttpResponse::BadRequest().json(&ErrorBody {
            error: format!("auth 须为 \"none\" 或 \"portal\"，收到 {:?})", body.auth),
        });
    };
    let change = {
        let mut net = state.net.lock().await;
        match net.apply_set_auth(body.id, auth) {
            Ok(change) => change,
            Err(msg) => return net_err(msg),
        }
    };
    gov_orchestrate(state, body.id, change).await
}

/// [`GovChange`] → 锁外编排执行（计划 D11/task-5 §8 契约）：
/// Reattach = 优雅停+让位确认 → 重挂；Detach = 仅优雅停（记录占口保留）；
/// Attach = 直接重挂（此前无监听可停）；`None`（含 NoChange）= 无挂接面动作。
async fn gov_orchestrate(
    state: &AppState,
    id: u32,
    change: Option<GovChange>,
) -> web::HttpResponse {
    let Some(change) = change else {
        return web::HttpResponse::NoContent().build();
    };
    match change {
        GovChange::NoChange => web::HttpResponse::NoContent().build(),
        GovChange::Detach { outer } => {
            stop_and_confirm(state, outer).await;
            web::HttpResponse::NoContent().build()
        }
        GovChange::Attach { outer } => reattach_or_bad(state, id, outer).await,
        GovChange::Reattach { outer } => {
            stop_and_confirm(state, outer).await;
            reattach_or_bad(state, id, outer).await
        }
    }
}

/// 优雅停 + 让位确认（proxy.rs「stop后拒连且可再start」先例形）：spawner 缺席
/// （证书面降级）时无监听可停，直接成功；stop 本身对「未注册」回 Err（注册表
/// 判定与 spawner 现实分歧，如挂接期缝失败）——目标态「不在听」由让位确认兜底。
async fn stop_and_confirm(state: &AppState, outer: u16) {
    if let Some(sp) = &state.proxy_spawner
        && let Err(e) = sp.stop(outer).await
    {
        log::debug!("反代监听 {outer} 优雅停跳过: {e}");
    }
    wait_refused(outer).await;
}

/// 重挂（reattach）+ 单次 ~50ms 退避重试；仍失败时若端口实际在服务
/// （spawner 重复 Err 吸收，start_rule 幂等拒绝形）按达成回 204，否则 500 +
/// error 日志（enabled/auth 持久化不回滚，视图如实回显）。
async fn reattach_or_bad(state: &AppState, id: u32, outer: u16) -> web::HttpResponse {
    {
        let mut net = state.net.lock().await;
        if net.px.reattach(id).is_ok() {
            return web::HttpResponse::NoContent().build();
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let retry = {
        let mut net = state.net.lock().await;
        net.px.reattach(id)
    };
    match retry {
        Ok(()) => web::HttpResponse::NoContent().build(),
        Err(msg) => {
            if state
                .proxy_spawner
                .as_ref()
                .is_some_and(|sp| sp.serving().contains(&outer))
            {
                // spawner 重复 Err 吸收（start_rule 幂等拒绝）：目标态「端口在服务」已达成。
                log::warn!("反代规则 {id} 重挂报重复但监听 {outer} 已在服务，按达成吸收: {msg}");
                return web::HttpResponse::NoContent().build();
            }
            log::error!("反代规则 {id} 重挂监听 {outer} 失败（重试一次后）: {msg}");
            web::HttpResponse::InternalServerError().json(&ErrorBody { error: msg })
        }
    }
}

/// 让位确认：轮询 connect 至拒绝，预算 ≤250ms（超时放弃照常继续——重挂的真实
/// bind 结果兜底回显）。
async fn wait_refused(outer: u16) {
    for _ in 0..25 {
        if tokio::net::TcpStream::connect(("127.0.0.1", outer)).await.is_err() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// POST `/proxy/remove` — 功能：按 id 删除反代规则（`Net::apply_remove` 同锁摘除
/// + 落盘；graceful 停监听后端口即刻释放）。
/// 请求：`{"id":u32}`。
/// 响应：200 被删 ProxyView；404 `{"error":str}`（id 不存在，文案含「不存在」）。
async fn proxy_remove(
    state: &AppState,
    _request_state: (),
    body: web::types::Json<IdReq>,
) -> web::HttpResponse {
    let snapshot = {
        let mut net = state.net.lock().await;
        let snap = net.px.view().into_iter().find(|r| r.id == body.id);
        match net.apply_remove(Kind::Proxy, body.id) {
            Ok(()) => snap,
            Err(msg) => {
                return web::HttpResponse::NotFound().json(&ErrorBody { error: msg });
            }
        }
    };
    let Some(rule) = snapshot else {
        return web::HttpResponse::NotFound()
            .json(&ErrorBody { error: "规则不存在".to_string() });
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
    use crate::net_store::{Net, Store};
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
        let spawner = proxy::TlsSpawner::new(tls::CertTable::load(&fixtures()).expect("fixture 表"));
        let mut px = Proxies::new();
        px.set_spawner(proxy::into_spawner(&spawner));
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
        let net_path = dir.join("net.json");
        let net = Net { store: Store::load(&net_path), fw: Forwards::new(), px, net_path };
        let st = prelude::AppState {
            identity: prelude::Identity { identity: "t4-test".to_string() },
            peers: std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            net: std::sync::Arc::new(tokio::sync::Mutex::new(net)),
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

    /// 二进制探针（http_hdr 同形、返回原始字节不 lossy）：woff2 等非 UTF-8
    /// 响应的逐字节恒等比对专用；GET、无请求体。
    fn http_get_bytes(port: u16, path: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("连接 api");
        s.set_read_timeout(Some(std::time::Duration::from_millis(2000)))
            .expect("超时");
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .expect("发送");
        let mut acc = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
            }
        }
        let head = String::from_utf8_lossy(
            &acc[..acc.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(acc.len())],
        )
        .into_owned();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        (status, acc)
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

    /// main.rs `gate_fn` 同形中间件（allowlist 直调生产判定函数
    /// `auth::gate_allowlisted`——与 gate_fn 共用单一真相源、零漂移；其余按合成配置过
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
        if crate::auth::gate_allowlisted(path) {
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
        // 治理字段 additive 回显；/proxy/add 缺省 auth=portal（Todo 6 行为变更，
        // 本行即钉死点之一；显式 none 的对照见 路由_proxy_add_auth缺省portal与非法400）。
        assert!(body.contains("\"auth\":\"portal\"") && body.contains("\"note\":\"\""), "{body}");
        assert!(body.contains("\"enabled\":true"), "{body}");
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

    // ─────────────────────── Todo 6：toggle / set_auth / add 治理字段 ───────────────────────

    /// 定标应答器：accept 循环逐连接写 tag（3s 无新连接收口；转发目标侧证据源，
    /// 探针连接与真读连接各自独立应答）。
    fn tag_responder(port: u16, tag: &'static [u8]) {
        std::thread::spawn(move || {
            let l = std::net::TcpListener::bind(("127.0.0.1", port)).expect("应答器绑定");
            l.set_nonblocking(true).expect("非阻塞");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
            while std::time::Instant::now() < deadline {
                match l.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.write_all(tag);
                        std::thread::sleep(std::time::Duration::from_millis(200));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    /// 裸 TCP connect 探针（TLS/转发监听在 TCP 层可达即真）。
    fn tcp_open(port: u16) -> bool {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    }

    #[ntex::test]
    async fn 路由_反代toggle双向与停用占口双向互斥() {
        // 验收①（反代侧）+⑤（停用口互斥·反代方向）+ 优雅停/重挂端到端。
        let (_st, dir, handle) = serve("t6_pxtoggle", 18950).await;
        const P: u16 = 18950;
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:18951"}"#));
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"ok\":true") && tcp_open(18951), "add 后即听: {body}");
        // 停用 → 204、监听离场、视图回显禁用且 ok 保留（占口未听，D10）。
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":false}"#));
        assert_eq!(code, 204, "toggle off: {code}");
        assert!(!tcp_open(18951), "优雅停+让位确认后必须拒连");
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"enabled\":false") && body.contains("已禁用"),
            "停用回显: {body}"
        );
        // 停用规则继续占口：本表同口 add 拒 + 对侧转发 add 拒（双向互斥之一）。
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:18951"}"#));
        assert_eq!(code, 400, "停用仍占口: {body}");
        assert!(body.contains("已被占用"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18951] => localhost,[18999]"}"#),
        );
        assert_eq!(code, 400, "停用反代口对侧拒占: {body}");
        assert!(body.contains("已被反向代理占用"), "{body}");
        // 重开 → 直挂恢复监听。
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 204, "toggle on: {code}");
        assert!(tcp_open(18951), "重开恢复监听");
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"ok\":true"), "重开回显在听: {body}");
        // 同值 toggle = NoChange 幂等 204。
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 204, "同值幂等: {code}");
        // 错误面：未知 id 404 / enabled 非 bool 400 / 缺字段 400。
        let (code, body) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":99,"enabled":false}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("不存在"), "{body}");
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":"yes"}"#));
        assert_eq!(code, 400, "非 bool 须 400");
        let (code, _) = http(P, "POST", "/proxy/toggle", Some("{}"));
        assert_eq!(code, 400, "缺字段须 400");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_转发toggle双向与note回显与停用占口() {
        // 验收①（转发侧）+④（RuleState 新旧字段形状）+⑤（停用口互斥·转发方向）。
        let (_st, dir, handle) = serve("t6_fwdtoggle", 18953).await;
        const P: u16 = 18953;
        tag_responder(18955, b"FWD-TAG\n");
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18954] => localhost,[18955]","note":"维护停用窗"}"#),
        );
        assert_eq!(code, 200, "{body}");
        // 验收④：RuleState additive 字段（enabled/note）线上形状。
        assert!(
            body.contains("\"enabled\":true") && body.contains("\"note\":\"维护停用窗\""),
            "add 回显治理字段: {body}"
        );
        let (code, body) = http(P, "GET", "/forward", None);
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"note\":\"维护停用窗\""), "list 回显 note: {body}");
        // 停用 → 让位（set_enabled 锁内 ≤1s 确认已过）+ ok 保留占口。
        let (code, _) = http(P, "POST", "/forward/toggle", Some(r#"{"id":1,"enabled":false}"#));
        assert_eq!(code, 204, "toggle off: {code}");
        assert!(!tcp_open(18954), "停用后必须拒连");
        let (code, body) = http(P, "GET", "/forward", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"enabled\":false") && body.contains("\"ok\":true"),
            "停用形 = enabled:false 且 ok 保留（占口未听）: {body}"
        );
        // 停用转发口：反代侧同口 add 拒（双向互斥之二）。
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:18954"}"#));
        assert_eq!(code, 400, "停用转发口对侧拒占: {body}");
        assert!(body.contains("已被端口转发占用"), "{body}");
        // 重开 → spec 重展开重挂，转发面真实恢复（应答器证据）。
        let (code, _) = http(P, "POST", "/forward/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 204, "toggle on: {code}");
        assert!(tcp_open(18954), "重开恢复监听");
        let mut s = std::net::TcpStream::connect(("127.0.0.1", 18954)).expect("连转发口");
        s.set_read_timeout(Some(std::time::Duration::from_millis(1500)))
            .expect("超时");
        let mut buf = [0u8; 8];
        let n = s.read(&mut buf).expect("读应答");
        assert_eq!(&buf[..n], b"FWD-TAG\n", "重展开必须把流量导回原目标");
        // 错误面。
        let (code, body) = http(P, "POST", "/forward/toggle", Some(r#"{"id":99,"enabled":true}"#));
        assert_eq!(code, 404, "{body}");
        assert!(body.contains("不存在"), "{body}");
        let (code, _) = http(P, "POST", "/forward/toggle", Some(r#"{"id":1}"#));
        assert_eq!(code, 400, "缺 enabled 须 400");
        // 落盘（重启保持的真相源侧）：net.json 携 enabled 与 note。
        let raw = std::fs::read_to_string(dir.join("net.json")).expect("toggle 即落盘");
        assert!(raw.contains("\"enabled\": true") && raw.contains("维护停用窗"), "{raw}");
        assert!(raw.contains("\"kind\": \"forward\""), "{raw}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_proxy_add_auth缺省portal与非法400与note回显() {
        // 验收②：auth 缺省 → portal（行为变更钉死）；显式 none 回显 none；非法值 400；
        // note 贯通入库（Todo4 偏差修复：add 期回显+列表回显）。
        let (_st, dir, handle) = serve("t6_addauth", 18957).await;
        const P: u16 = 18957;
        // 缺省 auth → portal（钉死）。
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:18958"}"#));
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"auth\":\"portal\""), "缺省必须 portal: {body}");
        // 显式 none + note。
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18959","auth":"none","note":"直透口"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"auth\":\"none\"") && body.contains("\"note\":\"直透口\""),
            "显式 none/note 回显: {body}"
        );
        // 非法 auth 值（含大小写敏感）→ 400 点名 auth；auth:null 视同缺省。
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18960","auth":"Portal"}"#),
        );
        assert_eq!(code, 400, "非法 auth: {body}");
        assert!(body.contains("auth"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18960","auth":null}"#),
        );
        assert_eq!(code, 200, "auth:null 视同缺省: {body}");
        assert!(body.contains("\"auth\":\"portal\""), "{body}");
        // 列表回显两形态 + note 端到端。
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"auth\":\"portal\"")
                && body.contains("\"auth\":\"none\"")
                && body.contains("直透口"),
            "list 全量治理回显: {body}"
        );
        // net.json pretty 字节钉（冒号后空格）。
        let raw = std::fs::read_to_string(dir.join("net.json")).expect("add 即落盘");
        assert!(raw.contains("\"auth\": \"portal\"") && raw.contains("\"auth\": \"none\""), "{raw}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_forward_add_auth非none拒400与set_auth不适用() {
        // 验收③：/forward/add 携 auth:"portal" → 400（防 serde 静默吞）；"none" 照收；
        // /proxy/set_auth 打转发 id → 400「不适用」（选定形；未知 id 仍 404）。
        let (_st, dir, handle) = serve("t6_fwdauth", 18962).await;
        const P: u16 = 18962;
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18963] => localhost,[18999]","auth":"portal","note":"x"}"#),
        );
        assert_eq!(code, 400, "转发 add auth=portal 须 400: {body}");
        assert!(body.contains("auth") && body.contains("转发"), "{body}");
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18963] => localhost,[18999]","note":"转发备注"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("\"note\":\"转发备注\""), "note 入库回显: {body}");
        let (code, body) = http(
            P,
            "POST",
            "/forward/add",
            Some(r#"{"spec":"127.0.0.1,[18964] => localhost,[18999]","auth":"none"}"#),
        );
        assert_eq!(code, 200, "显式 none 须照收: {body}");
        // set_auth 面：转发 id → 400 不适用；未知 id → 404；非法 auth → 400。
        let (code, body) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":1,"auth":"none"}"#));
        assert_eq!(code, 400, "set_auth 打转发 id 须 400: {body}");
        assert!(body.contains("不适用"), "{body}");
        let (code, body) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":99,"auth":"none"}"#));
        assert_eq!(code, 404, "set_auth 未知 id 须 404: {body}");
        assert!(body.contains("不存在"), "{body}");
        let (code, body) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":1,"auth":"bogus"}"#));
        assert_eq!(code, 400, "非法 auth 须 400: {body}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_set_auth热改重挂即时生效冷改nochange() {
        // 验收②延伸：热规则 none→portal 经「优雅停→让位确认→重挂」即时生效且
        // 仍在服务；冷规则改 auth 只落库（NoChange），重开时自然携带新值。
        let (_st, dir, handle) = serve("t6_setauth", 18966).await;
        const P: u16 = 18966;
        let (code, body) = http(
            P,
            "POST",
            "/proxy/add",
            Some(r#"{"spec":"1.2.3.4:80:18967","auth":"none"}"#),
        );
        assert_eq!(code, 200, "{body}");
        assert!(tcp_open(18967), "add 后即听");
        let (code, _) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":1,"auth":"portal"}"#));
        assert_eq!(code, 204, "热改 auth: {code}");
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"auth\":\"portal\"") && body.contains("\"ok\":true"),
            "热改后视图=portal 且重挂仍在服务: {body}"
        );
        assert!(tcp_open(18967), "重挂后监听必须可达");
        // 同值重设 = NoChange 幂等。
        let (code, _) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":1,"auth":"portal"}"#));
        assert_eq!(code, 204, "同值幂等: {code}");
        // 冷改：停用后改 none → 204、监听离场、值已落库；重开携带新值。
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":false}"#));
        assert_eq!(code, 204);
        let (code, _) = http(P, "POST", "/proxy/set_auth", Some(r#"{"id":1,"auth":"none"}"#));
        assert_eq!(code, 204, "冷改 NoChange 纯落库: {code}");
        assert!(!tcp_open(18967));
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"auth\":\"none\"") && body.contains("\"enabled\":false"),
            "冷改落库回显: {body}"
        );
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 204);
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"auth\":\"none\"") && body.contains("\"ok\":true"),
            "重开携带冷改新值: {body}"
        );
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_重挂失败500_enabled不回滚自然恢复() {
        // 编排失败面：Attach 撞外部占口 → 单次退避重试仍败 → 500；enabled 持久化
        // 不回滚（视图「启用但未听」）；障碍撤除后 toggle 循环自然恢复。
        let (_st, dir, handle) = serve("t6_r500", 18970).await;
        const P: u16 = 18970;
        let (code, body) = http(P, "POST", "/proxy/add", Some(r#"{"spec":"1.2.3.4:80:18971"}"#));
        assert_eq!(code, 200, "{body}");
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":false}"#));
        assert_eq!(code, 204);
        // 外部占口（spawner 表外），重开必撞 bind。
        let blocker = std::net::TcpListener::bind(("127.0.0.1", 18971)).expect("占口");
        let (code, body) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 500, "重挂失败须 500: {body}");
        assert!(body.contains("error"), "{body}");
        let (code, body) = http(P, "GET", "/proxy", None);
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("\"enabled\":true") && body.contains("监听未启动"),
            "enabled 不回滚、视图如实: {body}"
        );
        let raw = std::fs::read_to_string(dir.join("net.json")).expect("落库");
        assert!(raw.contains("\"enabled\": true"), "磁盘不回滚: {raw}");
        // 撤障 → 停用（Stop 对未注册缝跳过）→ 重开 → 恢复服务。
        drop(blocker);
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":false}"#));
        assert_eq!(code, 204, "停用于未注册口也 204: {code}");
        let (code, _) = http(P, "POST", "/proxy/toggle", Some(r#"{"id":1,"enabled":true}"#));
        assert_eq!(code, 204, "撤障后重开: {code}");
        assert!(tcp_open(18971), "自然恢复服务");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    // ─────────────────── 261123 控制台路由：`/` 303 · `/id` 名片 · net.html 投递 ───────────────────

    /// 取响应头里的 Location 行（小写、逐字），无则 panic。
    fn location_line(raw: &str) -> String {
        raw.split("\r\n")
            .find(|l| l.to_lowercase().starts_with("location:"))
            .expect("3xx 必带 Location")
            .to_lowercase()
    }

    #[ntex::test]
    async fn 路由_根GET恒303直达网络控制台() {
        // 无门态：GET / 恒 303（无 query 透传、无 content 协商——不看 Accept）。
        let (_st, dir, handle) = serve("net_root303", 18730).await;
        let (code, raw) = http(18730, "GET", "/", None);
        assert_eq!(code, 303, "GET / 恒 303: {raw}");
        assert_eq!(
            location_line(&raw),
            "location: /dashboard/net.html",
            "Location 逐字节（无 query 透传）: {raw}"
        );
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_id名片三字段逐字节() {
        // GET /id = 旧 `/` 名片原形迁入（响应逐字节不变；serve_full 装配
        // identity = "t4-test"，PROGRAM/VERSION 取 prelude 实值）。
        let (_st, dir, handle) = serve("net_idcard", 18731).await;
        let (code, raw) = http(18731, "GET", "/id", None);
        assert_eq!(code, 200, "{raw}");
        let want = format!(
            "{{\"program\":\"{}\",\"version\":\"{}\",\"identity\":\"t4-test\"}}",
            prelude::PROGRAM,
            prelude::VERSION
        );
        assert!(raw.ends_with(&want), "名片三字段实值且键序不变: {raw}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_net页面投递200与三区锚点() {
        // 页面 200 测试形（镜像 ai.html 用例）：响应头镜像登录页 +
        // 响应体 = include_str! 资源恒等 + 三区 data-region 锚点在体。
        let (_st, dir, handle) = serve("net_page", 18732).await;
        let page = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/resources/net.html"))
            .expect("resources/net.html 可读");
        let page = String::from_utf8(page).expect("net.html utf-8");
        let (code, raw) = http(18732, "GET", "/dashboard/net.html", None);
        assert_eq!(code, 200, "{code}");
        let head = raw.split("\r\n\r\n").next().unwrap_or_default().to_lowercase();
        assert!(head.contains("content-type: text/html"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        assert!(
            head.contains(&format!("content-length: {}", page.len())),
            "body 字节数 = 资源文件: {head}"
        );
        assert!(raw.ends_with(&page), "响应体 = include_str! 资源恒等");
        for anchor in ["forward", "proxy", "domains"] {
            assert!(
                raw.contains(&format!("data-region=\"{anchor}\"")),
                "缺 data-region 锚点 {anchor}"
            );
        }
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_控制台页门控回跳与名片不豁免() {
        // 门态镜像 ai.html 用例（303÷401 分流）：未认证 HTML GET 页面 → 303
        // /login?next=/dashboard/net.html；HTML GET / 先到门（IS-1 双跳预期形：
        // 登录后回跳 root_redirect 再 303 达页）；`/id` 不豁免 → JSON 面 401。
        let (_st, dir, handle) = serve_gated("net_page_gate", 18733).await;
        let (code, raw) = http_hdr(
            18733,
            "GET",
            "/dashboard/net.html",
            None,
            &[("Accept", "text/html,application/xhtml+xml")],
        );
        assert_eq!(code, 303, "未认证 HTML GET 须 303: {raw}");
        assert_eq!(
            location_line(&raw),
            "location: /login?next=/dashboard/net.html",
            "回跳须指控制台页: {raw}"
        );
        assert!(raw.to_lowercase().contains("cache-control: no-store"), "{raw}");
        let (code, raw) = http_hdr(
            18733,
            "GET",
            "/",
            None,
            &[("Accept", "text/html,application/xhtml+xml")],
        );
        assert_eq!(code, 303, "门态根路径先到门: {raw}");
        assert_eq!(
            location_line(&raw),
            "location: /login?next=/",
            "门态 next = 原路径 /（非控制台页——root_redirect 在门后）: {raw}"
        );
        let (code, raw) = http(18733, "GET", "/id", None);
        assert_eq!(code, 401, "/id 门态不豁免须 401: {raw}");
        assert!(raw.contains("unauthorized"), "{raw}");
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_字体投递200与不可变缓存头与字节恒等() {
        // 字体投递（镜像 ai/net 页面投递用例形）：200 + font/woff2 +
        // immutable 长缓存 + 响应体逐字节 = 磁盘 woff2（include_bytes! 内嵌）。
        let (_st, dir, handle) = serve("fonts", 18734).await;
        for name in ["maple-mono-regular", "maple-mono-medium"] {
            let path = format!(
                "{}/resources/fonts/maple_mono/{name}.woff2",
                env!("CARGO_MANIFEST_DIR")
            );
            let disk = std::fs::read(&path).expect("内嵌字体可读");
            let (code, raw) = http_get_bytes(18734, &format!("/dashboard/fonts/{name}.woff2"));
            assert_eq!(code, 200, "{name} → {code}");
            let sep = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("响应须有头体分界");
            let head = String::from_utf8_lossy(&raw[..sep]).to_lowercase();
            assert!(head.contains("content-type: font/woff2"), "{name}: {head}");
            assert!(
                head.contains("cache-control: public, max-age=31536000, immutable"),
                "{name}: {head}"
            );
            assert!(
                head.contains(&format!("content-length: {}", disk.len())),
                "{name} body 字节数 = 资源文件: {head}"
            );
            assert_eq!(
                &raw[sep + 4..],
                disk.as_slice(),
                "{name} 响应体 = include_bytes! 资源恒等"
            );
        }
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[ntex::test]
    async fn 路由_字体门控豁免未登录亦可取() {
        // 门控 allowlist 字体前缀（镜像 2067-2074 门态页面形态的反面）：门态下
        // HTML Accept 的字体 GET 不被 303，直落处理者 200（登录页需字体）。
        let (_st, dir, handle) = serve_gated("fonts_gate", 18735).await;
        for name in ["maple-mono-regular", "maple-mono-medium"] {
            let (code, raw) = http_hdr(
                18735,
                "GET",
                &format!("/dashboard/fonts/{name}.woff2"),
                None,
                &[("Accept", "text/html,application/xhtml+xml")],
            );
            assert_eq!(code, 200, "{name} 门态豁免须 200: {raw}");
            let head = raw.split("\r\n\r\n").next().unwrap_or_default().to_lowercase();
            assert!(head.contains("content-type: font/woff2"), "{name}: {head}");
            assert!(
                !head.contains("location: /login"),
                "{name} 不得被门打回登录: {head}"
            );
        }
        handle.stop(true).await;
        std::fs::remove_dir_all(&dir).ok();
    }
}
