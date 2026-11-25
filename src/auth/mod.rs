//! 认证基座（Cookie 会话门户，移植自 atlas_agentflow `auth.rs` 并剥离 PAM/互踢语义，
//! 方案与决议见 `_research/261113_agentflow_auth_port.md` §3/§5/§8）。
//!
//! - **配置**：`project_dir()/auth.json` 的 `auth` 块 → [`AuthCfg`]；std `OnceLock`
//!   进程内一次装载（镜像 [`crate::prelude::identity`] 惯用法）。缺文件/缺块/不可
//!   解析一律 fail-soft 到 `enabled:false`（认证误配永不 brick 1026 控制面），
//!   仅 `log::warn!`；逐字段独立回落（一个坏字段不整块作废）。
//! - **校验**：[`verify::verify_login`]（阻塞）——专用 std::thread 哈希 +
//!   全局 HASH_LOCK 串行 + 500ms 失败冷却 + 常数时间用户比对；HTTP 侧须经
//!   `web::block` 调用（见 [`login::login_post`]）。
//! - **会话**：[`session::SessionStore`] 多会话表（R1 修订：agentflow 单槽互踢
//!   语义**不继承**），内存态不落盘 = 进程重启全部失效；cookie 带 Max-Age
//!   （`session_ttl_secs`，默认 30d）+ 滑动续期。
//! - **门控**：控制面 = main.rs 单一 `from_fn` 中间件 [`gate_fn`]（allowlist 见
//!   [`gate_allowlisted`]：`/login`、`/logout`、`/v1` 前缀（`/v1` 由
//!   [`relay_authorize`] 自查 Bearer）、`/dashboard/fonts` 前缀（登录页内嵌
//!   字体资产，未登录须可取））；
//!   反代面 = 后续工作包在 proxy_handler 顶部调用 [`gate_proxy`]。
//!   未认证 HTML GET → 303 `/login?next=<编码原路径>`（白名单防开放重定向）；
//!   其余 → 401 `{"error":"unauthorized"}`。
//!
//! 公共面契约（第二个装配包将从 `http_proxy/proxy.rs` 与 `openai_proxy/relay.rs`
//! 调用，签名不得漂移）：[`SESSION_COOKIE`]、[`config`]、[`verify_login`]、
//! [`sessions`]、[`login_get`]/[`login_post`]/[`logout`]、[`gate_api`]、
//! [`gate_proxy`]、[`origin_ok`]、[`RelayVerdict`]/[`relay_authorize`]、
//! [`cli_hash_password`]/[`cli_auth_init`]。

#![expect(dead_code, reason = "契约公共面：relay/proxy 接线属下一装配包，本 bin 内暂无消费方的项（gate_proxy/origin_ok/relay_authorize/verify_login 等）")]
#![expect(unused_imports, reason = "契约面再导出在下一装配包接线后转 live；对齐 main.rs 测试缝先例")]

mod cli;
mod gate;
mod login;
mod session;
mod verify;

use std::sync::OnceLock;

use ntex::web;

pub use cli::{cli_auth_init, cli_hash_password};
pub use gate::{
    RelayVerdict, gate_api, gate_proxy, origin_ok, relay_authorize,
};
pub use login::{login_get, login_post, logout};
pub use session::{SessionStore, sessions};
pub use verify::{AuthError, verify_login};

// 数据面接线注入缝（装配包 2：proxy.rs / relay.rs 以 cfg 参数驱动启用态；
// 生产路径注入 config()，与无参入口语义恒等）。
pub(crate) use gate::{gate_impl, relay_authorize_with, unauthorized};
pub(crate) use login::login_impl;

/// 登录会话 cookie 名（与 agentflow 的 `af_session` 区分，见调研 §3.3）。
pub const SESSION_COOKIE: &str = "atlas_session";

/// 会话默认 TTL：30 天（§5-R1 决议：Max-Age 持久 cookie）。
pub const DEFAULT_SESSION_TTL_SECS: u64 = 2_592_000;

/// `auth.json` 的 `auth` 块类型化视图：字段**逐个**回落（永不 panic）；
/// 整文件缺失/坏损由 [`load`] 折叠为默认值（`enabled:false` = 完全不设防）。
#[derive(Clone, Debug)]
pub struct AuthCfg {
    /// 认证总开关（false/文件缺失 → 门控直通）。
    pub enabled: bool,
    /// 登录用户名（缺失/类型错 → 空串，比对侧视为未配置而必败）。
    pub user: String,
    /// Argon2id PHC 哈希串（缺失 → `None`，登录面据此报 503 no_credential）。
    pub phc: Option<String>,
    /// 控制面（1026）是否设门（默认 true；反代面归规则级 auth 字段，下一装配包）。
    pub gate_api: bool,
    /// 会话 TTL 秒（缺失/类型错/非正 → [`DEFAULT_SESSION_TTL_SECS`]）。
    pub session_ttl_secs: u64,
    /// openai 中继 Bearer 多 token 段（§5-R3）。
    pub relay: RelayCfg,
}

/// `auth.relay` 段：`/v1` 中继 Bearer 认证（401 体用 OpenAI 错误 JSON 保 SDK 兼容）。
#[derive(Clone, Debug, Default)]
pub struct RelayCfg {
    /// 中继认证开关（默认 false = 开放中继，维持现状）。
    pub enabled: bool,
    /// 可接受 token 集（`name` 供计量按 key 归因；缺 name/token 或空 token 的条目剔除）。
    pub tokens: Vec<RelayToken>,
}

/// 单个中继 token（`Authorization: Bearer <token>` 常数时间全等比对，不哈希）。
#[derive(Clone, Debug)]
pub struct RelayToken {
    /// 展示名（归因用，不参与比对）。
    pub name: String,
    /// token 值。
    pub token: String,
}

impl Default for AuthCfg {
    fn default() -> Self {
        AuthCfg {
            enabled: false,
            user: String::new(),
            phc: None,
            gate_api: true,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            relay: RelayCfg::default(),
        }
    }
}

/// 配置装载：文件缺失/JSON 坏损/根或 `auth` 非对象 → 默认值 + warn（永不 panic）。
fn load() -> AuthCfg {
    let path = crate::prelude::project_dir().join("auth.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        log::info!("auth.json 缺失，认证未启用（--auth-init <USER> 可创建凭据）");
        return AuthCfg::default();
    };
    match serde_json::from_str::<serde_json::Value>(&raw) {
        Ok(root) if root.is_object() => parse_auth_cfg(&root),
        Ok(_) => {
            log::warn!("auth.json 根不是对象，按默认值 fail-soft（认证未启用）");
            AuthCfg::default()
        }
        Err(e) => {
            log::warn!("auth.json 解析失败（{e}），按默认值 fail-soft（认证未启用）");
            AuthCfg::default()
        }
    }
}

/// 纯函数解析（与 OnceLock 解耦，测试直接驱动回落矩阵）：`auth` 块缺失或非对象
/// → 全默认（warn）。块内每键独立取用，坏键回落默认、不连坐其余键。
fn parse_auth_cfg(root: &serde_json::Value) -> AuthCfg {
    let Some(auth) = root.get("auth").and_then(serde_json::Value::as_object) else {
        log::warn!("auth.json 缺 auth 对象块，按默认值 fail-soft（认证未启用）");
        return AuthCfg::default();
    };
    let get = |key: &'static str| auth.get(key);
    let defaults = AuthCfg::default();
    let gate = get("gate").and_then(serde_json::Value::as_object);
    let relay = get("relay").and_then(serde_json::Value::as_object);
    AuthCfg {
        enabled: get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.enabled),
        user: get("user")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        phc: get("phc").and_then(serde_json::Value::as_str).map(str::to_owned),
        gate_api: gate
            .and_then(|g| g.get("api"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(defaults.gate_api),
        session_ttl_secs: get("session_ttl_secs")
            .and_then(serde_json::Value::as_u64)
            .filter(|t| *t > 0)
            .unwrap_or(defaults.session_ttl_secs),
        relay: match relay {
            Some(r) => RelayCfg {
                enabled: r
                    .get("enabled")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                tokens: r
                    .get("tokens")
                    .and_then(serde_json::Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|it| {
                                let name = it.get("name").and_then(serde_json::Value::as_str)?;
                                let token = it.get("token").and_then(serde_json::Value::as_str)?;
                                (!token.is_empty()).then(|| RelayToken {
                                    name: name.to_owned(),
                                    token: token.to_owned(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            None => RelayCfg::default(),
        },
    }
}

/// [`config`] 的 OnceLock 槽位（与函数分离便于 `init` 显式预热）。
static AUTH_CFG: OnceLock<AuthCfg> = OnceLock::new();

/// 启动期显式装载（main.rs 于身份初始化后调用；重复调用幂等）。
pub fn init() {
    let cfg = config();
    if cfg.enabled {
        log::info!(
            "认证已启用：user={:?}, gate_api={}, relay={}, ttl={}s",
            cfg.user,
            cfg.gate_api,
            cfg.relay.enabled,
            cfg.session_ttl_secs
        );
    }
}

/// 生效配置统一入口：首次调用读盘（fail-soft），之后命中 `OnceLock` 缓存。
pub fn config() -> &'static AuthCfg {
    AUTH_CFG.get_or_init(load)
}

/// 门控 allowlist 判定（[`gate_fn`] 与 api 测试同形中间件共用单一真相源）：
/// `/login`、`/logout` 门户端点、`/v1` 前缀（中继自查 Bearer）、
/// `/dashboard/fonts` 前缀（登录页内嵌字体资产，未登录亦须可取，否则登录
/// 门户字体回落）。
pub(crate) fn gate_allowlisted(path: &str) -> bool {
    path == "/login"
        || path == "/logout"
        || path.starts_with("/v1")
        || path.starts_with("/dashboard/fonts")
}

/// 控制面门控中间件（main.rs 唯一 `.wrap` 层，`from_fn` 短路形）。
/// allowlist（[`gate_allowlisted`]）内的请求直通；其余请求过 [`gate_api`]——
/// 命中拒绝即短路应答，不进 handler。auth 未启用时直通，
/// 现网零回归。ntex 4.6 的 ServiceConfig 无 middleware()，故本层挂在 App 上。
pub async fn gate_fn<S>(
    req: web::WebRequest,
    next: web::middleware::Next<'_, S, crate::prelude::AppState>,
) -> Result<web::WebResponse, web::WebError<crate::prelude::AppState, web::DefaultError>>
where
    S: ntex::service::Service<crate::prelude::AppState, web::WebRequest, Res = web::WebResponse>,
    S::Error: web::WebResponseError<crate::prelude::AppState, web::DefaultError>,
{
    let path = req.path();
    if gate_allowlisted(path) {
        return next.call(req).await;
    }
    let (http_req, payload, rstate) = req.into_parts();
    let verdict = gate_api(&http_req);
    let req = web::WebRequest::from_parts(http_req, payload, rstate);
    match verdict {
        Some(resp) => Ok(req.into_response(resp)),
        None => next.call(req).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_from(json: serde_json::Value) -> AuthCfg {
        parse_auth_cfg(&json)
    }

    #[test]
    fn 缺auth块全默认() {
        let c = cfg_from(serde_json::json!({"other": 1}));
        assert!(!c.enabled);
        assert!(c.user.is_empty());
        assert!(c.phc.is_none());
        assert!(c.gate_api);
        assert_eq!(c.session_ttl_secs, DEFAULT_SESSION_TTL_SECS);
        assert!(!c.relay.enabled && c.relay.tokens.is_empty());
    }

    #[test]
    fn 逐字段回落坏键不连坐() {
        // enabled 类型错 → false 默认；user/phc/session_ttl_secs 坏 → 各自默认；
        // 同块内 gate.api=false 与 relay.enabled=true 两好键照常生效。
        let c = cfg_from(serde_json::json!({
            "auth": {
                "enabled": "yes",
                "user": 42,
                "phc": [],
                "session_ttl_secs": -5,
                "gate": {"api": false},
                "relay": {"enabled": true}
            }
        }));
        assert!(!c.enabled, "非 bool 的 enabled 回落 false");
        assert!(c.user.is_empty());
        assert!(c.phc.is_none());
        assert_eq!(c.session_ttl_secs, DEFAULT_SESSION_TTL_SECS);
        assert!(!c.gate_api, "坏键不得连坐好键 gate.api=false");
        assert!(c.relay.enabled, "坏键不得连坐好键 relay.enabled=true");
    }

    #[test]
    fn 全字段正形装载() {
        let c = cfg_from(serde_json::json!({
            "auth": {
                "enabled": true,
                "user": "oelabs",
                "phc": "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$abc",
                "session_ttl_secs": 3600,
                "gate": {"api": true},
                "relay": {
                    "enabled": true,
                    "tokens": [
                        {"name": "dev", "token": "sk-a"},
                        {"name": "broken-no-token"},
                        {"name": "empty", "token": ""},
                        "not-an-object"
                    ]
                }
            }
        }));
        assert!(c.enabled);
        assert_eq!(c.user, "oelabs");
        assert!(c.phc.is_some());
        assert_eq!(c.session_ttl_secs, 3600);
        assert!(c.gate_api);
        assert!(c.relay.enabled);
        assert_eq!(c.relay.tokens.len(), 1, "无 token/空 token/非对象条目逐个剔除");
        assert_eq!(c.relay.tokens[0].name, "dev");
    }

    #[test]
    fn allowlist矩阵_fonts前缀直通页面仍过门() {
        // 直通位：门户两端点 + /v1 前缀（中继自查）+ /dashboard/fonts 前缀
        // （登录页字体，未登录可取）。
        assert!(gate_allowlisted("/login"));
        assert!(gate_allowlisted("/logout"));
        assert!(gate_allowlisted("/v1/chat/completions"));
        assert!(gate_allowlisted("/dashboard/fonts/maple-mono-regular.woff2"));
        assert!(gate_allowlisted("/dashboard/fonts/maple-mono-medium.woff2"));
        // 门前位：根路径/名片/业务面/仪表板页仍由 gate_fn 送 gate_api。
        assert!(!gate_allowlisted("/"));
        assert!(!gate_allowlisted("/id"));
        assert!(!gate_allowlisted("/devices"));
        assert!(!gate_allowlisted("/dashboard/ai.html"));
        assert!(!gate_allowlisted("/dashboard/net.html"));
        assert!(
            gate_allowlisted("/dashboard/fonts.css"),
            "前缀直通为字符串前缀语义（与 /v1 同形）：多放行只会 404，不会漏门"
        );
    }

    #[test]
    fn config_once_lock幂等且不panic() {
        // 真实 project_dir 下 auth.json 可能不存在（默认值）或存在（真实值），
        // 两种路径都必须 fail-soft 且命中同一内存块。
        let a = config();
        let b = config();
        assert!(std::ptr::eq(a, b), "config() 应命中 OnceLock 缓存");
    }
}
