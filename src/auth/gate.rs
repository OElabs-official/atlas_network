//! 门控与中继鉴权（调研 §3.3/§3.4/§5-R3）：cookie 解析、303÷401 分流门控、
//! `?next=` 白名单、同源校验（origin_ok）、`/v1` Bearer 判定。
//!
//! 控制面与反代面共用 [`gate_impl`]：仅「`enabled` × `gate.api`」开关位不同；
//! 反代面的规则级 gate 归下一装配包（§5-R2）。

use ntex::http::header::{self, HeaderMap};
use ntex::http::{Method, RequestHead, StatusCode};
use ntex::web;

use super::session::sessions;
use super::verify::ct_eq;
use super::{AuthCfg, SESSION_COOKIE, config};

/// 手写 Cookie 头解析（不开 ntex cookie feature，调研 §3.1）：多行 Cookie
/// 合并遍历，`; ` 切分、逐项 trim、名全等匹配。
pub(crate) fn cookie_value<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get_all(header::COOKIE).into_iter().find_map(|hv| {
        hv.to_str().ok().and_then(|line| {
            line.split("; ").find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (k.trim() == name).then(|| v.trim())
            })
        })
    })
}

/// 百分号编码（`next` 回跳参数专用）：保留 unreserved 与 `/`，其余全编码，
/// 杜绝 `?`/`&`/`#`/`=` 破坏回跳 URL 的参数结构。
pub(crate) fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 百分号解码（表单/query 值专用）：`+`→空格、`%XX`→字节；非法 UTF-8 走 lossy。
pub(crate) fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// query 串取参（首个命中）：值经百分号解码。
pub(crate) fn query_param(qs: &str, name: &str) -> Option<String> {
    qs.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then(|| pct_decode(v))
    })
}

/// `?next=` 白名单（防开放重定向）：仅收**单斜杠起点**站内路径——解码后须以
/// `/` 起始、拒绝 `//host`（协议相对外链）与含 `\`（浏览器反斜杠归一化绕过）。
pub(crate) fn next_target(qs: &str) -> Option<String> {
    let n = query_param(qs, "next")?;
    (n.starts_with('/') && !n.starts_with("//") && !n.contains('\\')).then_some(n)
}

/// 门控主体（控制面/反代面共用）：有效会话 → None 放行（含滑动续期）；
/// 否则 HTML GET → 303 `/login?next=<编码原路径+query>`、其余 → 401 JSON。
/// `check_api_flag` = 控制面额外过 `gate.api` 开关；反代面走规则级 gate（下期）。
pub(crate) fn gate_impl(
    cfg: &AuthCfg,
    req: &web::HttpRequest,
    check_api_flag: bool,
) -> Option<web::HttpResponse> {
    if !cfg.enabled || (check_api_flag && !cfg.gate_api) {
        return None;
    }
    if let Some(tok) = cookie_value(req.headers(), SESSION_COOKIE) {
        if sessions().validate(tok) {
            return None;
        }
    }
    let wants_html = *req.method() == Method::GET
        && req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("text/html"));
    if wants_html {
        let path = req.path();
        let qs = req.query_string();
        let orig = if qs.is_empty() { path.to_owned() } else { format!("{path}?{qs}") };
        Some(
            web::HttpResponse::builder(StatusCode::SEE_OTHER)
                .header(header::LOCATION, format!("/login?next={}", pct_encode(&orig)))
                .header(header::CACHE_CONTROL, "no-store")
                .build(),
        )
    } else {
        Some(unauthorized())
    }
}

/// 401 `{"error":"unauthorized"}`（禁缓存；门控/会话失效统一形态；
/// 反代面 origin_ok 拒绝同形复用，故 crate 内可见）。
pub(crate) fn unauthorized() -> web::HttpResponse {
    web::HttpResponse::builder(StatusCode::UNAUTHORIZED)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json")
        .body("{\"error\":\"unauthorized\"}")
}

/// 控制面门控守卫（1026；main.rs 中间件消费）：`!enabled || !gate_api` → None。
/// 有效 cookie（校验 + 滑动）→ None；未认证 HTML GET → 303 登录页；其余 → 401。
pub fn gate_api(req: &web::HttpRequest) -> Option<web::HttpResponse> {
    gate_impl(config(), req, true)
}

/// 反代面门控守卫（下一装配包于 proxy_handler 顶部调用；届时叠加规则级
/// `auth` 字段判定）：语义与 [`gate_api`] 同型，仅不受 `gate.api` 开关约束。
pub fn gate_proxy(req: &web::HttpRequest) -> Option<web::HttpResponse> {
    gate_impl(config(), req, false)
}

/// ws 升级/跨站请求同源校验（agentflow bridge.rs `origin_ok` 移植，HTTP/HTTPS
/// 双 scheme 放行——反代 TLS 终结后浏览器 Origin 为 `https://`）。
/// 无 Origin 头（非浏览器）→ 放行；Origin 须 scheme 打头、authority 与 Host
/// 大小写不敏感全等、不允许带路径段。
pub fn origin_ok(head: &RequestHead) -> bool {
    let Some(origin) = head.headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = head.headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let Some(auth) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    !auth.is_empty() && !auth.contains('/') && auth.eq_ignore_ascii_case(host)
}

/// `/v1` 中继判定结局：Pass 携带命中的 token 名（计量归因；relay 关闭为 None），
/// Reject 携带可直接回源的 401（OpenAI 错误 JSON 形）。
#[derive(Debug)]
pub enum RelayVerdict {
    /// 放行（Option = 命中的 token 名；relay 未启用时 None = 开放中继）。
    Pass(Option<String>),
    /// 拒绝（401 + `WWW-Authenticate: Bearer`，体为 OpenAI SDK 可解析的壳）。
    Reject(web::HttpResponse),
}

/// `/v1` Bearer 判定（下一装配包于 relay.rs 消费）：`relay.enabled=false` →
/// `Pass(None)` 直通（维持开放中继现状）；否则 `Authorization: Bearer <t>`
/// 与配置 token 集逐个常数时间全等比对。
pub fn relay_authorize(req: &web::HttpRequest) -> RelayVerdict {
    relay_authorize_with(req, config())
}

pub(crate) fn relay_authorize_with(req: &web::HttpRequest, cfg: &AuthCfg) -> RelayVerdict {
    if !cfg.relay.enabled {
        return RelayVerdict::Pass(None);
    }
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_bearer);
    match provided {
        Some(p) => cfg
            .relay
            .tokens
            .iter()
            .find(|t| ct_eq(t.token.as_bytes(), p.as_bytes()))
            .map(|t| RelayVerdict::Pass(Some(t.name.clone())))
            .unwrap_or_else(|| RelayVerdict::Reject(reject_invalid_key())),
        None => RelayVerdict::Reject(reject_invalid_key()),
    }
}

/// `Authorization` 值提取 Bearer 凭据（scheme 大小写不敏感；空凭据视同缺失）。
fn extract_bearer(value: &str) -> Option<&str> {
    let (scheme, rest) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim()).filter(|t| !t.is_empty())
}

/// 401 OpenAI 错误壳（§5-R3：SDK 兼容）+ `WWW-Authenticate: Bearer`。
fn reject_invalid_key() -> web::HttpResponse {
    web::HttpResponse::builder(StatusCode::UNAUTHORIZED)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::WWW_AUTHENTICATE, "Bearer")
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            "{\"error\":{\"message\":\"Invalid API key\",\"type\":\"invalid_request_error\",\
             \"param\":null,\"code\":\"invalid_api_key\"}}",
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ntex::web::test::TestRequest;

    /// 测试内构造的响应 body 均为 Bytes/空形态，同步取文（agentflow api 测试同款）。
    fn body_text(resp: &mut web::HttpResponse) -> String {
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

    fn cfg(enabled: bool, gate_api: bool) -> AuthCfg {
        AuthCfg {
            enabled,
            user: "oem".into(),
            phc: Some(super::super::verify::hash_passphrase("gate-test-pw").unwrap()),
            gate_api,
            ..AuthCfg::default()
        }
    }

    #[test]
    fn cookie头解析() {
        let mut hm = HeaderMap::new();
        hm.insert(
            header::COOKIE,
            header::HeaderValue::from_static("other=1; atlas_session=abc123; z=9"),
        );
        assert_eq!(cookie_value(&hm, "atlas_session"), Some("abc123"));
        assert_eq!(cookie_value(&hm, "session"), None, "名须全等而非子串");
        assert_eq!(cookie_value(&hm, "missing"), None);
        // 前缀撞名不误伤
        let mut hm2 = HeaderMap::new();
        hm2.insert(
            header::COOKIE,
            header::HeaderValue::from_static("xatlas_session=wrong; atlas_session=right"),
        );
        assert_eq!(cookie_value(&hm2, "atlas_session"), Some("right"));
        // 无 Cookie 头
        assert_eq!(cookie_value(&HeaderMap::new(), "atlas_session"), None);
    }

    #[test]
    fn next白名单只收单斜杠站内路径() {
        assert_eq!(next_target("next=%2Fdevices"), Some("/devices".into()));
        assert_eq!(next_target("next=%2F"), Some("/".into()));
        assert_eq!(next_target("next=%2Ff%3Fa%3D1%26b%3D2"), Some("/f?a=1&b=2".into()));
        assert_eq!(next_target("next=%2F%2Fevil.example"), None, "// 协议相对外链");
        assert_eq!(next_target("next=%252f%252fevil"), None, "双重编码（解码后非 / 起始）拒绝");
        assert_eq!(next_target("next=%2F%5Cevil"), None, "反斜杠绕过");
        assert_eq!(next_target("next=https%3A%2F%2Fevil"), None, "绝对外链");
        assert_eq!(next_target("other=1"), None);
        assert_eq!(next_target(""), None);
    }

    #[test]
    fn pct编解码往返() {
        assert_eq!(pct_encode("/a b?x=1&y=2#z"), "/a%20b%3Fx%3D1%26y%3D2%23z");
        assert_eq!(pct_decode("%2Fa%20b+c"), "/a b c");
        assert_eq!(pct_decode("%zz%41"), "%zzA", "非法 %XX 原样保留");
        assert_eq!(query_param("a=1&next=%2Fx&b=2", "next"), Some("/x".into()));
    }

    #[test]
    fn gate开关矩阵与重定向分流() {
        // enabled=false → 直通
        assert!(gate_impl(&cfg(false, true), &TestRequest::with_uri("/").to_http_request(), true).is_none());
        // gate_api=false（仅控制面位）→ 直通；反代面不受该位约束
        assert!(gate_impl(&cfg(true, false), &TestRequest::with_uri("/").to_http_request(), true).is_none());
        assert!(
            gate_impl(&cfg(true, false), &TestRequest::with_uri("/").to_http_request(), false)
                .is_some(),
            "反代面不看 gate.api"
        );

        // HTML GET → 303 Location 编码回跳 + no-store
        let req = TestRequest::with_uri("/devices?x=1")
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .to_http_request();
        let resp = gate_impl(&cfg(true, true), &req, true).expect("未认证 HTML 须拦截");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_owned();
        assert_eq!(loc, "/login?next=/devices%3Fx%3D1", "斜杠保留、结构字符编码");
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");

        // API（无 html Accept）→ 401 JSON
        let req = TestRequest::with_uri("/devices").to_http_request();
        let resp = gate_impl(&cfg(true, true), &req, true).expect("未认证 API 须拦截");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("application/json")
        );

        // POST HTML-accept 也不 303（防把写操作变跳转）
        let req = TestRequest::post()
            .uri("/forward/add")
            .header(header::ACCEPT, "text/html")
            .to_http_request();
        let resp = gate_impl(&cfg(true, true), &req, true).expect("POST 须拦截");
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 有效 cookie → 放行（真实签发-校验链路）
        let store = super::super::session::sessions();
        store.issue("oem", "gate-valid-token", 3600);
        let req = TestRequest::with_uri("/devices")
            .header(header::COOKIE, "atlas_session=gate-valid-token")
            .to_http_request();
        assert!(gate_impl(&cfg(true, true), &req, true).is_none());
        store.revoke("gate-valid-token");
        // 吊销后同 cookie → 401
        let req = TestRequest::with_uri("/devices")
            .header(header::COOKIE, "atlas_session=gate-valid-token")
            .to_http_request();
        assert!(gate_impl(&cfg(true, true), &req, true).is_some());
    }

    #[test]
    fn origin_ok同源矩阵() {
        let check = |origin: Option<&str>, host: &str| {
            let mut head = RequestHead::default();
            if let Some(o) = origin {
                head.headers.insert(header::ORIGIN, header::HeaderValue::from_str(o).unwrap());
            }
            head.headers.insert(header::HOST, header::HeaderValue::from_str(host).unwrap());
            origin_ok(&head)
        };
        assert!(check(None, "nas.lan:11028"), "无 Origin（非浏览器）放行");
        assert!(check(Some("https://nas.lan:11028"), "nas.lan:11028"), "https 同源放行");
        assert!(check(Some("http://NAS.lan:11028"), "nas.lan:11028"), "scheme 双收 + 大小写不敏感");
        assert!(!check(Some("https://nas.lan:11028/path"), "nas.lan:11028"), "带路径拒绝");
        assert!(!check(Some("https://evil.example"), "nas.lan:11028"), "异源拒绝");
        assert!(!check(Some("https://"), "nas.lan:11028"), "空 authority 拒绝");
        assert!(!check(Some("ftp://nas.lan:11028"), "nas.lan:11028"), "非 http(s) scheme 拒绝");
        assert!(!check(Some("https://nas.lan:11028"), ""), "缺 Host 拒绝");
    }

    fn relay_cfg() -> AuthCfg {
        AuthCfg {
            relay: super::super::RelayCfg {
                enabled: true,
                tokens: vec![
                    super::super::RelayToken { name: "dev".into(), token: "sk-dev-1".into() },
                    super::super::RelayToken { name: "prod".into(), token: "sk-prod-2".into() },
                ],
            },
            ..AuthCfg::default()
        }
    }

    #[test]
    fn relay按名放行与拒绝壳() {
        let cfg = relay_cfg();
        // 命中 → Pass(Some(名))
        let req = TestRequest::post()
            .uri("/v1/chat/completions")
            .header(header::AUTHORIZATION, "Bearer sk-prod-2")
            .to_http_request();
        match relay_authorize_with(&req, &cfg) {
            RelayVerdict::Pass(Some(name)) => assert_eq!(name, "prod"),
            other => panic!("应按名放行: {other:?}"),
        }
        // scheme 小写也收
        let req = TestRequest::post()
            .uri("/v1/chat/completions")
            .header(header::AUTHORIZATION, "bearer sk-dev-1")
            .to_http_request();
        assert!(matches!(relay_authorize_with(&req, &cfg), RelayVerdict::Pass(Some(n)) if n == "dev"));
        // 错 token / 缺头 / 非 Bearer → Reject OpenAI 壳
        for (label, hv) in [
            ("wrong-token", "Bearer sk-nope"),
            ("missing-scheme", "sk-dev-1"),
            ("empty-cred", "Bearer   "),
        ] {
            let req = TestRequest::post()
                .uri("/v1/chat/completions")
                .header(header::AUTHORIZATION, hv)
                .to_http_request();
            let RelayVerdict::Reject(mut resp) = relay_authorize_with(&req, &cfg) else {
                panic!("{label} 须 Reject");
            };
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{label}");
            assert_eq!(
                resp.headers().get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap(),
                "Bearer",
                "{label}"
            );
            let body: serde_json::Value =
                serde_json::from_str(&body_text(&mut resp)).expect("401 体须为合法 JSON");
            assert_eq!(body["error"]["code"], "invalid_api_key", "{label}");
            assert_eq!(body["error"]["type"], "invalid_request_error", "{label}");
            assert!(body["error"]["param"].is_null(), "{label}");
        }
        // 无 Authorization 头
        let req = TestRequest::post().uri("/v1/chat/completions").to_http_request();
        assert!(matches!(relay_authorize_with(&req, &cfg), RelayVerdict::Reject(_)));
    }

    #[test]
    fn relay关闭直通不查头() {
        let cfg = AuthCfg::default(); // relay.enabled=false
        let req = TestRequest::post().uri("/v1/chat/completions").to_http_request();
        match relay_authorize_with(&req, &cfg) {
            RelayVerdict::Pass(None) => {}
            other => panic!("关闭态须 Pass(None): {other:?}"),
        }
    }
}
