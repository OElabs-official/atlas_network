//! 登录门户端点（调研 §3.3/§3.4）：`GET /login` 内嵌登录页、`POST /login`
//! 表单/JSON 双形登录、`POST /logout` 过期式清 cookie。
//!
//! 登录页以 `include_str!` 编译期内嵌（单二进制哲学；agentflow 运行时读
//! `./resources` 在 Termux 部署下有 cwd 脆弱性）。登录页为独立自包含文件
//! `resources/login.html`（无外部资源，明暗自适应）。

use cookie::time::{Duration as CookieDuration, OffsetDateTime};
use cookie::{Cookie, Expiration, SameSite};
use ntex::http::error::BlockingError;
use ntex::http::header;
use ntex::http::HttpMessage as _;
use ntex::http::StatusCode;
use ntex::util::Bytes;
use ntex::web;

use super::gate::{cookie_value, next_target, pct_decode};
use super::session::sessions;
use super::verify::{AuthError, VerifyCtx, verify_material};
use super::{AuthCfg, SESSION_COOKIE, config};

/// 登录页（编译期内嵌；页面契约：fetch POST `/login` JSON，成功
/// `location.assign(next||'/')`，`?expired` 提示会话过期）。
const LOGIN_PAGE: &str = include_str!("../../resources/login.html");

/// POST /login 请求体（JSON 形态；缺失/类型错折叠为空串走 BadCredentials）。
#[derive(serde::Deserialize, Default)]
struct LoginReq {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    pass: Option<String>,
}

/// GET `/login` — 功能：登录页（内嵌单文件；未认证入口，303 回跳目标）。
/// 请求：无请求体；`?next=<站内路径>` 由页面 JS 透传到 POST。
/// 响应：恒 200 `text/html; charset=utf-8` + `Cache-Control: no-store`。
pub async fn login_get(_req: web::HttpRequest) -> web::HttpResponse {
    web::HttpResponse::Ok()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(LOGIN_PAGE)
}

/// POST `/login` — 功能：校验 argon2id 凭据并签发会话 cookie（`atlas_session`，
/// HttpOnly; SameSite=Lax; Path=/; Max-Age=session_ttl_secs；R1 持久会话）。
/// 请求：Content-Type 须 `application/json`（`{"user","pass"}`）或
/// `application/x-www-form-urlencoded`（`user`,`pass` 表单键）；`?next=` 白名单
/// 命中时成功回 302。校验经 `web::block` 挪出 async 线程（argon2 专用线程 +
/// 全局串行 + 失败冷却内建于 verify）。
/// 响应：302（next 白名单）或 200 `{"ok":true}` + Set-Cookie；口令不符 401
/// `{"error":"bad_credentials"}`（不带 Set-Cookie）；服务端无凭据 503
/// `{"error":"no_credential"}`；其余 Content-Type 415 `{"error":"bad_content_type"}`。
pub async fn login_post(req: web::HttpRequest, body: Bytes) -> web::HttpResponse {
    login_impl(config(), req, body).await
}

/// 校验主体（配置注入切口，测试直接驱动）：内容类型分流 → 无凭据 503 短路
/// （不进校验、不付冷却）→ `web::block` 校验 → 签发/拒绝。
pub(crate) async fn login_impl(
    cfg: &AuthCfg,
    req: web::HttpRequest,
    body: Bytes,
) -> web::HttpResponse {
    // `content_type()`（HttpMessage）已去参小写，charset 等参数形态照常放行。
    let (user, pass) = match req.content_type() {
        "application/json" => {
            let login = serde_json::from_slice::<LoginReq>(&body).unwrap_or_default();
            (login.user.unwrap_or_default(), login.pass.unwrap_or_default())
        }
        "application/x-www-form-urlencoded" => parse_form(&String::from_utf8_lossy(&body)),
        _ => {
            return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "bad_content_type");
        }
    };
    let Some(phc) = cfg.phc.clone() else {
        return json_error(StatusCode::SERVICE_UNAVAILABLE, "no_credential");
    };
    let ctx = VerifyCtx { cfg_user: cfg.user.clone(), phc };
    let outcome = match web::block(move || Ok::<_, ()>(verify_material(ctx, user, pass))).await {
        Ok(outcome) => outcome,
        // 线程池退化（Canceled/worker 携带返回）折叠为 401 拒绝，不放行。
        Err(BlockingError::Canceled) | Err(BlockingError::Error(_)) => {
            return json_error(StatusCode::UNAUTHORIZED, "bad_credentials");
        }
    };
    match outcome.res {
        Ok(()) => {
            let token = random_hex();
            sessions().issue(&cfg.user, &token, cfg.session_ttl_secs);
            let ttl = cfg.session_ttl_secs.min(i64::MAX as u64) as i64;
            let cookie = Cookie::build((SESSION_COOKIE, token))
                .http_only(true)
                .same_site(SameSite::Lax)
                .path("/")
                .max_age(CookieDuration::seconds(ttl))
                .build();
            let set_cookie = cookie.to_string();
            match next_target(req.query_string()) {
                Some(next) => web::HttpResponse::builder(StatusCode::FOUND)
                    .header(header::LOCATION, next)
                    .header(header::SET_COOKIE, set_cookie)
                    .header(header::CACHE_CONTROL, "no-store")
                    .build(),
                None => web::HttpResponse::builder(StatusCode::OK)
                    .header(header::SET_COOKIE, set_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body("{\"ok\":true}"),
            }
        }
        // NoCredential 已前置短路；此处一切失败统一 BadCredentials 形态。
        Err(AuthError::BadCredentials) | Err(AuthError::NoCredential) => {
            json_error(StatusCode::UNAUTHORIZED, "bad_credentials")
        }
    }
}

/// POST `/logout` — 功能：吊销本会话并过期式删除 cookie（幂等，无会话也 204）。
/// 请求：无 body 要求；cookie `atlas_session` 存在则吊销该 token（其余设备不受影响）。
/// 响应：恒 204 空 body + `Set-Cookie: atlas_session=; …; Max-Age=0; Expires=<epoch>`。
pub async fn logout(req: web::HttpRequest) -> web::HttpResponse {
    if let Some(token) = cookie_value(req.headers(), SESSION_COOKIE) {
        sessions().revoke(token);
    }
    let mut cookie = Cookie::new(SESSION_COOKIE, "");
    cookie.set_http_only(true);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_path("/");
    cookie.set_max_age(CookieDuration::ZERO);
    cookie.set_expires(Expiration::from(OffsetDateTime::UNIX_EPOCH));
    web::HttpResponse::builder(StatusCode::NO_CONTENT)
        .header(header::SET_COOKIE, cookie.to_string())
        .build()
}

/// 表单 body 解析：`&` 切分、`=` 首切、键值均百分号解码；缺键空串。
fn parse_form(body: &str) -> (String, String) {
    let mut user = String::new();
    let mut pass = String::new();
    for kv in body.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "user" => user = pct_decode(v),
                "pass" => pass = pct_decode(v),
                _ => {}
            }
        }
    }
    (user, pass)
}

/// `{"error":"<code>"}` 错误壳（带 no-store；登录/登出面专用小助手）。
fn json_error(status: StatusCode, code: &str) -> web::HttpResponse {
    web::HttpResponse::builder(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/json")
        .body(format!("{{\"error\":\"{code}\"}}"))
}

/// 32 位小写 hex 会话 token（16 随机字节；openssl 已直接依赖，不另引 rand）。
fn random_hex() -> String {
    let mut buf = [0u8; 16];
    openssl::rand::rand_bytes(&mut buf).expect("openssl getrand 不提供随机源才失败");
    let mut s = String::with_capacity(32);
    for byte in buf {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify::hash_passphrase;
    use ntex::web::test::TestRequest;

    fn cfg_with(user: &str, pass: &str) -> AuthCfg {
        AuthCfg {
            enabled: true,
            user: user.to_owned(),
            phc: Some(hash_passphrase(pass).unwrap()),
            ..AuthCfg::default()
        }
    }

    fn no_phc() -> AuthCfg {
        AuthCfg { enabled: true, user: "oem".into(), ..AuthCfg::default() }
    }

    fn post(ct: Option<&'static str>, payload: &'static str, uri: &'static str) -> (web::HttpRequest, Bytes) {
        let mut tr = TestRequest::post().uri(uri);
        if let Some(ct) = ct {
            tr = tr.header(header::CONTENT_TYPE, ct);
        }
        let req = tr.to_http_request();
        (req, Bytes::from(payload.as_bytes().to_vec()))
    }

    fn set_cookies(resp: &web::HttpResponse) -> Vec<String> {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .collect()
    }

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

    #[ntex::test]
    async fn 非白名单内容类型415不读体() {
        let (req, body) = post(Some("text/plain"), r#"{"user":"oem","pass":"pw"}"#, "/login");
        let resp = login_impl(&cfg_with("oem", "pw"), req, body).await;
        assert_eq!(resp.status(), 415);
        assert!(body_text(&mut { resp }).contains("bad_content_type"));
        // 缺失 Content-Type 同 415
        let (req, body) = post(None, "user=oem", "/login");
        assert_eq!(login_impl(&cfg_with("oem", "pw"), req, body).await.status(), 415);
    }

    #[ntex::test]
    async fn 无凭据503不进校验不发cookie() {
        let (req, body) =
            post(Some("application/json"), r#"{"user":"oem","pass":"pw"}"#, "/login");
        let mut resp = login_impl(&no_phc(), req, body).await;
        assert_eq!(resp.status(), 503);
        assert!(body_text(&mut resp).contains("no_credential"));
        assert!(set_cookies(&resp).is_empty(), "503 不得带 Set-Cookie");
    }

    #[ntex::test]
    async fn json登录成功发cookie全属性并入会话表() {
        let (req, body) =
            post(Some("application/json"), r#"{"user":"oem","pass":"pw-json"}"#, "/login");
        let mut resp = login_impl(&cfg_with("oem", "pw-json"), req, body).await;
        assert_eq!(resp.status(), 200);
        assert!(body_text(&mut resp).contains(r#""ok":true"#));
        let cookies = set_cookies(&resp);
        assert_eq!(cookies.len(), 1);
        let c = &cookies[0];
        assert!(c.starts_with("atlas_session="), "{c}");
        // token = 32 位小写 hex
        let token = c["atlas_session=".len()..].split(';').next().unwrap();
        assert!(token.len() == 32 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "token 须 32hex: {token}");
        for attr in ["HttpOnly", "SameSite=Lax", "Path=/", "Max-Age="] {
            assert!(c.contains(attr), "Set-Cookie 缺 {attr}: {c}");
        }
        assert!(sessions().validate(token), "签发即须可校验");
        sessions().revoke(token);
    }

    #[ntex::test]
    async fn 表单登录成功且next白名单分流() {
        // 白名单内 → 302 + Location + Set-Cookie
        let (req, body) = post(
            Some("application/x-www-form-urlencoded"),
            "user=oem&pass=pw%20form",
            "/login?next=%2Fdevices",
        );
        let resp = login_impl(&cfg_with("oem", "pw form"), req, body).await;
        assert_eq!(resp.status(), 302);
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/devices");
        assert_eq!(set_cookies(&resp).len(), 1);
        // 外链 next（//evil）→ 回落 200 JSON，不发跳转
        let (req, body) = post(
            Some("application/x-www-form-urlencoded"),
            "user=oem&pass=pw%20form",
            "/login?next=%2F%2Fevil.example",
        );
        let mut resp = login_impl(&cfg_with("oem", "pw form"), req, body).await;
        assert_eq!(resp.status(), 200, "白名单外 next 不得 302");
        assert!(body_text(&mut resp).contains("ok"));
    }

    #[ntex::test]
    async fn 口令不符401不带cookie() {
        let (req, body) =
            post(Some("application/json"), r#"{"user":"oem","pass":"wrong"}"#, "/login");
        let mut resp = login_impl(&cfg_with("oem", "pw-401"), req, body).await;
        assert_eq!(resp.status(), 401);
        assert!(body_text(&mut resp).contains("bad_credentials"));
        assert!(set_cookies(&resp).is_empty(), "401 不得带 Set-Cookie");
    }

    #[ntex::test]
    async fn 登录页200带标题与no_store() {
        let req = TestRequest::with_uri("/login").to_http_request();
        let mut resp = login_get(req).await;
        assert_eq!(resp.status(), 200);
        assert!(
            resp.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("text/html")
        );
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        let html = body_text(&mut resp);
        assert!(html.contains("<title>Atlas NetWork 认证页面</title>"), "页面标题契约");
        assert!(html.contains("atlas_session") || html.contains("/login"), "页面须自指登录端点");
    }

    #[ntex::test]
    async fn 登出204过期式清cookie并吊销本会话() {
        sessions().issue("oem", "logout-token", 3600);
        let req = TestRequest::post()
            .uri("/logout")
            .header(header::COOKIE, "atlas_session=logout-token")
            .to_http_request();
        let resp = logout(req).await;
        assert_eq!(resp.status(), 204);
        let cookies = set_cookies(&resp);
        assert_eq!(cookies.len(), 1);
        assert!(cookies[0].starts_with("atlas_session=;"), "须空值删除形: {}", cookies[0]);
        assert!(cookies[0].contains("Max-Age=0"), "须 Max-Age=0: {}", cookies[0]);
        assert!(cookies[0].to_lowercase().contains("expires=thu, 01 jan 1970"), "须 epoch Expires: {}", cookies[0]);
        assert!(!sessions().validate("logout-token"), "登出即吊销");
        // 幂等：无 cookie 也 204
        let req = TestRequest::post().uri("/logout").to_http_request();
        assert_eq!(logout(req).await.status(), 204);
    }

    #[test]
    fn 表单解析键值解码与缺键() {
        assert_eq!(
            parse_form("user=a%40b&pass=p%20w&x=1"),
            ("a@b".into(), "p w".into())
        );
        assert_eq!(parse_form("nothing"), (String::new(), String::new()));
        assert_eq!(parse_form("pass=x&user=y"), ("y".into(), "x".into()), "乱序照常");
    }
}
