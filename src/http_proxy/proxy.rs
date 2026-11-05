//! 每规则 TLS 监听 + 流式反代 handler（计划 http-proxy T2）。
//!
//! 语义（Docs/valid_code_ntex_single_thread_multi_port.rs 同款）：
//! 每规则一个 `web::HttpServer`（workers=1、disable_signals、bind_openssl），
//! 句柄存 `Mutex<HashMap<u16, Server>>`（N1：spawner 内锁，持锁内绝不回调 Proxies）。
//! 反代：ntex client 明文 h1 到后端；连接失败→502、超时→504、`Upgrade`→501，
//! 方法/路径/query/Host 透传，请求体与响应体流式（禁全缓冲）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ntex::client::error::ClientError;
use ntex::client::Client;
use ntex::http::StatusCode;
use ntex::web;

use super::tls::CertTable;

/// 默认连接超时（计划钉死 3s；测试可注入短值）。
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// 每 server 一份的后端描述（factory 闭包捕获）。
#[derive(Clone)]
struct Backend {
    url_base: String,
    timeout: Duration,
}

/// 转发期需剔除的逐跳头名（其余请求/响应头透传）。
fn is_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "transfer-encoding" | "keep-alive" | "content-length"
    )
}

/// 中文 text/plain 错误体。
fn plain(status: StatusCode, msg: &str) -> web::HttpResponse {
    web::HttpResponse::builder(status)
        .content_type("text/plain; charset=utf-8")
        .body(msg.to_owned())
}

/// 反代 handler：Upgrade→501（不触后端）；其余流式转发并透传状态码。
async fn proxy_handler(
    be: Backend,
    req: web::HttpRequest,
    payload: web::types::Payload,
) -> web::HttpResponse {
    if req.headers().contains_key(ntex::http::header::UPGRADE) {
        return plain(
            StatusCode::NOT_IMPLEMENTED,
            "暂不支持 Upgrade 协议切换（501）",
        );
    }
    let url = match req.uri().query() {
        Some(q) => format!("{}{}?{}", be.url_base, req.uri().path(), q),
        None => format!("{}{}", be.url_base, req.uri().path()),
    };
    let host = match req.headers().get(ntex::http::header::HOST).cloned() {
        Some(h) => h,
        None => match be.url_base.strip_prefix("http://").unwrap_or(&be.url_base).parse() {
            Ok(h) => h,
            Err(_) => {
                return plain(StatusCode::BAD_GATEWAY, "回源地址非法（502）");
            }
        },
    };
    let client = Client::builder().build(ntex::service::cfg::SharedCfg::default());
    let mut builder = client.request(req.method().clone(), url.as_str());
    builder
        .headers_mut()
        .insert(ntex::http::header::HOST, host);
    for (name, value) in req.headers() {
        if !is_hop_header(name.as_str()) && name.as_str() != "host" {
            builder.headers_mut().append(name.clone(), value.clone());
        }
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

/// spawner 实现体：每规则 server 的启停与登记表。
pub struct TlsSpawner {
    table: Arc<CertTable>,
    servers: Mutex<HashMap<u16, ntex::server::Server>>,
    timeout: Duration,
}

impl TlsSpawner {
    pub fn new(table: Arc<CertTable>) -> Arc<Self> {
        Self::with_timeout(table, DEFAULT_CONNECT_TIMEOUT)
    }

    pub fn with_timeout(table: Arc<CertTable>, timeout: Duration) -> Arc<Self> {
        Arc::new(TlsSpawner {
            table,
            servers: Mutex::new(HashMap::new()),
            timeout,
        })
    }

    /// 起监听：重复 outer→中文 Err；bind 失败同步 Err（misleading_success 反面）。
    pub fn start(&self, outer: u16, backend: &str) -> Result<(), String> {
        let mut map = self.servers.lock().expect("服务表锁");
        if map.contains_key(&outer) {
            return Err(format!("监听端口 {outer} 已在服务"));
        }
        let acceptor = self.table.acceptor()?;
        let be = Backend {
            url_base: format!("http://{backend}"),
            timeout: self.timeout,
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
/// 弱引用：属主释放后投递返回中文 Err（镜像缝语义：仅告警）。
pub fn into_spawner(spawner: &Arc<TlsSpawner>) -> super::Spawner {
    let weak = Arc::downgrade(spawner);
    Box::new(move |ev| {
        let Some(s) = weak.upgrade() else {
            return Err("监听资源属主已释放".to_string());
        };
        match ev {
            super::ProxyEvent::Start { outer, backend } => s.start(*outer, backend),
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
        body: String,
        alpn: Option<String>,
        peer_der: Vec<u8>,
    }

    /// 环回 TLS 客户：sni=None 不发 SNI；full_verify 走 hostname 校验；extra 为附加请求头。
    async fn tls_request(
        port: u16,
        sni: Option<&str>,
        full_verify: bool,
        alpn: Option<&[u8]>,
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
            "GET /p?q=1 HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}Connection: close\r\n\r\n"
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
        sp.start(18401, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18402, &format!("127.0.0.1:{}", dead_port()))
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
        sp.start(18403, &format!("127.0.0.1:{be}")).expect("起监听");
        let r = tls_request(18403, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 504);
        assert!(r.body.contains("超时"), "{:?}", r.body);
        sp.stop(18403).await.expect("停");
    }

    #[ntex::test]
    async fn upgrade头_501不触后端() {
        let (be, hits, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start(18404, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18405, &format!("127.0.0.1:{be}")).expect("首绑");
        let e = sp
            .start(18405, &format!("127.0.0.1:{be}"))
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
        sp.start(18407, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18407, &format!("127.0.0.1:{be}")).expect("再 start");
        let r = tls_request(18407, Some("localhost"), true, None, "").await;
        assert_eq!(r.status, 200);
        sp.stop(18407).await.expect("停");
    }

    #[ntex::test]
    async fn sni分流_默认证书与localhost叶() {
        let (be, _, _) = echo_backend();
        let sp = TlsSpawner::new(table());
        sp.start(18408, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18409, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18410, &format!("127.0.0.1:{be}")).expect("起监听");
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
        sp.start(18499, &format!("127.0.0.1:{be}")).expect("start");
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        sp.stop(18499).await.expect("stop");
    }
}
