//! SNI 证书活表（计划 http-proxy T2）：整表原子换 + 握手期回调查表。
//!
//! 形如计划 N3/IS-11：单一 `RwLock<Arc<Snapshot>>`；`swap` 整表换，
//! in-flight 握手持旧 `Arc` 存活。`set_servername_callback` 查 SNI（小写精确）
//! 命中→换命中 context；miss/无 SNI→默认 context；恒 Ok 不断握手。
//! 全部 context（含默认）装同一 ALPN 偏好（N3），避免 SNI 切换导致协议漂移。

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use openssl::ssl::{NameType, SslAcceptor, SslContext, SslMethod, SslVerifyMode};
use openssl::x509::X509;

/// 全 context 统一的 ALPN 优先级（N3：与默认一致；server 侧走选择回调）。
const ALPN: &[&[u8]] = &[b"\x02h2", b"\x08http/1.1"];

/// 整表快照：域名（小写文件名词干）→ context + 兜底默认 context。
pub struct Snapshot {
    by_name: HashMap<String, Arc<SslContext>>,
    default: Arc<SslContext>,
}

impl Snapshot {
    /// 默认证书 context（无 SNI / 未命中兜底，IS-11）。
    pub fn default_ctx(&self) -> &Arc<SslContext> {
        &self.default
    }
}

/// 证书活表：RwLock 只护 Arc 换指针，握手路径读锁取快照即释。
pub struct CertTable {
    dir: PathBuf,
    snapshot: RwLock<Arc<Snapshot>>,
}

/// 叶证书对（`<stem>.crt`/`<stem>.key`）构建 server context（链含 CA）。
fn build_ctx(dir: &Path, stem: &str, ca_pem: &[u8]) -> Result<Arc<SslContext>, String> {
    let pem = fs::read(dir.join(format!("{stem}.crt")))
        .map_err(|e| format!("读取证书 {stem} 失败: {e}"))?;
    let cert =
        X509::from_pem(&pem).map_err(|e| format!("证书 {stem} 解析失败: {e}"))?;
    let key_pem = fs::read(dir.join(format!("{stem}.key")))
        .map_err(|e| format!("读取私钥 {stem} 失败: {e}"))?;
    let key = openssl::pkey::PKey::private_key_from_pem(&key_pem)
        .map_err(|e| format!("私钥 {stem} 解析失败: {e}"))?;
    let ca = X509::from_pem(ca_pem).map_err(|e| format!("CA 解析失败: {e}"))?;
    let mut b = SslContext::builder(SslMethod::tls())
        .map_err(|e| format!("TLS context 初始化失败: {e}"))?;
    b.set_certificate(&cert)
        .map_err(|e| format!("装载证书 {stem} 失败: {e}"))?;
    b.set_private_key(&key)
        .map_err(|e| format!("装载私钥 {stem} 失败: {e}"))?;
    b.check_private_key()
        .map_err(|e| format!("{stem} 证书与私钥不匹配: {e}"))?;
    b.add_extra_chain_cert(ca)
        .map_err(|e| format!("{stem} 挂载 CA 链失败: {e}"))?;
    b.set_verify(SslVerifyMode::NONE);
    // 与 ntex acceptor 注入同款选择回调（N3：全 context 一致，防 SNI 切换致 ALPN 漂移）
    b.set_alpn_select_callback(|_ssl, protos| {
        if protos.windows(3).any(|w| w == b"\x02h2") {
            Ok(b"h2")
        } else if protos.windows(9).any(|w| w == b"\x08http/1.1") {
            Ok(b"http/1.1")
        } else {
            Err(openssl::ssl::AlpnError::NOACK)
        }
    });
    Ok(Arc::new(b.build()))
}

impl CertTable {
    /// 从证书目录装配：`ca.crt` + `default.crt/.key`（默认）+ 其余同名叶对（按词干）。
    pub fn load(dir: &Path) -> Result<Arc<CertTable>, String> {
        let ca_pem =
            fs::read(dir.join("ca.crt")).map_err(|e| format!("读取 ca.crt 失败: {e}"))?;
        let default = build_ctx(dir, "default", &ca_pem)?;
        let mut by_name = HashMap::new();
        let mut names: Vec<String> = fs::read_dir(dir)
            .map_err(|e| format!("读取证书目录失败: {e}"))?
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.strip_suffix(".crt").map(str::to_owned)
            })
            .filter(|s| s != "ca" && s != "default")
            .collect();
        names.sort();
        for stem in names {
            by_name.insert(stem.to_lowercase(), build_ctx(dir, &stem, &ca_pem)?);
        }
        Ok(Arc::new(CertTable {
            dir: dir.to_path_buf(),
            snapshot: RwLock::new(Arc::new(Snapshot { by_name, default })),
        }))
    }

    /// 手工装配（测试注入快照部件）。
    pub fn parts(
        dir: PathBuf,
        default: Arc<SslContext>,
        by_name: HashMap<String, Arc<SslContext>>,
    ) -> Arc<CertTable> {
        Arc::new(CertTable {
            dir,
            snapshot: RwLock::new(Arc::new(Snapshot { by_name, default })),
        })
    }

    /// 整表原子换：旧快照由 in-flight 握手的 Arc 克隆续命（stale_state 安全）。
    pub fn swap(&self, snapshot: Arc<Snapshot>) {
        *self.snapshot.write().expect("快照锁") = snapshot;
    }

    /// 当前快照（回调内每次握手现读；取到即释锁）。
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.read().expect("快照锁").clone()
    }

    /// 为该表构建监听 acceptor：默认叶 + CA + 统一 ALPN + SNI 回调。
    pub fn acceptor(self: &Arc<Self>) -> Result<openssl::ssl::SslAcceptorBuilder, String> {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .map_err(|e| format!("acceptor 初始化失败: {e}"))?;
        let dir = &self.dir;
        let pem =
            fs::read(dir.join("default.crt")).map_err(|e| format!("读取默认证书失败: {e}"))?;
        let cert = X509::from_pem(&pem).map_err(|e| format!("默认证书解析失败: {e}"))?;
        let kpem =
            fs::read(dir.join("default.key")).map_err(|e| format!("读取默认私钥失败: {e}"))?;
        let key = openssl::pkey::PKey::private_key_from_pem(&kpem)
            .map_err(|e| format!("默认私钥解析失败: {e}"))?;
        b.set_certificate(&cert)
            .map_err(|e| format!("装载默认证书失败: {e}"))?;
        b.set_private_key(&key)
            .map_err(|e| format!("装载默认私钥失败: {e}"))?;
        b.set_ca_file(dir.join("ca.crt"))
            .map_err(|e| format!("装载 CA 失败: {e}"))?;

        // SNI 回调：弱引用活表（server 生命周期短于表）；每次握手现读当前快照，
        // 命中→set_ssl_context（目标 context 由快照持 Arc 存活）；任何结果恒 Ok。
        let weak = Arc::downgrade(self);
        b.set_servername_callback(move |ssl, _alert| {
            let Some(table) = weak.upgrade() else {
                return Ok(());
            };
            let snap = table.snapshot();
            let hit = ssl
                .servername(NameType::HOST_NAME)
                .map(str::to_ascii_lowercase)
                .and_then(|h| snap.by_name.get(&h).cloned());
            let ctx = hit.as_ref().unwrap_or(&snap.default);
            if let Err(e) = ssl.set_ssl_context(ctx) {
                log::debug!("SNI 换 context 失败（沿用默认，不断握手）: {e}");
            }
            Ok(())
        });
        Ok(b)
    }
}
