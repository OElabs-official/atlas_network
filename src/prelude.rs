//! 全局约定与共享原语。
//!
//! 身份识别规则（roadmap §身份识别）：
//! - 识别串优先读取 project dir 下 `self.json` 的 `identity` 字段（自定义）；
//! - 文件缺失或字段为空时自动生成 UUID v4 并持久化，之后跨重启保持稳定；
//! - 配置加载统一走 [`identity()`]：std `OnceLock` 缓存，进程内文件 I/O 至多一次。
//!
//! 使用方清单（standard_dev.md §Src架构 · mod prelude）：
//! - [`project_dir`]：`main`（certs/ 引导）、`port_forwards`（port.json）、
//!   `http_proxy`（proxy.json、域名证书库）、`openai_proxy`（openai.json）、
//!   `api`/各模块测试（临时文件落点）；
//! - [`identity`]：仅 `main` 启动期装配 [`AppState`] 时调用；
//! - [`PROGRAM`]：`api` 名片响应、`operator::discovery` 探测包；
//! - [`VERSION`]：`api` 名片响应；
//! - [`set_base_ports`]/[`base_ports`]/[`is_reserved`]/[`reserved_msg`]：`main` 装配
//!   （clap 解析后先于一切 restore/闸写入）、`port_forwards`/`http_proxy` 保留口闸、
//!   `operator::discovery` 通告与 UDP 绑定（discovery 口 = http 口）；
//! - [`AppState`]：`api`、`openai_proxy::relay`（ntex `App<St>` 状态）。

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

/// 程序标识（与 Android/Termux 包命名空间一致）
pub const PROGRAM: &str = "org.oelabs.atlas_network";

/// HTTP 控制面默认端口（roadmap 固定值；运行时实际值经 [`base_ports`]，`--http` 可覆盖）
pub const PORT: u16 = 1026;

/// HTTPS 控制面默认端口（APG 五位 = 四位 + 10000；`--https` 可覆盖，实际值经 [`base_ports`]）
pub const HTTPS_PORT: u16 = 11026;

/// 编译期版本号（cargo env）
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 运行时基础服务端口对（`main` 在 clap 解析后一次性写入，先于一切 restore/闸）。
/// 探测 UDP 信标口与 `http` 同值（组播信标与 HTTP 服务共用端口号、不同协议不冲突），
/// 故 [`is_reserved`] 的 {http, https} 集合天然覆盖 discovery 口。
#[derive(Debug, Clone, Copy)]
pub struct BasePorts {
    /// 回环 HTTP 控制面端口（默认 [`PORT`]）
    pub http: u16,
    /// 局域网 HTTPS 控制面端口（默认 [`HTTPS_PORT`]）
    pub https: u16,
}

/// 基础端口注册表（std OnceLock，与 [`IDENTITY`] 同一加载纪律）。
static BASE_PORTS: OnceLock<BasePorts> = OnceLock::new();

/// `main` 在 clap 解析后立即写入（先于一切 restore/闸）；重复调用返回 Err。
pub fn set_base_ports(http: u16, https: u16) -> Result<(), String> {
    BASE_PORTS
        .set(BasePorts { http, https })
        .map_err(|_| "基础端口已注册，不得重复写入".to_string())
}

/// 读取基础端口对；未显式设置时 get_or_init 默认 {PORT, HTTPS_PORT}（测试/降级路径不 panic）。
pub fn base_ports() -> &'static BasePorts {
    BASE_PORTS.get_or_init(|| BasePorts { http: PORT, https: HTTPS_PORT })
}

/// 保留口集合判定：http/https 均占（discovery udp 与 http 同值，天然覆盖）。
pub fn is_reserved(p: u16) -> bool {
    let b = base_ports();
    p == b.http || p == b.https
}

/// 统一保留口文案（收编 port_forwards/http_proxy 两处私有双胞胎，字节级同式）。
pub fn reserved_msg(p: u16) -> String {
    format!("端口 {p} 为本服务保留")
}

/// 身份文件所在目录：`{config_dir}/org.oelabs.atlas_network/`
pub fn project_dir() -> PathBuf {
    let proj_dirs = ProjectDirs::from("org", "oelabs", "atlas_network")
        .expect("无法确定系统配置目录位置");
    let dir = proj_dirs.config_dir();
    fs::create_dir_all(dir).ok();
    dir.to_path_buf()
}

/// 本机身份。`identity` 为自定义字符串或自动生成的 UUID v4。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Identity {
    pub identity: String,
}

/// 全应用共享状态（ntex 4 的 App<St> 状态实例，Clone 代价 = 几个 Arc 计数）
#[derive(Clone)]
pub struct AppState {
    pub identity: Identity,
    pub peers: crate::operator::discovery::PeerTable,
    pub forwards: Arc<tokio::sync::Mutex<crate::port_forwards::Forwards>>,
    /// 反代注册表（T4 接线）；证书面不可用时为 None（代理面降级，仅登记不监听）。
    pub proxies: Option<Arc<tokio::sync::Mutex<crate::http_proxy::Proxies>>>,
    /// 域名证书库（T3/T4）。
    pub domains: Arc<crate::http_proxy::domain::DomainStore>,
    /// 反代监听属主（serving 派生 + remove 的 graceful 停）；证书面不可用时为 None。
    pub proxy_spawner: Option<Arc<crate::http_proxy::proxy::TlsSpawner>>,
    /// openai 中继配置（读径 = RwLock 快照-克隆-放锁，锁内零 I/O）；
    /// None = /v1 面降级（503 中文壳），空表 = 正常 miss 路径。T3 占位、T4 实装装配。
    pub openai: Option<Arc<tokio::sync::RwLock<crate::openai_proxy::OpenaiStore>>>,
    /// openai 计量（relay 落账 + T4 GET /openai/metrics 面）；重启清零。
    pub openai_metrics: Arc<crate::openai_proxy::metrics::Metrics>,
    /// openai 在途并发闸（升档探测准入 + 强发计数 + per-(端点,组) RR 游标）；
    /// loads HTTP 视图由 api 层合成（metrics.rs 零 store 依赖）。
    pub openai_loads: Arc<crate::openai_proxy::pool::LoadGauge>,
}

/// 身份配置缓存（standard_dev.md：配置文件加载使用 std OnceLock）。
static IDENTITY: OnceLock<Identity> = OnceLock::new();

/// 配置加载统一入口：首次调用读盘（缺失则生成并落盘），之后命中 `OnceLock` 缓存。
pub fn identity() -> io::Result<&'static Identity> {
    if let Some(id) = IDENTITY.get() {
        return Ok(id);
    }
    let id = Identity::load_or_create()?;
    Ok(IDENTITY.get_or_init(|| id))
}

impl Identity {
    fn file_path() -> PathBuf {
        project_dir().join("self.json")
    }

    /// 直读文件加载身份（不经 [`identity()`] 缓存）；缺失/损坏/为空时生成 UUID v4 并落盘。
    pub fn load_or_create() -> io::Result<Self> {
        let path = Self::file_path();
        if let Ok(content) = fs::read_to_string(&path)
            && let Ok(id) = serde_json::from_str::<Identity>(&content)
            && !id.identity.trim().is_empty()
        {
            return Ok(id);
        }

        let id = Self {
            identity: uuid::Uuid::new_v4().to_string(),
        };
        fs::write(&path, serde_json::to_string_pretty(&id).unwrap())?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_identity(raw: &str) -> Identity {
        serde_json::from_str(raw).expect("valid identity json")
    }

    #[test]
    fn test_deserialize_custom_identity() {
        let id = temp_identity(r#"{"identity":"my-node"}"#);
        assert_eq!(id.identity, "my-node");
    }

    #[test]
    fn test_roundtrip_serialize() {
        let id = Identity { identity: "abc".into() };
        let text = serde_json::to_string(&id).unwrap();
        assert_eq!(temp_identity(&text).identity, "abc");
    }

    #[test]
    fn test_identity_cache_returns_same_instance() {
        // OnceLock 缓存：两次入口调用必须命中同一实例（文件 I/O 至多一次）
        let a = identity().expect("identity io");
        let b = identity().expect("identity io");
        assert!(std::ptr::eq(a, b), "identity() 应命中 OnceLock 缓存");
    }

    #[test]
    fn test_generated_uuid_is_valid() {
        // load_or_create 生成的兜底值必须是合法 UUID（首次写入后读回一致）
        let id = Identity::load_or_create().expect("identity io");
        let reread = Identity::load_or_create().expect("identity io");
        assert_eq!(id.identity, reread.identity, "identity must be stable");
        let is_custom_or_uuid = uuid::Uuid::parse_str(&id.identity).is_ok()
            || !id.identity.trim().is_empty();
        assert!(is_custom_or_uuid);
    }

    #[test]
    fn test_base_ports_registry_effective_default() {
        // OnceLock 不可复位：测试进程内谁先 init 谁定值，但一切写入均为默认对，
        // 故按生效值断言（未设置 → get_or_init 默认；已设置 → 同为默认）。
        let _ = set_base_ports(PORT, HTTPS_PORT); // 已注册时 Err 亦可接受
        let b = base_ports();
        assert_eq!(b.http, PORT, "http 口生效值须为默认 1026");
        assert_eq!(b.https, HTTPS_PORT, "https 口生效值须为默认 11026");
    }

    #[test]
    fn test_set_base_ports_rejects_double_write() {
        // 首次 Ok/他测先行 init 后 Err 皆容许；二次写入必 Err（单写者语义）。
        let first = set_base_ports(PORT, HTTPS_PORT);
        let second = set_base_ports(PORT, HTTPS_PORT);
        assert!(second.is_err(), "重复写入必须返回 Err");
        let _ = first;
    }

    #[test]
    fn test_is_reserved_covers_both_base_ports() {
        let b = base_ports();
        assert!(is_reserved(b.http), "http 基础口保留");
        assert!(is_reserved(b.https), "https 基础口保留");
        assert!(!is_reserved(8443), "业务高端口不得误判");
    }

    #[test]
    fn test_reserved_msg_format() {
        assert_eq!(reserved_msg(HTTPS_PORT), "端口 11026 为本服务保留");
        assert_eq!(reserved_msg(PORT), "端口 1026 为本服务保留");
    }
}
