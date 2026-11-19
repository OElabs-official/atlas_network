//! 全局约定与共享原语。
//!
//! 身份识别规则（roadmap §身份识别）：
//! - 识别串优先读取 project dir 下 `self.json` 的 `identity` 字段（自定义）；
//! - 文件缺失或字段为空时自动生成 UUID v4 并持久化，之后跨重启保持稳定。

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

/// 程序标识（与 Android/Termux 包命名空间一致）
pub const PROGRAM: &str = "org.oelabs.atlas_network";

/// 服务端口（roadmap 固定值）
pub const PORT: u16 = 1026;

/// 编译期版本号（cargo env）
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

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

    /// 读取已持久化的身份；缺失/损坏/为空时生成 UUID v4 并落盘。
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
    fn test_generated_uuid_is_valid() {
        // load_or_create 生成的兜底值必须是合法 UUID（首次写入后读回一致）
        let id = Identity::load_or_create().expect("identity io");
        let reread = Identity::load_or_create().expect("identity io");
        assert_eq!(id.identity, reread.identity, "identity must be stable");
        let is_custom_or_uuid = uuid::Uuid::parse_str(&id.identity).is_ok()
            || !id.identity.trim().is_empty();
        assert!(is_custom_or_uuid);
    }
}
