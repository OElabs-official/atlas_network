use serde::{Deserialize, Serialize};
use std::{fs, io, path::PathBuf};
use directories::ProjectDirs;

// --- 配置模板 (带注释的硬编码字符串) ---

#[deprecated]const DEVICE_TEMPLATE: &str = r#"# node_name: 节点唯一识别名
node_name: "Android Device"
# services: 本机运行并允许被发现的服务列表
services:
- port: 8080
  info: "CodeServer Archlinux"
- port: 8081
  info: "CodeServer Termux"
- port: 18082
  info: "OpenCode Archlinux"
- port: 13670
  info: “Miniserve”
"#;

const SYSTEM_TEMPLATE: &str = r#"# 本设备信息 (用于向集群声明身份)
domain: "s25u.oelabs"
services:
  - ["Vite", 15173]
  - ["“Miniserve”", 13670]
"#;


const STATIC_TEMPLATE: &str = r#"# 静态转发规则 (default_port.yaml)
# mode: direct (TCP 转发) | pingora (代理转发)

forwards:
  - listen_port: 18082
    target: "[::1]:8082"
    mode: direct
    description: "proot_opencode"

  - listen_port: 13671
    target: "n100.oelabs:13670"
    mode: direct
    description: "n100_miniserve"

  - listen_port: 15173
    target: "[::1]:5173"
    mode: direct
    description: "proot_vite_dev"
  # 预留示例（当前程序会跳过或报错，取决于逻辑处理）
  # - listen_port: 443
  #   target: "127.0.0.1:8080"
  #   mode: pingora
  #   description: "HTTPS Termination"

"#;

#[deprecated]const DYNAMIC_TEMPLATE: &str = r#"# 动态映射规则 (dynport.yaml)
# 自动匹配发现的节点并将指定服务映射到本地端口
dyn_forwards:
  - device_name: "remote-node-01"
    service_info: "Web Service"
    listen_port: 9090
"#;

// --- 配置文件名常量 ---
pub const SYSTEM_FILE: &str = "system_info.yaml";
pub const STATIC_FILE: &str = "default_port.yaml";

// --- 路径管理与初始化逻辑 ---

pub fn get_config_dir() -> PathBuf {
    let proj_dirs = ProjectDirs::from("org", "oelabs", "atlas_network")
        .expect("无法确定系统配置目录位置");
    let config_dir = proj_dirs.config_dir();
    
    if !config_dir.exists() {
        fs::create_dir_all(config_dir).ok();
    }
    config_dir.to_path_buf()
}

fn ensure_config(filename: &str, template: &str) -> PathBuf {
    let path = get_config_dir().join(filename);
    if !path.exists() {
        fs::write(&path, template).ok();
    }
    path
}

// --- 数据结构定义 ---

/// 设备信息：仅存储，用于被其它设备查询或上报
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct SystemInfo {
    pub domain: String,               // 设备名（建议域名格式）
    pub services: Vec<(String, u16)>, // 服务名与端口元组
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ForwardMode {
    Direct,
    Pingora,
}

/// 通用转发规则
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AutoForwardRule {
    pub listen_port: u16,
    pub target: String,      // 格式为 "IP:PORT" 或 "DOMAIN:PORT"
    pub mode: ForwardMode,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ForwardConfig {
    pub forwards: Vec<AutoForwardRule>,
}

/// 运行时动态增减的域名劫持规则 (内存缓存)
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DynForwardRule {
    pub target_domain: String,     // 目标虚拟域名 (如 node-b.atlas)
    pub cached_ip: Option<String>, // 劫持匹配到的最新真实 IP
}

// --- 实现逻辑 ---

impl SystemInfo {
    pub fn load_default() -> Result<Self, io::Error> {
        let path = ensure_config(SYSTEM_FILE, SYSTEM_TEMPLATE);
        let content = fs::read_to_string(path)?;
        serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl ForwardConfig {
    pub fn load_default() -> Result<Self, io::Error> {
        let path = ensure_config(STATIC_FILE, STATIC_TEMPLATE);
        let content = fs::read_to_string(path)?;
        serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/*
### `data.rs` 重构大纲

| 名称 | 类型 | 存储位置 | 功能描述 |
| :--- | :--- | :--- | :--- |
| **`SYSTEM_FILE`** | `const` | - | 常量文件名: `system_info.yaml` |
| **`STATIC_FILE`** | `const` | - | 常量文件名: `default_port.yaml` |
| **`SystemInfo`** | `struct` | 磁盘/内存 | 本机“名片”，包含域名及服务列表，用于对外宣告。 |
| **`AutoForwardRule`** | `struct` | 磁盘/内存 | 核心转发逻辑描述，`target` 支持动态域名解析。 |
| **`ForwardConfig`** | `struct` | 磁盘 | 静态转发规则的持久化集合。 |
| **`DynForwardRule`** | `struct` | **仅内存** | 存储劫持目标的当前解析状态。 |
| **`ForwardMode`** | `enum` | - | 转发技术选择 (`direct` 为四层，`pingora` 为七层)。 |

---

### 设计亮点
1. **零功能占用**：`system_info.yaml` 在本地仅作为数据源，避免了本地逻辑与全局发现逻辑的耦合。
2. **多态 Target**：`AutoForwardRule.target` 的设计允许用户在配置文件中直接写域名，由 `port_service` 模块实现透明劫持。
3. **运行时一致性**：`DynForwardRule` 专注于缓存劫持结果，使得 IP 漂移对上层转发逻辑完全透明。
*/