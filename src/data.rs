use serde::{Deserialize, Serialize};
use std::{fs, io, path::PathBuf};
use directories::ProjectDirs;

// --- 配置模板 (带注释的硬编码字符串) ---

const DEVICE_TEMPLATE: &str = r#"# node_name: 节点唯一识别名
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

const DYNAMIC_TEMPLATE: &str = r#"# 动态映射规则 (dynport.yaml)
# 自动匹配发现的节点并将指定服务映射到本地端口
dyn_forwards:
  - device_name: "remote-node-01"
    service_info: "Web Service"
    listen_port: 9090
"#;

// --- 路径与初始化逻辑 ---

pub fn get_config_dir() -> PathBuf {
    let proj_dirs = ProjectDirs::from("org", "oelabs", "atlas_network")
        .expect("无法确定系统配置目录位置");
    let config_dir = proj_dirs.config_dir();
    
    if !config_dir.exists() {
        fs::create_dir_all(config_dir).ok();
    }
    config_dir.to_path_buf()
}

/// 确保文件存在，不存在则初始化模板
fn ensure_config(filename: &str, template: &str) -> PathBuf {
    let path = get_config_dir().join(filename);
    if !path.exists() {
        fs::write(&path, template).ok();
    }
    path
}

// 文件名常量
pub const DEVICE_FILE: &str = "devices_port.yaml";
pub const STATIC_FILE: &str = "default_port.yaml";
pub const DYNAMIC_FILE: &str = "dynport.yaml";

// --- 基础数据结构 ---

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServiceInfo {
    pub port: u16,
    pub info: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeviceConfig {
    pub node_name: String,
    pub services: Vec<ServiceInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DeviceInfo {
    pub ip: String,
    pub services: Vec<ServiceInfo>,
}

impl DeviceConfig {
    pub fn load_default() -> Result<Self, io::Error> {
        let path = ensure_config(DEVICE_FILE, DEVICE_TEMPLATE);
        let content = fs::read_to_string(path)?;
        serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save_default(&self) -> Result<(), io::Error> {
        let path = get_config_dir().join(DEVICE_FILE);
        let content = serde_yaml::to_string(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(path, content)
    }
}

// --- 静态转发配置 ---

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ForwardMode {
    Direct,
    Pingora,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct AutoForwardRule {
    pub listen_port: u16,
    pub target: String,
    pub mode: ForwardMode,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ForwardConfig {
    pub forwards: Vec<AutoForwardRule>,
}

impl ForwardConfig {
    pub fn load_default() -> Result<Self, io::Error> {
        let path = ensure_config(STATIC_FILE, STATIC_TEMPLATE);
        let content = fs::read_to_string(path)?;
        serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

// --- 动态转发配置 ---

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DynForwardRule {
    pub device_name: String,
    pub service_info: String,
    pub listen_port: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct DynConfig {
    pub dyn_forwards: Vec<DynForwardRule>,
}

impl DynConfig {
    pub fn load_default() -> Result<Self, io::Error> {
        let path = ensure_config(DYNAMIC_FILE, DYNAMIC_TEMPLATE);
        let content = fs::read_to_string(path)?;
        serde_yaml::from_str(&content).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/*
### `data.rs` 公开接口大纲

| 名称 | 类型 | 核心字段 | 功能说明 |
| :--- | :--- | :--- | :--- |
| **`ServiceInfo`** | `struct` | `port, info` | 描述单个服务的端口与功能说明 |
| **`DeviceConfig`** | `struct` | `node_name, services` | 本机公开服务的配置模型 |
| **`DeviceInfo`** | `struct` | `ip, services` | 内存中存储的远程设备实时状态 |
| **`ForwardConfig`** | `struct` | `forwards` | 对应 `default_port.yaml` 的静态转发规则集 |
| **`DynConfig`** | `struct` | `dyn_forwards` | 对应 `dynport.yaml` 的动态设备映射规则集 |
| **`ForwardMode`** | `enum` | `Direct / Pingora` | 标注转发的技术实现路径 |

这样整理后，代码模块化程度更高，当你之后需要增加 `Pingora` 相关的配置字段时，可以直接在 `ForwardMode` 相关的结构体下扩展。
 */
