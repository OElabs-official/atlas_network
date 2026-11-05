//! HTTP 反代运行时：规则注册表 + proxy.json 持久化 + 生命周期事件缝（T1 骨架）。
//!
//! 镜像 `port_forwards` 模式（计划 `.omo/plans/http-proxy.md` T1；语义即法律）：
//! - `add`：[`spec::expand`] 错误原样透传 → <1024 守卫（shim 内，IS-9）→
//!   1026 保留 → 自表占用 → **对端占用**（`peer` 快照槽，N2：跨表核对由 T4 在
//!   API 层互注快照，本模块绝不同持两锁；调用方传快照，N1 锁纪律）；
//!   全部通过才登记、原子落盘、发 [`ProxyEvent::Start`]。
//! - `remove`：先发 [`ProxyEvent::Stop`] 再摘除落盘（镜像 port_forwards 取消序）。
//! - `save_rules`：文件逐行 `状态\touter\tsrc\tdomain\tinner\tnote`（tab 分隔，
//!   note 内 `\`、`\t`、`\n` 转义保真）；写 `{path}.tmp` 后 `rename` 原子落盘；
//!   空表不落盘（末条移除即删文件）。
//! - `load_rules`：文件缺失/整档不可读 → warn + 空表；单行不可读 → 跳行计数
//!   `读取 N/M 条` 告警；返回文件序原样，**绝不改写原文件**（损坏保真）。
//! - spawner 为 T2 实装、T4 换线的事件缝（M1）：T1 仅钉事件/状态形并单测。

pub mod spec;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::prelude;

/// 规则启停状态（proxy.json 状态列形态）。port_forwards 的按端口 ok/error 在
/// T2 起由 spawner 回报接管；T1 规则级仅 on/off。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleState {
    #[serde(rename = "on")]
    On,
    #[serde(rename = "off")]
    Off,
}

impl RuleState {
    fn column(self) -> &'static str {
        match self {
            RuleState::On => "on",
            RuleState::Off => "off",
        }
    }

    fn from_column(s: &str) -> Option<Self> {
        match s {
            "on" => Some(RuleState::On),
            "off" => Some(RuleState::Off),
            _ => None,
        }
    }
}

/// 规则启停由 `enabled` 布尔派生（避免双真相源）。
pub fn rule_state(rule: &ProxyRule) -> RuleState {
    if rule.enabled {
        RuleState::On
    } else {
        RuleState::Off
    }
}

fn default_enabled() -> bool {
    true
}

/// 一条登记的反代规则（字段风格镜像 ForwardRule 列；无域名段时 domain 以
/// 监听端口字符串占位，T3 域名面接管）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProxyRule {
    pub src_addr: String,
    pub outer_port: u16,
    pub domain: String,
    pub inner_port: u16,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

/// 生命周期事件（M1 缝形）：T2 起由 spawner 执行真实 TLS 监听启停。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyEvent {
    /// 在 `outer` 起 HTTPS 监听，明文回源 `backend`（`src:inner` 形态）。
    Start { outer: u16, backend: String },
    /// 释放 `outer` 监听。
    Stop { outer: u16 },
}

/// 事件投递缝：返回 `Err(中文)` 仅告警不回滚登记（镜像落盘失败语义）。
pub type Spawner = Box<dyn Fn(&ProxyEvent) -> Result<(), String> + Send + Sync>;

/// 反代规则注册表：登记规则 + 事件缝 + 对端占用快照槽 + proxy.json 持久化。
pub struct Proxies {
    path: PathBuf,
    rules: Vec<ProxyRule>,
    spawner: Spawner,
    peer: Arc<RwLock<Vec<u16>>>,
}

/// 1026 保留守卫的统一错误文案（逐字镜像 port_forwards 先例）。
fn reserved_msg() -> String {
    format!("端口 {} 为本服务保留", prelude::PORT)
}

impl Proxies {
    /// 空注册表（注入路径）；事件缝为无操作、对端快照为空。
    pub fn new_with_path(path: PathBuf) -> Self {
        Self {
            path,
            rules: Vec::new(),
            spawner: Box::new(|_| Ok(())),
            peer: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// 带缝构造：T2/T4 以真实 spawner 与对端（Forwards 占用）快照槽接线。
    pub fn with_seams(path: PathBuf, spawner: Spawner, peer: Arc<RwLock<Vec<u16>>>) -> Self {
        Self {
            path,
            rules: Vec::new(),
            spawner,
            peer,
        }
    }

    /// 换装真实事件缝（T2 实装位）。
    pub fn set_spawner(&mut self, spawner: Spawner) {
        self.spawner = spawner;
    }

    /// 换装对端占用快照槽（T4 API 层互注位；双向跨表核对由调用方组织）。
    pub fn set_peer(&mut self, peer: Arc<RwLock<Vec<u16>>>) {
        self.peer = peer;
    }

    /// 默认位置加载：`new_with_path(project_dir()/proxy.json)` + [`Proxies::load_rules`]。
    pub fn load_default() -> Self {
        let path = prelude::project_dir().join("proxy.json");
        let rules = Self::load_rules(&path);
        Self {
            rules,
            ..Self::new_with_path(path)
        }
    }

    /// 读规则文件，返回**文件序**规则列表。缺失/整档不可读 → warn + 空表；
    /// 不可读行跳行计数并 warn `读取 N/M 条`；绝不改写或清空原文件。
    pub fn load_rules(path: &Path) -> Vec<ProxyRule> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                log::warn!("代理配置 {} 不存在，以空表启动", path.display());
                return Vec::new();
            }
            Err(_) => {
                log::warn!("恢复失败: 代理配置文件损坏，已保留原文件");
                return Vec::new();
            }
        };
        let mut rules: Vec<ProxyRule> = Vec::new();
        let mut total = 0usize;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            total += 1;
            if let Some(r) = parse_line(line) {
                rules.push(r);
            }
        }
        if rules.len() < total {
            log::warn!("代理配置读取 {}/{} 条", rules.len(), total);
        }
        rules
    }

    /// 新增规则：`spec::expand`（含 <1024 中文拒绝）→ 1026 保留 → 自表占用 →
    /// 对端占用（N1：取快照即释锁，绝不同时持两锁）→ 登记、落盘、发 Start。
    pub async fn add(&mut self, rule: &str) -> Result<ProxyRule, String> {
        let (src_addr, inner_port, domain, outer_port) = spec::expand(rule)?;
        if outer_port == prelude::PORT {
            return Err(reserved_msg());
        }
        if self.rules.iter().any(|r| r.outer_port == outer_port) {
            return Err(format!("监听端口 {outer_port} 已被占用"));
        }
        let peer_taken: Vec<u16> = self.peer.read().await.clone();
        if peer_taken.contains(&outer_port) {
            return Err(format!("监听端口 {outer_port} 已被端口转发占用"));
        }
        let rule = ProxyRule {
            src_addr: src_addr.clone(),
            outer_port,
            domain,
            inner_port,
            enabled: true,
            note: String::new(),
        };
        self.rules.push(rule.clone());
        self.save_rules();
        let event = ProxyEvent::Start {
            outer: outer_port,
            backend: format!("{src_addr}:{inner_port}"),
        };
        if let Err(e) = (self.spawner)(&event) {
            log::warn!("监听启动失败: {e}");
        }
        Ok(rule)
    }

    /// 删除规则（按登记序下标）：发 Stop、摘除、落盘，返回被删快照。
    pub async fn remove(&mut self, index: usize) -> Result<ProxyRule, String> {
        let Some(rule) = self.rules.get(index).cloned() else {
            return Err("规则不存在".to_string());
        };
        if let Err(e) = (self.spawner)(&ProxyEvent::Stop {
            outer: rule.outer_port,
        }) {
            log::warn!("监听停止失败: {e}");
        }
        self.rules.remove(index);
        self.save_rules();
        Ok(rule)
    }

    /// 当前登记快照（文件序）。
    pub fn view(&self) -> Vec<ProxyRule> {
        self.rules.clone()
    }

    /// 跨注册表占用投影：已登记规则的全部 `outer_port`（登记序）。
    pub fn occupied_ports(&self) -> Vec<u16> {
        self.rules.iter().map(|r| r.outer_port).collect()
    }

    /// 原子落盘：逐行 TSV → `{path}.tmp` → `rename`。空表不落盘并清残留。
    /// 失败仅告警（内存登记不回滚，镜像 port_forwards）。
    pub fn save_rules(&self) {
        if self.rules.is_empty() {
            fs::remove_file(&self.path).ok();
            return;
        }
        let text = self
            .rules
            .iter()
            .map(|r| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    rule_state(r).column(),
                    r.outer_port,
                    r.src_addr,
                    r.domain,
                    r.inner_port,
                    encode_note(&r.note)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let tmp = PathBuf::from(format!("{}.tmp", self.path.display()));
        if let Err(e) = fs::write(&tmp, text).and_then(|_| fs::rename(&tmp, &self.path)) {
            log::warn!("代理配置落盘失败: {e}");
        }
    }
}

/// 单行反解析：6 列定长、状态列枚举、端口十进制 u16；任何不合 ⇒ None（跳行）。
fn parse_line(line: &str) -> Option<ProxyRule> {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() != 6 {
        return None;
    }
    let state = RuleState::from_column(cols[0])?;
    let outer_port: u16 = cols[1].parse().ok()?;
    let inner_port: u16 = cols[4].parse().ok()?;
    Some(ProxyRule {
        src_addr: cols[2].to_string(),
        outer_port,
        domain: cols[3].to_string(),
        inner_port,
        enabled: state == RuleState::On,
        note: decode_note(cols[5]),
    })
}

/// note 转义（镜像 port_forwards JSON 转义 choice 的 TSV 等价）：`\`、`\t`、`\n`。
fn encode_note(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

fn decode_note(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            match c {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else {
            out.push(c);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn selftest_path(tag: &str) -> PathBuf {
        prelude::project_dir().join(format!("http_proxy_selftest_{tag}.json"))
    }

    fn rule(src: &str, outer: u16, domain: &str, inner: u16, on: bool, note: &str) -> ProxyRule {
        ProxyRule {
            src_addr: src.to_string(),
            outer_port: outer,
            domain: domain.to_string(),
            inner_port: inner,
            enabled: on,
            note: note.to_string(),
        }
    }

    /// 记录型 spawner 缝（M1 事件形单测的探针）。
    fn recorder() -> (Arc<Mutex<Vec<ProxyEvent>>>, Spawner) {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::clone(&sink);
        (
            sink,
            Box::new(move |ev| {
                slot.lock().expect("事件锁").push(ev.clone());
                Ok(())
            }),
        )
    }

    #[tokio::test]
    async fn 登记_事件占用与落盘() {
        let path = selftest_path("reg");
        let (sink, spawner) = recorder();
        let mut px = Proxies::with_seams(
            path.clone(),
            spawner,
            Arc::new(RwLock::new(Vec::new())),
        );
        let r = px.add("1.2.3.4:80:8443").await.expect("add ok");
        assert_eq!(
            r,
            rule("1.2.3.4", 8443, "8443", 80, true, "")
        );
        assert_eq!(px.view(), vec![r]);
        assert_eq!(px.occupied_ports(), vec![8443]);
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![ProxyEvent::Start {
                outer: 8443,
                backend: "1.2.3.4:80".to_string()
            }]
        );
        assert_eq!(
            fs::read_to_string(&path).expect("已落盘"),
            "on\t8443\t1.2.3.4\t8443\t80\t\n"
        );
        px.remove(0).await.expect("remove ok");
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "1.2.3.4:80".to_string()
                },
                ProxyEvent::Stop { outer: 8443 },
            ]
        );
        fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn 守卫_保留自表与对端占用逐字() {
        let path = selftest_path("guard");
        let mut px = Proxies::with_seams(
            path.clone(),
            Box::new(|_| Ok(())),
            Arc::new(RwLock::new(vec![9443u16])),
        );
        match px.add("1.2.3.4:80:1026").await {
            Ok(r) => panic!("1026 被意外接受: {r:?}"),
            Err(e) => assert_eq!(e, "端口 1026 为本服务保留"),
        }
        px.add("1.2.3.4:80:8443").await.expect("first add");
        match px.add("1.2.3.4:443:8443").await {
            Ok(r) => panic!("自表重复占用被接受: {r:?}"),
            Err(e) => assert_eq!(e, "监听端口 8443 已被占用"),
        }
        match px.add("1.2.3.4:80:9443").await {
            Ok(r) => panic!("对端占用被接受: {r:?}"),
            Err(e) => assert_eq!(e, "监听端口 9443 已被端口转发占用"),
        }
        match px.remove(7).await {
            Ok(r) => panic!("不存在下标被移除: {r:?}"),
            Err(e) => assert_eq!(e, "规则不存在"),
        }
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 状态列派生与serde默认() {
        assert_eq!(rule_state(&rule("s", 8443, "d", 80, true, "")), RuleState::On);
        assert_eq!(rule_state(&rule("s", 8443, "d", 80, false, "")), RuleState::Off);
        assert_eq!(serde_json::to_string(&RuleState::On).unwrap(), "\"on\"");
        let r: ProxyRule = serde_json::from_str(
            r#"{"src_addr":"1.2.3.4","outer_port":8443,"domain":"nas","inner_port":80}"#,
        )
        .expect("缺省字段须可缺");
        assert!(r.enabled);
        assert_eq!(r.note, "");
    }

    #[test]
    fn 持久化_往返含转义与ipv6() {
        let path = selftest_path("rt");
        let mut px = Proxies::new_with_path(path.clone());
        px.rules = vec![
            rule("1.2.3.4", 8443, "nas.lan", 80, true, "首条"),
            rule(
                "[fe80::1]",
                8444,
                "8444",
                8080,
                false,
                "含\t制表\n换行与\\反斜",
            ),
        ];
        px.save_rules();
        let text = fs::read_to_string(&path).expect("已落盘");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("on\t8443\t1.2.3.4\tnas.lan\t80\t首条"));
        assert!(lines[1].starts_with("off\t8444\t[fe80::1]\t8444\t8080\t含\\t制表\\n换行与\\\\反斜"));
        assert_eq!(Proxies::load_rules(&path), px.rules, "往返须逐字段相等");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 损坏_坏行跳数保真不改写() {
        let path = selftest_path("corrupt");
        let raw = "on\t8443\t1.2.3.4\t8443\t80\tok\nmaybe\t8443\tx\ty\t80\t\non\t80x\ts\td\t80\t\non\t8443\tsrc\n";
        fs::write(&path, raw).expect("写入手 craft");
        assert_eq!(Proxies::load_rules(&path).len(), 1);
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "不得改写原文件");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 缺失文件_空载无恐慌() {
        assert!(Proxies::load_rules(&selftest_path("absent")).is_empty());
    }

    #[tokio::test]
    async fn 空表不落盘_事件缝失败不阻登记() {
        let path = selftest_path("nofile");
        let mut px = Proxies::new_with_path(path.clone());
        px.save_rules();
        assert!(!path.exists(), "空表不得建档");
        px.set_spawner(Box::new(|_| Err("缝测".to_string())));
        px.set_peer(Arc::new(RwLock::new(Vec::new())));
        assert!(
            px.add("1.2.3.4:80:8443").await.expect("spawner 失败仅告警").enabled,
            "登记不落事件缝错误之后"
        );
        assert_eq!(px.view().len(), 1);
        fs::remove_file(&path).ok();
    }

    /// 真实面产物：默认位置 proxy.json 两规则（一启一停、一 IPv6）落盘回读。
    #[test]
    fn 真实路径_两规则往返产物() {
        let path = prelude::project_dir().join("proxy.json");
        let prev = fs::read(&path).ok();
        let mut px = Proxies::new_with_path(path.clone());
        px.rules = vec![
            rule("192.168.1.9", 8443, "nas.lan", 80, true, "真机产物"),
            rule("[fe80::1]", 8444, "8444", 8080, false, ""),
        ];
        px.save_rules();
        let bytes = fs::read(&path).expect("产物存在");
        eprintln!("--- proxy.json bytes ---\n{}\n---", String::from_utf8_lossy(&bytes));
        assert_eq!(Proxies::load_rules(&path), px.rules, "真实路径往返");
        // 产物留存供 cat 取证（账本注记清理）；仅当测试前已有文件时还原原状。
        if let Some(b) = prev {
            fs::write(&path, b).ok();
        }
    }
}
