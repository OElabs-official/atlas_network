//! HTTP 反代运行时：规则注册表 + proxy.json 持久化 + 生命周期事件缝（T1 骨架）。
//!
//! 镜像 `port_forwards` 模式（计划 `.omo/plans/http-proxy.md` T1 + IS-4 同构条款；
//! 语义即法律）：
//! - proxy.json 与 port.json **同构**：`{"next_id":N,"rules":[{"id":N,"spec":"<原始 DSL>",
//!   "enabled":bool,"note":"str"}]}`（FileDoc；条目 = FileRule 蓝本形 + enabled/note 扩展）；
//!   spec 原文即真相，派生字段每次由 [`spec::expand`] 重展开。
//! - `add`：[`spec::expand`] 错误原样透传 → <1024 守卫（shim 内，IS-9）→
//!   1026 保留 → 自表占用 → **对端占用**（`peer` 快照槽，N2：跨表核对由 T4 在
//!   API 层互注快照，本模块绝不同持两锁；调用方传快照，N1 锁纪律）→ 分配
//!   `id = next_id`、`next_id += 1`（单调，不回收）→ 登记、落盘、发 [`ProxyEvent::Start`]。
//! - `remove`：按 id 摘除 → 发 [`ProxyEvent::Stop`]（仅曾发 Start 者）→ 落盘。
//! - `restore`：现场重读文件逐条 `add_with_id` 保号重放、重复 id 保首、
//!   spec 解析失败/1026 保留也登记（不发 Start，逐条 `恢复失败:` 返回）、
//!   **永不回写文件**；`next_id = max(文件 next_id, 最大 id + 1, 1)`。
//! - `save`：紧凑 serde_json → `{path}.tmp` → `rename` 原子落盘（强制）；
//!   **空规则表仍写 `{"next_id":N,"rules":[]}`**（逐字节镜像 port_forwards 写径：
//!   无条件写、不删档——现网 `port.json = {"next_id":19,"rules":[]}` 即此行为实证）。
//! - 整档损坏 → warn + 空表 + 原文件字节保真（JSON all-or-nothing，蓝本同构）；
//!   note 的 `\t`/`\n`/`\` 由 serde_json 转义保真（蓝本 choice 即 JSON 转义）。
//! - spawner 为 T2 实装、T4 换线的事件缝（M1）：T1 仅钉事件/状态形并单测。

pub mod spec;
pub mod domain;
pub mod proxy;
pub mod tls;

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::prelude;

/// proxy.json 文件形态（与 port.json 同构 + enabled/note 扩展）：
/// `{"next_id":N,"rules":[{"id":N,"spec":"<原始 DSL>","enabled":b,"note":"s"}]}`。
#[derive(Serialize, Deserialize)]
struct FileRule {
    id: u32,
    spec: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    note: String,
}

#[derive(Serialize, Deserialize)]
struct FileDoc {
    next_id: u32,
    rules: Vec<FileRule>,
}

/// 规则启停状态（视图/M1 状态形；文件形态为 FileRule.enabled）。
/// port_forwards 的按端口 ok/error 在 T2 起由 spawner 回报接管；T1 规则级仅 on/off。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleState {
    #[serde(rename = "on")]
    On,
    #[serde(rename = "off")]
    Off,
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

/// 一条登记的反代规则：`id`+`spec` 为文件真相，其余字段为 `spec::expand`
/// 派生（restore 解析失败时为占位 0/空，outer_port==0 即“未监听”标记）。
/// 无域名段时 domain 以监听端口字符串占位（T3 域名面接管）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProxyRule {
    pub id: u32,
    #[serde(default)]
    pub spec: String,
    #[serde(default)]
    pub src_addr: String,
    #[serde(default)]
    pub outer_port: u16,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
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
    next_id: u32,
    rules: Vec<ProxyRule>,
    spawner: Spawner,
    peer: Arc<RwLock<Vec<u16>>>,
}

/// 1026 保留守卫的统一错误文案（逐字镜像 port_forwards 先例）。
fn reserved_msg() -> String {
    format!("端口 {} 为本服务保留", prelude::PORT)
}

/// Start 事件是否应发（坏条目 outer 0 与 1026 保留口均不持监听）。
fn startable(outer: u16) -> bool {
    outer != 0 && outer != prelude::PORT
}

impl Proxies {
    /// 空注册表（注入路径）；事件缝为无操作、对端快照为空。
    pub fn new_with_path(path: PathBuf) -> Self {
        Self {
            path,
            next_id: 1,
            rules: Vec::new(),
            spawner: Box::new(|_| Ok(())),
            peer: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// 带缝构造：T2/T4 以真实 spawner 与对端（Forwards 占用）快照槽接线。
    pub fn with_seams(path: PathBuf, spawner: Spawner, peer: Arc<RwLock<Vec<u16>>>) -> Self {
        Self {
            path,
            next_id: 1,
            rules: Vec::new(),
            spawner,
            peer,
        }
    }

    /// 换装真实事件缝（T2 实装位）。
    pub fn set_spawner(&mut self, spawner: Spawner) {
        self.spawner = spawner;
    }

    /// 对端占用快照槽句柄（T4 handler 变更后刷新用）。
    pub fn peer_slot(&self) -> Arc<RwLock<Vec<u16>>> {
        Arc::clone(&self.peer)
    }

    /// 换装对端占用快照槽（T4 API 层互注位；双向跨表核对由调用方组织）。
    pub fn set_peer(&mut self, peer: Arc<RwLock<Vec<u16>>>) {
        self.peer = peer;
    }

    /// 从指定路径读 proxy.json（同构 port_forwards::load_from）：缺失/整档损坏 →
    /// warn + 空表，绝不改写原文件；`next_id = max(文件 next_id, 最大 id + 1)`；
    /// 重复 id 保首个并 warn。规则本体由 [`Proxies::restore`] 现场重读重放。
    pub fn load_from(path: PathBuf) -> Self {
        let mut px = Self::new_with_path(path.clone());
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                log::warn!("代理配置 {} 不存在，以空表启动", path.display());
                return px;
            }
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return px;
            }
        };
        let doc: FileDoc = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return px;
            }
        };
        let mut max_id: u32 = 0;
        let mut seen: Vec<u32> = Vec::new();
        for r in &doc.rules {
            if seen.contains(&r.id) {
                log::warn!("代理配置重复 id {}，保留首个、跳过后续", r.id);
                continue;
            }
            seen.push(r.id);
            if r.id > max_id {
                max_id = r.id;
            }
        }
        px.next_id = doc.next_id.max(max_id.saturating_add(1)).max(1);
        px
    }

    /// 默认位置加载：`load_from(project_dir()/proxy.json)`。
    pub fn load_default() -> Self {
        Self::load_from(prelude::project_dir().join("proxy.json"))
    }

    /// 逐条 `add_with_id` 保号重放文件规则（文件序）；返回逐条 `恢复失败: ...`；
    /// **永不回写文件**。文件即真相：坏条目也登记（不发 Start）。
    pub async fn restore(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        let doc: FileDoc = match fs::read_to_string(&self.path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
        {
            Some(d) => d,
            None => return errors,
        };
        let mut seen: Vec<u32> = Vec::new();
        for entry in doc.rules {
            if seen.contains(&entry.id) {
                continue;
            }
            seen.push(entry.id);
            self.add_with_id(entry, &mut errors);
        }
        errors
    }

    /// 新增规则：`spec::expand`（含 <1024 中文拒绝）→ 1026 保留 → 自表占用 →
    /// 对端占用（N1：取快照即释锁，绝不同时持两锁）→ 分配 id、落盘、发 Start。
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
        let id = self.next_id;
        self.next_id = id + 1;
        let rule = ProxyRule {
            id,
            spec: rule.to_string(),
            src_addr: src_addr.clone(),
            outer_port,
            domain,
            inner_port,
            enabled: true,
            note: String::new(),
        };
        self.rules.push(rule.clone());
        self.save();
        let event = ProxyEvent::Start {
            outer: outer_port,
            backend: format!("{src_addr}:{inner_port}"),
        };
        if let Err(e) = (self.spawner)(&event) {
            log::warn!("监听启动失败: {e}");
        }
        Ok(rule)
    }

    /// 删除规则（按 id）：摘除、对曾发 Start 者发 Stop、落盘，返回被删快照
    /// （序镜像 port_forwards：先摘除再发信号）。
    pub async fn remove(&mut self, id: u32) -> Result<ProxyRule, String> {
        let Some(idx) = self.rules.iter().position(|r| r.id == id) else {
            return Err("规则不存在".to_string());
        };
        let rule = self.rules.remove(idx);
        if startable(rule.outer_port)
            && rule.enabled
            && let Err(e) = (self.spawner)(&ProxyEvent::Stop {
                outer: rule.outer_port,
            })
        {
            log::warn!("监听停止失败: {e}");
        }
        self.save();
        Ok(rule)
    }

    /// 当前登记快照（登记序，含 id+spec）。
    pub fn view(&self) -> Vec<ProxyRule> {
        self.rules.clone()
    }

    /// 跨注册表占用投影：已登记且应持监听（排除坏条目 0 与保留口）的全部
    /// `outer_port`（登记序）。
    pub fn occupied_ports(&self) -> Vec<u16> {
        self.rules
            .iter()
            .map(|r| r.outer_port)
            .filter(|p| startable(*p))
            .collect()
    }

    /// restore 专用保号登记（镜像蓝本：不落盘、跳过占用冲突，仅拒重复 id；
    /// 解析失败/保留口也登记但不发 Start，逐条 `恢复失败:` 计入 errors）。
    fn add_with_id(&mut self, entry: FileRule, errors: &mut Vec<String>) {
        if entry.id >= self.next_id {
            self.next_id = entry.id + 1;
        }
        if self.rules.iter().any(|r| r.id == entry.id) {
            errors.push(format!(
                "恢复失败: 规则 id {} 重复，保留首个、跳过后续",
                entry.id
            ));
            return;
        }
        let rule = match spec::expand(&entry.spec) {
            Ok((src_addr, inner_port, domain, outer_port)) => ProxyRule {
                id: entry.id,
                spec: entry.spec,
                src_addr,
                outer_port,
                domain,
                inner_port,
                enabled: entry.enabled,
                note: entry.note,
            },
            Err(reason) => {
                let rule = ProxyRule {
                    id: entry.id,
                    spec: entry.spec,
                    src_addr: String::new(),
                    outer_port: 0,
                    domain: String::new(),
                    inner_port: 0,
                    enabled: entry.enabled,
                    note: entry.note,
                };
                errors.push(format!(
                    "恢复失败: 规则 {}（{}）解析: {}",
                    rule.id, rule.spec, reason
                ));
                rule
            }
        };
        self.rules.push(rule.clone());
        if rule.outer_port == prelude::PORT {
            errors.push(format!(
                "恢复失败: 规则 {}（{}）{}",
                rule.id,
                rule.spec,
                reserved_msg()
            ));
        } else if startable(rule.outer_port) && rule.enabled {
            let event = ProxyEvent::Start {
                outer: rule.outer_port,
                backend: format!("{}:{}", rule.src_addr, rule.inner_port),
            };
            if let Err(e) = (self.spawner)(&event) {
                errors.push(format!(
                    "恢复失败: 规则 {}（{}）监听 {} → {}",
                    rule.id, rule.spec, rule.outer_port, e
                ));
            }
        }
    }

    /// 原子落盘：紧凑 serde_json → `{path}.tmp` → `rename`（逐字节镜像蓝本：
    /// 无条件写；空规则表仍写 `{"next_id":N,"rules":[]}`，不删档）。
    /// 失败仅告警（内存登记不回滚）。
    fn save(&self) {
        let doc = FileDoc {
            next_id: self.next_id,
            rules: self
                .rules
                .iter()
                .map(|r| FileRule {
                    id: r.id,
                    spec: r.spec.clone(),
                    enabled: r.enabled,
                    note: r.note.clone(),
                })
                .collect(),
        };
        let json = match serde_json::to_string(&doc) {
            Ok(j) => j,
            Err(e) => {
                log::warn!("代理配置序列化失败: {e}");
                return;
            }
        };
        let tmp = PathBuf::from(format!("{}.tmp", self.path.display()));
        if let Err(e) = fs::write(&tmp, json).and_then(|_| fs::rename(&tmp, &self.path)) {
            log::warn!("代理配置落盘失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn selftest_path(tag: &str) -> PathBuf {
        prelude::project_dir().join(format!("http_proxy_selftest_{tag}.json"))
    }

    /// 文件真相驱动 fixture：派生字段由 spec 重展开（单一真相源）。
    fn rule(id: u32, spec_s: &str, on: bool, note: &str) -> ProxyRule {
        let (src_addr, inner_port, domain, outer_port) =
            spec::expand(spec_s).expect("fixture spec");
        ProxyRule {
            id,
            spec: spec_s.to_string(),
            src_addr,
            outer_port,
            domain,
            inner_port,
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
    async fn 登记_事件占用与FileDoc落盘字节() {
        let path = selftest_path("reg");
        let (sink, spawner) = recorder();
        let mut px = Proxies::with_seams(path.clone(), spawner, Arc::new(RwLock::new(Vec::new())));
        let r = px.add("1.2.3.4:80:8443").await.expect("add ok");
        assert_eq!(r, rule(1, "1.2.3.4:80:8443", true, ""));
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
            r#"{"next_id":2,"rules":[{"id":1,"spec":"1.2.3.4:80:8443","enabled":true,"note":""}]}"#
        );
        px.remove(1).await.expect("remove ok");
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
        assert_eq!(
            fs::read_to_string(&path).expect("末条移除仍落盘（镜像 port.json）"),
            r#"{"next_id":2,"rules":[]}"#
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
            Ok(r) => panic!("不存在 id 被移除: {r:?}"),
            Err(e) => assert_eq!(e, "规则不存在"),
        }
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 状态形与FileDoc缺省() {
        assert_eq!(rule_state(&rule(1, "1.2.3.4:80:8443", true, "")), RuleState::On);
        assert_eq!(rule_state(&rule(1, "1.2.3.4:80:8443", false, "")), RuleState::Off);
        assert_eq!(serde_json::to_string(&RuleState::On).unwrap(), "\"on\"");
        let e: FileRule =
            serde_json::from_str(r#"{"id":1,"spec":"1.2.3.4:80:8443"}"#).expect("缺省字段须可缺");
        assert!(e.enabled);
        assert_eq!(e.note, "");
        assert!(
            serde_json::from_str::<FileDoc>(r#"{"rules":[]}"#).is_err(),
            "next_id 缺失整档拒（蓝本 all-or-nothing）"
        );
    }

    #[tokio::test]
    async fn 持久化_往返含禁用转义与不回写() {
        let path = selftest_path("rt");
        let mut px = Proxies::new_with_path(path.clone());
        px.next_id = 3;
        px.rules = vec![
            rule(1, "1.2.3.4:80:8443", true, "含\t制表\n换行与\\反斜"),
            rule(2, "[fe80::1]:8080:8444", false, ""),
        ];
        px.save();
        let raw = fs::read_to_string(&path).expect("已落盘");
        assert!(raw.starts_with(r#"{"next_id":3,"rules":[{"id":1,"spec":"1.2.3.4:80:8443""#));
        assert!(raw.contains(r#""enabled":false"#), "禁用态入文件");
        assert!(raw.contains(r"含\t制表\n换行与\\反斜"), "JSON 转义保真");
        let mut px2 = Proxies::load_from(path.clone());
        assert!(px2.restore().await.is_empty(), "重放零错误");
        assert_eq!(px2.view(), px.rules, "重放须逐字段还原（含 id/spec）");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "restore 永不回写");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 损坏_整档保真不改写() {
        let path = selftest_path("corrupt");
        let bytes: &[u8] = b"{ not-json \x00\xff\xfe";
        fs::write(&path, bytes).expect("写入手 craft");
        let px = Proxies::load_from(path.clone());
        assert!(px.view().is_empty(), "整档损坏须空表启动");
        assert_eq!(fs::read(&path).unwrap().as_slice(), bytes, "不得改写原文件");
        let raw_shape = r#"{"rules":[]}"#;
        fs::write(&path, raw_shape).expect("写入缺 next_id 档");
        assert!(Proxies::load_from(path.clone()).view().is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), raw_shape);
        fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn 重复id保首并告警() {
        let path = selftest_path("dup");
        let raw = r#"{"next_id":3,"rules":[{"id":1,"spec":"1.2.3.4:80:8443","enabled":true,"note":""},{"id":1,"spec":"1.2.3.4:80:9443","enabled":true,"note":""}]}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let mut px = Proxies::load_from(path.clone());
        let errs = px.restore().await;
        assert!(errs.is_empty(), "重复 id 由 seen 跳过，不生错误条目: {errs:?}");
        let v = px.view();
        assert_eq!(v.len(), 1, "重复 id 保首个");
        assert_eq!(v[0], rule(1, "1.2.3.4:80:8443", true, ""));
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "不得改写原文件");
        let rt = px.add("1.2.3.4:80:9443").await.expect("next add");
        assert_eq!(rt.id, 3, "next_id = max(3, 1+1) = 3");
        fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn next_id单调_末条移除不回收() {
        let path = selftest_path("mono");
        let mut px = Proxies::new_with_path(path.clone());
        let a = px.add("1.2.3.4:80:8443").await.expect("a");
        let b = px.add("1.2.3.4:80:9443").await.expect("b");
        assert_eq!((a.id, b.id), (1, 2));
        px.remove(b.id).await.expect("remove b");
        let c = px.add("1.2.3.4:80:9443").await.expect("c 重加同 spec");
        assert_eq!(c.id, 3, "id 单调不回收（T4 重启 id 不变的前提）");
        assert!(fs::read_to_string(&path).unwrap().contains(r#""next_id":4"#));
        fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn 恢复_保号坏条目与保留口不回写() {
        let path = selftest_path("restore");
        let raw = r#"{"next_id":5,"rules":[{"id":3,"spec":"hello:80:8443","enabled":true,"note":""},{"id":4,"spec":"1.2.3.4:80:1026","enabled":true,"note":""},{"id":2,"spec":"1.2.3.4:80:8443","enabled":false,"note":"停"}]}"#;
        fs::write(&path, raw).expect("写入手 craft");
        let mut px = Proxies::load_from(path.clone());
        let errs = px.restore().await;
        assert_eq!(errs.len(), 2, "解析失败+保留口逐条计错: {errs:?}");
        assert!(errs[0].starts_with("恢复失败: 规则 3（hello:80:8443）解析: "));
        assert!(errs[1].contains("端口 1026 为本服务保留"));
        let v = px.view();
        assert_eq!(
            v.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![3, 4, 2],
            "文件序登记"
        );
        assert_eq!(v[0].outer_port, 0, "坏条目登记为未监听占位");
        assert_eq!(v[2], rule(2, "1.2.3.4:80:8443", false, "停"), "禁用态保号还原");
        assert_eq!(px.occupied_ports(), vec![8443], "占位 0 与保留口不入投影");
        assert_eq!(fs::read_to_string(&path).unwrap(), raw, "restore 永不回写");
        let a = px.add("1.2.3.4:80:18443").await.expect("next add");
        assert_eq!(a.id, 5, "next_id = max(5, 4+1) = 5");
        fs::remove_file(&path).ok();
    }

    #[test]
    fn 缺失文件_空载无恐慌() {
        assert!(Proxies::load_from(selftest_path("absent")).view().is_empty());
    }

    #[tokio::test]
    async fn 空表仍落盘_事件缝失败不阻登记() {
        let path = selftest_path("nofile");
        let mut px = Proxies::new_with_path(path.clone());
        px.save();
        assert_eq!(
            fs::read_to_string(&path).expect("空表仍落盘（镜像蓝本）"),
            r#"{"next_id":1,"rules":[]}"#,
            "无条件写、不删档"
        );
        px.set_spawner(Box::new(|_| Err("缝测".to_string())));
        px.set_peer(Arc::new(RwLock::new(Vec::new())));
        let a = px.add("1.2.3.4:80:8443").await.expect("spawner 失败仅告警");
        assert!(a.enabled);
        assert_eq!(px.view().len(), 1);
        px.remove(a.id).await.expect("remove ok");
        fs::remove_file(&path).ok();
    }

    /// 真实面产物：默认位置 proxy.json 两规则（一启一停、一 IPv6）落盘回读。
    #[tokio::test]
    async fn 真实路径_两规则往返产物() {
        let path = prelude::project_dir().join("proxy.json");
        let prev = fs::read(&path).ok();
        let mut px = Proxies::new_with_path(path.clone());
        px.next_id = 3;
        px.rules = vec![
            rule(1, "192.168.1.9:80:8443", true, "真机产物"),
            rule(2, "[fe80::1]:8080:8444", false, ""),
        ];
        px.save();
        let bytes = fs::read(&path).expect("产物存在");
        eprintln!(
            "--- proxy.json bytes ---\n{}\n---",
            String::from_utf8_lossy(&bytes)
        );
        let mut px2 = Proxies::load_from(path.clone());
        let errs = px2.restore().await;
        assert!(errs.is_empty(), "产物重放零错误: {errs:?}");
        assert_eq!(px2.view(), px.rules, "真实路径往返");
        assert_eq!(fs::read(&path).unwrap(), bytes, "restore 永不回写（真实面）");
        // 产物留存供 cat 取证（账本注记清理）；仅当测试前已有文件时还原原状。
        if let Some(b) = prev {
            fs::write(&path, b).ok();
        }
    }
}
