//! HTTP 反代运行时：规则注册表 + 生命周期事件缝（net.json 单锁架构，Wave 3 改锚）。
//!
//! 镜像 `port_forwards` 模式（计划 `.omo/plans/net-conf-merge.md` Todo 3；语义即法律）：
//! - 规则真相在 net.json 统一记录（net_store::Store 单一写者）；本注册表是运行期
//!   投影，**不再自行落盘**——增删经 `Net::apply_*` 编排，落盘由 Store 承接。
//!   FileRule 保留为瞬入参形（NetRecord → FileRule 的边界转换载体，序列化职责已消失）。
//! - 装载面（D9 切片重放，「现场重读」契约下线）：[`Proxies::load_from_slice`] 吃
//!   net.json 反代切片登记（重复 id 保首并 warn、spec 解析失败登记未监听占位并计
//!   `恢复失败:` 错误、auth 枚举原样直传（bool 映射单点在 proxy.rs into_spawner），
//!   [`Proxies::attach`] 逐条发 [`ProxyEvent::Start`]（坏条目占位 0 与基础服务保留口
//!   不发；disabled 不发）、返回逐条 `恢复失败: ...`；两者均零写盘。
//! - 新增路径 [`Proxies::add_gated`]（仅经 `Net::apply_add`）：[`spec::expand`] 错误
//!   原样透传（含 <1024 中文拒绝，IS-9）→ **跨表占用**（转端口投影入参，同锁直读，
//!   原 peer 快照槽废除）→ 基础服务端口保留（含 --http/--https 覆盖后）→ 自表占用
//!   → 登记 + 发 Start。id 唯一来源 = `store.alloc_id()`（D1）。
//! - [`Proxies::remove`]（经 `Net::apply_remove`）：按 id 摘除 → 发
//!   [`ProxyEvent::Stop`]（仅曾发 Start 者）。
//! - 规则级认证门（调研 §5-R2）：net.json 记录 auth 枚举随 [`ProxyEvent::Start`]
//!   全程承载，**唯一 bool↔Auth 映射点在 proxy.rs `into_spawner`（Portal→true）**
//!   （D13：`start_rule/start_rule_with/Backend.auth` 保持 bool，注入式门测试零改写；
//!   语义见 proxy.rs `rule_gate`）。注册表按传入枚举登记（不门控=none；
//!   新增缺省 portal 钉在 API 层 `/proxy/add`，行为变更见 `_docs/261122_net_conf_merge.md`）。
//! - 治理原语 [`Proxies::set_governance`]（Todo 6 编排消费）：锁内改在记忆记录
//!   （enabled/auth）并回返应做的挂接动作 [`GovChange`]；**注册表内不落盘、不碰
//!   spawner**（优雅停/重挂由 API 编排层锁外执行，重挂经 [`Proxies::reattach`]）。
//! - spawner 为事件缝（M1）：`Err(中文)` 仅告警不阻登记（降级语义由失败缝承载）。

pub mod spec;
pub mod domain;
pub mod proxy;
pub mod tls;

use serde::{Deserialize, Serialize};

use crate::net_store::{Auth, NetRecord};
use crate::prelude;

/// 瞬入参形（旧格式 proxy.json 记录形；与旧格式 port.json 同构 + enabled/note/auth 扩展）：
/// net.json 切片 → FileRule → 登记规则的转换载体，类型续存、序列化职责已消失。
#[derive(Serialize, Deserialize)]
struct FileRule {
    id: u32,
    spec: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    note: String,
    /// 规则级认证门（net.json 外层 auth 枚举直传）：Portal = 该对外端口的全部
    /// 流量先过认证门（浏览器未认证 HTML GET → 303 本地 /login；API/ws → 401 JSON）、
    /// None = 纯透传。bool 化只发生在 proxy.rs into_spawner（D13）。
    /// `#[serde(default)]` 保留：瞬入参缺键必须可缺（缺省 None = 零回归默认）。
    #[serde(default)]
    auth: Auth,
}

/// 规则启停状态（视图/M1 状态形；文件真相为记录外层 enabled）。
/// port_forwards 的按端口 ok/error 在 T2 起由 spawner 回报接管；规则级仅 on/off。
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
/// 派生（装载解析失败时为占位 0/空，outer_port==0 即“未监听”标记）。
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
    /// 规则级认证门（net.json 外层 auth 枚举，瞬入参原样还原）：Portal → 该监听
    /// 全部流量在 proxy.rs `rule_gate` 处先过认证门；None = 纯透传（现网零回归）。
    /// 视图回显经 `as_str` 出 "none"/"portal" 字符串。
    #[serde(default)]
    pub auth: Auth,
}

/// 生命周期事件（M1 缝形）：T2 起由 spawner 执行真实 TLS 监听启停。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyEvent {
    /// 在 `outer` 起 HTTPS 监听，明文回源 `backend`（`src:inner` 形态）；
    /// `auth` = 规则级认证门枚举（全程枚举承载，唯一 bool 化点在 proxy.rs
    /// `into_spawner`：Portal→true 后交 `start_rule`，该监听流量先过 `rule_gate`）。
    Start {
        outer: u16,
        backend: String,
        auth: Auth,
    },
    /// 释放 `outer` 监听。
    Stop { outer: u16 },
}

/// 事件投递缝：返回 `Err(中文)` 仅告警不回滚登记（镜像落盘失败语义）。
pub type Spawner = Box<dyn Fn(&ProxyEvent) -> Result<(), String> + Send + Sync>;

/// [`Proxies::set_governance`] 回返给编排方（Todo 6 `Net::apply_toggle`/
/// `apply_set_auth`）的挂接动作：注册表只改在记忆记录，实际 spawner 时序
/// （graceful stop 为 async、必须锁外）由编排层执行——
/// - [`GovChange::Reattach`]：先 `spawner.stop(outer).await` + 让位确认，再
///   [`Proxies::reattach`]（Start 携带新 auth）；
/// - [`GovChange::Detach`]：`spawner.stop(outer).await`（记录留在注册表继续占口）；
/// - [`GovChange::Attach`]：直接 [`Proxies::reattach`]（此前未挂接，无需停）；
/// - [`GovChange::NoChange`]：无任何挂接面动作（冷态/无操作）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GovChange {
    /// 变更前已挂接、变更后仍应挂接，且 auth 变了：优雅停 → 重挂。
    Reattach { outer: u16 },
    /// 变更前已挂接、变更后不应挂接（enabled true→false）：优雅停。
    Detach { outer: u16 },
    /// 变更前未挂接、变更后应挂接（enabled false→true）：直接挂接。
    Attach { outer: u16 },
    /// 挂接面无动作（含冷态规则的 auth 变更——下次挂接自然携带新值）。
    NoChange,
}

/// 反代规则注册表：登记规则 + 事件缝（落盘与对端占用核对已归 net_store::Net 同锁编排）。
pub struct Proxies {
    rules: Vec<ProxyRule>,
    spawner: Spawner,
}

/// Start 事件是否应发（坏条目 outer 0 与基础服务保留口均不持监听；
/// 保留口集合 = `prelude::is_reserved`，含 --http/--https 覆盖后）。
fn startable(outer: u16) -> bool {
    outer != 0 && !prelude::is_reserved(outer)
}

impl Proxies {
    /// 空注册表（装配/测试用）；事件缝为无操作。装载走 [`Proxies::load_from_slice`]。
    pub fn new() -> Self {
        Self { rules: Vec::new(), spawner: Box::new(|_| Ok(())) }
    }

    /// 带缝构造（T2/T4 以真实 spawner 接线）。
    pub fn with_spawner(spawner: Spawner) -> Self {
        Self { rules: Vec::new(), spawner }
    }

    /// 换装真实事件缝（T2 实装位）。
    pub fn set_spawner(&mut self, spawner: Spawner) {
        self.spawner = spawner;
    }

    /// net.json 反代切片登记（保文件序、保号、零写盘、不发事件）：
    /// 重复 id 保留首个并 warn；spec 身体缺失 warn+跳过；DSL 解析失败登记
    /// 未监听占位（outer 0）并计入返回错误（`恢复失败: 规则 N（spec）解析: ...`）。
    /// auth 枚举原样直传（记录 → 登记规则 → Start 事件全程同形，D13）。
    pub fn load_from_slice(records: &[NetRecord]) -> (Self, Vec<String>) {
        let mut px = Self::new();
        let mut errors = Vec::new();
        let mut seen: Vec<u32> = Vec::new();
        for rec in records {
            if seen.contains(&rec.id) {
                log::warn!("代理配置重复 id {}，保留首个、跳过后续", rec.id);
                continue;
            }
            seen.push(rec.id);
            let Some(entry) = file_rule_of(rec) else {
                log::warn!("代理配置记录 {} 缺 spec 身体，跳过", rec.id);
                continue;
            };
            px.register(entry, &mut errors);
        }
        (px, errors)
    }

    /// 已登记规则的挂接重放（原 restore 的 Start 半区，无文件现场重读）：
    /// 逐条（登记序）——保留口登记但计 `恢复失败` 不发事件；可启动且 enabled
    /// 者发 Start，缝错误计 `恢复失败`。零写盘。
    pub fn attach(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        for rule in &self.rules {
            if prelude::is_reserved(rule.outer_port) {
                errors.push(format!(
                    "恢复失败: 规则 {}（{}）{}",
                    rule.id,
                    rule.spec,
                    prelude::reserved_msg(rule.outer_port)
                ));
            } else if startable(rule.outer_port) && rule.enabled {
                let event = ProxyEvent::Start {
                    outer: rule.outer_port,
                    backend: format!("{}:{}", rule.src_addr, rule.inner_port),
                    auth: rule.auth,
                };
                if let Err(e) = (self.spawner)(&event) {
                    errors.push(format!(
                        "恢复失败: 规则 {}（{}）监听 {} → {}",
                        rule.id, rule.spec, rule.outer_port, e
                    ));
                }
            }
        }
        errors
    }

    /// 新增规则（仅经 `Net::apply_add`；id 由 Store 签发）：expand（含 <1024 中文
    /// 拒绝）→ 跨表占用（`fw_taken` = 转端口投影，同锁直读，原「已被端口转发占用」
    /// 文案保留）→ 基础口保留 → 自表占用 → 登记 + 发 Start（disabled 形运行期
    /// 不产生；本波新增恒 enabled，note/auth 由记录承载、缺省 portal 语义属 Todo 6）。
    /// auth/note 为治理字段直传（落盘由 Store 承接，注册表不写盘）。
    pub(crate) fn add_gated(
        &mut self,
        id: u32,
        rule: &str,
        auth: Auth,
        note: String,
        fw_taken: &[u16],
    ) -> Result<ProxyRule, String> {
        let (src_addr, inner_port, domain, outer_port) = spec::expand(rule)?;
        if fw_taken.contains(&outer_port) {
            return Err(format!("监听端口 {outer_port} 已被端口转发占用"));
        }
        if prelude::is_reserved(outer_port) {
            return Err(prelude::reserved_msg(outer_port));
        }
        if self.rules.iter().any(|r| r.outer_port == outer_port) {
            return Err(format!("监听端口 {outer_port} 已被占用"));
        }
        let registered = ProxyRule {
            id,
            spec: rule.to_string(),
            src_addr: src_addr.clone(),
            outer_port,
            domain,
            inner_port,
            enabled: true,
            note,
            auth,
        };
        self.rules.push(registered.clone());
        let event = ProxyEvent::Start {
            outer: outer_port,
            backend: format!("{src_addr}:{inner_port}"),
            auth,
        };
        if let Err(e) = (self.spawner)(&event) {
            log::warn!("监听启动失败: {e}");
        }
        Ok(registered)
    }

    /// 治理变更（enabled/auth 任选其一或同时；仅由 Todo 6 的 `Net::apply_toggle`/
    /// `apply_set_auth` 在 Net 锁内调用）：**只改在记忆记录，零落盘、零 spawner
    /// 触点**（落盘由 Store、优雅停/重挂由 API 编排层在锁外承接）。返回编排方
    /// 应做的挂接动作 [`GovChange`]：以「本次变更前是否已挂接（enabled 且
    /// startable）/ 变更后是否应挂接」判定——坏条目占位（outer 0）与保留口
    /// 恒视为未挂接（attach 对它们本就不发 Start，冷态改 auth 回 NoChange，
    /// 待下次挂接自然携带新值）。id 不存在 → 中文 `规则不存在`（同 remove 文案）。
    pub(crate) fn set_governance(
        &mut self,
        id: u32,
        enabled: Option<bool>,
        auth: Option<Auth>,
    ) -> Result<GovChange, String> {
        let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) else {
            return Err("规则不存在".to_string());
        };
        let outer = rule.outer_port;
        // 「已挂接」判定不查 spawner：Start 的发出条件即 enabled ∧ startable（attach/add 两路径同式）。
        let was_attached = rule.enabled && startable(outer);
        let old_auth = rule.auth;
        if let Some(e) = enabled {
            rule.enabled = e;
        }
        if let Some(a) = auth {
            rule.auth = a;
        }
        let now_attach = rule.enabled && startable(outer);
        Ok(match (was_attached, now_attach, old_auth != rule.auth) {
            (true, true, true) => GovChange::Reattach { outer },
            (true, false, _) => GovChange::Detach { outer },
            (false, true, _) => GovChange::Attach { outer },
            // 已挂接且 auth 未动（enabled 恒 true→true）/ 冷态改动：无挂接面动作。
            _ => GovChange::NoChange,
        })
    }

    /// 单规则重发 Start（`GovChange::Attach`/`Reattach` 的重挂半区，Todo 6 编排：
    /// 锁外对 spawner 优雅停 + 让位确认后调用本函数）。挂接条件同 attach
    /// （enabled ∧ startable），但缝错误**原样上抛**（编排方据此退避重试/500，
    /// 不像 attach 只计 `恢复失败`）。未挂接原因回中文文案。
    pub(crate) fn reattach(&mut self, id: u32) -> Result<(), String> {
        let Some(rule) = self.rules.iter().find(|r| r.id == id) else {
            return Err("规则不存在".to_string());
        };
        if !rule.enabled {
            return Err("规则已停用".to_string());
        }
        if rule.outer_port == 0 {
            return Err("spec 解析失败，无可监听端口".to_string());
        }
        if prelude::is_reserved(rule.outer_port) {
            return Err(prelude::reserved_msg(rule.outer_port));
        }
        let event = ProxyEvent::Start {
            outer: rule.outer_port,
            backend: format!("{}:{}", rule.src_addr, rule.inner_port),
            auth: rule.auth,
        };
        (self.spawner)(&event)
    }

    /// 删除规则（按 id）：摘除、对曾发 Start 者发 Stop，返回被删快照
    /// （序镜像 port_forwards：先摘除再发信号；落盘归 Net）。
    pub(crate) fn remove(&mut self, id: u32) -> Result<ProxyRule, String> {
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
        Ok(rule)
    }

    /// 当前登记快照（登记序，含 id+spec）。
    pub fn view(&self) -> Vec<ProxyRule> {
        self.rules.clone()
    }

    /// 跨注册表占用投影：已登记且应持监听（排除坏条目 0 与保留口）的全部
    /// `outer_port`（登记序）。**不按 enabled 过滤（D10）**：停用规则继续占口，
    /// 对侧同口 add 必须被拒。
    pub fn occupied_ports(&self) -> Vec<u16> {
        self.rules
            .iter()
            .map(|r| r.outer_port)
            .filter(|p| startable(*p))
            .collect()
    }

    /// 装载期保号登记（免占用闸；解析失败登记未监听占位并计 `恢复失败:`）。
    fn register(&mut self, entry: FileRule, errors: &mut Vec<String>) {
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
                auth: entry.auth,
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
                    auth: entry.auth,
                };
                errors.push(format!(
                    "恢复失败: 规则 {}（{}）解析: {}",
                    rule.id, rule.spec, reason
                ));
                rule
            }
        };
        self.rules.push(rule);
    }
}

/// NetRecord → 瞬入参 FileRule（spec 身体 `{"spec":"<dsl>"}`，D12；auth 枚举直传，
/// 本边界零映射——全链唯一 bool 化点在 proxy.rs `into_spawner`，D13）。
fn file_rule_of(rec: &NetRecord) -> Option<FileRule> {
    let dsl = rec.spec.get("spec").and_then(serde_json::Value::as_str)?;
    Some(FileRule {
        id: rec.id,
        spec: dsl.to_string(),
        enabled: rec.enabled,
        note: rec.note.clone(),
        auth: rec.auth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_store::harness;
    use crate::net_store::{Auth, Kind, Net, NetRecord, Store};
    use serde_json::json;
    use std::path::PathBuf;

    /// 文件真相驱动 fixture：派生字段由 spec 重展开（单一真相源）；auth 缺省 none。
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
            auth: Auth::None,
        }
    }

    /// 反代记录蓝本（v1 外层治理字段显式；auth 枚举字符串）。
    fn px_record(id: u32, dsl: &str, enabled: bool, note: &str, auth: Auth) -> NetRecord {
        NetRecord { id, kind: Kind::Proxy, spec: json!({"spec": dsl}), enabled, note: note.to_string(), auth }
    }

    /// 手 craft v1 夹具档写入夹具路径，返回原始字节（供「零写盘」对照）。
    fn craft(path: &PathBuf, records: Vec<serde_json::Value>, next_id: u32) -> Vec<u8> {
        let doc = json!({"version": 1, "next_id": next_id, "rules": records});
        let raw = serde_json::to_vec(&doc).expect("组夹具档");
        std::fs::write(path, &raw).expect("写入手 craft");
        raw
    }

    async fn add_proxy(net: &mut Net, spec: &str) -> Result<u32, String> {
        net.apply_add(Kind::Proxy, spec.to_string(), String::new(), Auth::None).await
    }

    #[tokio::test]
    async fn 登记_事件占用与net记录落盘() {
        let path = harness::net_path("px_reg");
        harness::cleanup(&path);
        let (sink, spawner) = harness::recorder();
        let mut net = harness::net_with_px(&path, Proxies::with_spawner(spawner));
        let id = add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("add ok");
        assert_eq!(id, 1);
        let r = rule(1, "1.2.3.4:80:8443", true, "");
        assert_eq!(net.px.view(), vec![r.clone()]);
        assert_eq!(net.px.occupied_ports(), vec![8443]);
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![ProxyEvent::Start {
                outer: 8443,
                backend: "1.2.3.4:80".to_string(),
                auth: Auth::None,
            }]
        );
        let loaded = Store::load(&path);
        assert_eq!(loaded.records(), &[px_record(1, "1.2.3.4:80:8443", true, "", Auth::None)]);
        assert_eq!(loaded.next_id(), 2);
        net.apply_remove(Kind::Proxy, 1).expect("remove ok");
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "1.2.3.4:80".to_string(),
                    auth: Auth::None,
                },
                ProxyEvent::Stop { outer: 8443 },
            ]
        );
        let after = Store::load(&path);
        assert!(after.records().is_empty(), "末条移除记录即摘除");
        assert_eq!(after.next_id(), 2, "水位不回退");
        harness::cleanup(&path);
    }

    #[tokio::test]
    async fn 守卫_保留自表与对端占用逐字() {
        let path = harness::net_path("px_guard");
        harness::cleanup(&path);
        let mut net = harness::empty_net(&path);
        match add_proxy(&mut net, "1.2.3.4:80:1026").await {
            Ok(id) => panic!("1026 被意外接受: {id}"),
            Err(e) => assert_eq!(e, "端口 1026 为本服务保留"),
        }
        // https 基础口（运行时注册表值，默认 11026）同闸、文案逐字同式。
        let https = prelude::base_ports().https;
        match add_proxy(&mut net, &format!("1.2.3.4:80:{https}")).await {
            Ok(id) => panic!("https 基础口被意外接受: {id}"),
            Err(e) => assert_eq!(e, format!("端口 {https} 为本服务保留")),
        }
        add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("first add");
        match add_proxy(&mut net, "1.2.3.4:443:8443").await {
            Ok(id) => panic!("自表重复占用被接受: {id}"),
            Err(e) => assert_eq!(e, "监听端口 8443 已被占用"),
        }
        // 对端占用改由 apply_add 跨表直读：转发先真绑 9443（目标口从不监听即可）。
        let dead = harness::free_port().await;
        net.apply_add(
            Kind::Forward,
            format!("127.0.0.1,[9443] => localhost,[{dead}]"),
            String::new(),
            Auth::None,
        )
        .await
        .expect("forward 占 9443");
        match add_proxy(&mut net, "1.2.3.4:80:9443").await {
            Ok(id) => panic!("对端占用被接受: {id}"),
            Err(e) => assert_eq!(e, "监听端口 9443 已被端口转发占用"),
        }
        match net.apply_remove(Kind::Proxy, 7) {
            Ok(()) => panic!("不存在 id 被移除"),
            Err(e) => assert_eq!(e, "规则不存在"),
        }
        harness::cleanup(&path);
    }

    #[test]
    fn 状态形与瞬入参缺省() {
        assert_eq!(rule_state(&rule(1, "1.2.3.4:80:8443", true, "")), RuleState::On);
        assert_eq!(rule_state(&rule(1, "1.2.3.4:80:8443", false, "")), RuleState::Off);
        assert_eq!(serde_json::to_string(&RuleState::On).unwrap(), "\"on\"");
        let e: FileRule =
            serde_json::from_str(r#"{"id":1,"spec":"1.2.3.4:80:8443"}"#).expect("缺省字段须可缺");
        assert!(e.enabled);
        assert_eq!(e.note, "");
        assert_eq!(e.auth, Auth::None, "auth 缺省须为 none（零回归默认；serde default 枚举形）");
        // FileDoc 整档约束（next_id 必填）已上移 net_store::Store（其 手写_json_缺治理字段
        // 与 非法_json 两测吸收），此处只钉瞬入参形。
    }

    #[tokio::test]
    async fn 持久化_往返含禁用转义与零写盘() {
        let path = harness::net_path("px_rt");
        harness::cleanup(&path);
        let raw = craft(
            &path,
            vec![
                json!({"id":1,"kind":"proxy","spec":{"spec":"1.2.3.4:80:8443"},"enabled":true,"note":"含\t制表\n换行与\\反斜","auth":"none"}),
                json!({"id":2,"kind":"proxy","spec":{"spec":"[fe80::1]:8080:8444"},"enabled":false,"note":"","auth":"none"}),
            ],
            3,
        );
        let store = Store::load(&path);
        let (px, errs) = Proxies::load_from_slice(&store.split(Kind::Proxy));
        assert!(errs.is_empty(), "重放零错误: {errs:?}");
        assert_eq!(
            px.view(),
            vec![rule(1, "1.2.3.4:80:8443", true, "含\t制表\n换行与\\反斜"), rule(2, "[fe80::1]:8080:8444", false, "")],
            "登记须逐字段还原（含 id/spec/禁用态/JSON 转义）"
        );
        assert_eq!(std::fs::read(&path).unwrap(), raw, "装载零写盘");
        store.persist(&path).expect("persist");
        let once = std::fs::read(&path).unwrap();
        Store::load(&path).persist(&path).expect("二次 persist");
        assert_eq!(std::fs::read(&path).unwrap(), once, "落盘字段序字节稳定");
        harness::cleanup(&path);
    }

    /// 规则级 auth：net.json `"auth":"portal"` → 登记/事件枚举直传、缺键缺省
    /// none（零回归）、装载边界零映射（D13：bool 化只在 into_spawner）；
    /// persist 回写枚举字符串。
    #[tokio::test]
    async fn 持久化_auth枚举直传与缺省none() {
        let path = harness::net_path("px_authrule");
        harness::cleanup(&path);
        let (sink, spawner) = harness::recorder();
        craft(
            &path,
            vec![
                json!({"id":1,"kind":"proxy","spec":{"spec":"192.168.1.9:80:8443"},"enabled":true,"note":"门开","auth":"portal"}),
                json!({"id":2,"kind":"proxy","spec":{"spec":"[fe80::1]:8080:8444"},"enabled":true,"note":""}),
            ],
            3,
        );
        let store = Store::load(&path);
        let (mut px, errs) = Proxies::load_from_slice(&store.split(Kind::Proxy));
        assert!(errs.is_empty(), "重放零错误: {errs:?}");
        px.set_spawner(spawner);
        assert!(px.attach().is_empty(), "挂接零错误");
        let v = px.view();
        assert_eq!(v[0].auth, Auth::Portal, "auth:portal 须原样登记（无桥接改写）");
        assert_eq!(v[1].auth, Auth::None, "缺键缺省 none（旧文件零回归）");
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "192.168.1.9:80".to_string(),
                    auth: Auth::Portal,
                },
                ProxyEvent::Start {
                    outer: 8444,
                    backend: "[fe80::1]:8080".to_string(),
                    auth: Auth::None,
                },
            ],
            "Start 事件须承载 auth 枚举"
        );
        store.persist(&path).expect("回写");
        let saved = std::fs::read_to_string(&path).expect("已落盘");
        assert!(saved.contains(r#""auth": "portal""#), "portal 须入档: {saved}");
        assert!(saved.contains(r#""auth": "none""#), "none 显式入档: {saved}");
        let store2 = Store::load(&path);
        let (px2, errs2) = Proxies::load_from_slice(&store2.split(Kind::Proxy));
        assert!(errs2.is_empty(), "回读重放零错误");
        assert_eq!(px2.view(), px.view(), "auth 位逐字段往返等值");
        harness::cleanup(&path);
    }

    #[test]
    fn 损坏_整档保真不改写() {
        let path = harness::net_path("px_corrupt");
        let bytes: &[u8] = b"{ not-json \x00\xff\xfe";
        std::fs::write(&path, bytes).expect("写入手 craft");
        let store = Store::load(&path);
        let (px, errs) = Proxies::load_from_slice(&store.split(Kind::Proxy));
        assert!(errs.is_empty());
        assert!(px.view().is_empty(), "整档损坏须空表启动（fail-soft 归 Store）");
        assert_eq!(std::fs::read(&path).unwrap().as_slice(), bytes, "不得改写原文件");
        let raw_shape = r#"{"version":1,"rules":[]}"#;
        std::fs::write(&path, raw_shape).expect("写入缺 next_id 档");
        let store2 = Store::load(&path);
        assert!(store2.records().is_empty(), "next_id 缺失整档拒（all-or-nothing）");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw_shape);
        harness::cleanup(&path);
    }

    #[tokio::test]
    async fn 重复id保首并告警() {
        let path = harness::net_path("px_dup");
        harness::cleanup(&path);
        craft(
            &path,
            vec![
                json!({"id":1,"kind":"proxy","spec":{"spec":"1.2.3.4:80:8443"},"enabled":true,"note":"","auth":"none"}),
                json!({"id":1,"kind":"proxy","spec":{"spec":"1.2.3.4:80:9443"},"enabled":true,"note":"","auth":"none"}),
            ],
            3,
        );
        let (mut net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "重复 id 由 seen 跳过，不生错误条目: {errs:?}");
        let v = net.px.view();
        assert_eq!(v.len(), 1, "重复 id 保首个");
        assert_eq!(v[0], rule(1, "1.2.3.4:80:8443", true, ""));
        let rt = add_proxy(&mut net, "1.2.3.4:80:9443").await.expect("next add");
        assert_eq!(rt, 3, "next_id = max(3, 1+1) = 3");
        harness::cleanup(&path);
    }

    #[tokio::test]
    async fn next_id单调_末条移除不回收() {
        let path = harness::net_path("px_mono");
        harness::cleanup(&path);
        let mut net = harness::empty_net(&path);
        let a = add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("a");
        let b = add_proxy(&mut net, "1.2.3.4:80:9443").await.expect("b");
        assert_eq!((a, b), (1, 2));
        net.apply_remove(Kind::Proxy, b).expect("remove b");
        let c = add_proxy(&mut net, "1.2.3.4:80:9443").await.expect("c 重加同 spec");
        assert_eq!(c, 3, "id 单调不回收（重启 id 不变的前提）");
        assert_eq!(Store::load(&path).next_id(), 4, "水位随签发推进");
        harness::cleanup(&path);
    }

    /// IS-4 编辑语义收口（反代 remove+add 往返无损，登记面）：portal+note 规则
    /// `apply_remove` → 同 kind 重 `apply_add`（spec 后端/外口、note、auth 全改）钉死：
    /// ① id 轮转（新 id、落盘水位推进、本会话内被移除旧 id 永不复签发——含末条再
    /// remove+add 探针后仍不复用）；② 视图回显新 auth/note/enabled；③ recorder 的
    /// 重挂 Start 携带**新** Auth 枚举（旧 Start=Portal、新 Start=None 差分实证）；
    /// ④ records 集只剩新记录一条（单一真相源，旧记录零残留）；⑤ net.json pretty
    /// 落盘字节含新治理值（冒号后空格形）且旧值零残留。
    #[tokio::test]
    async fn 编辑_remove_add往返无损() {
        let path = harness::net_path("px_edit");
        harness::cleanup(&path);
        let (sink, spawner) = harness::recorder();
        let mut net = harness::net_with_px(&path, Proxies::with_spawner(spawner));
        // 初始态：portal 门 + note，后端 1.2.3.4:80、外口 8443。
        let old = net
            .apply_add(Kind::Proxy, "1.2.3.4:80:8443".to_string(), "首轮门开".to_string(), Auth::Portal)
            .await
            .expect("首次 add");
        assert_eq!(old, 1);
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![ProxyEvent::Start {
                outer: 8443,
                backend: "1.2.3.4:80".to_string(),
                auth: Auth::Portal,
            }],
            "初始 Start 携带 Portal（编辑前基线）"
        );
        // 编辑前半：remove → Stop、记录集摘除、水位只升不回退。
        net.apply_remove(Kind::Proxy, old).expect("remove ok");
        let mid = Store::load(&path);
        assert!(mid.records().is_empty(), "末条移除记录集即摘除");
        assert_eq!(mid.next_id(), 2, "remove 不回退水位");
        // 编辑后半：同 kind 重加，spec 后端/外口、note、auth 全变。
        let nu = net
            .apply_add(Kind::Proxy, "192.168.9.9:9000:9443".to_string(), "改后无门".to_string(), Auth::None)
            .await
            .expect("编辑重加");
        assert_eq!(nu, 2, "id 轮转：签发新 id 而非复用被移除的 1");
        // ② 视图回显新治理值（enabled 默认 true）。
        let v = net.px.view();
        assert_eq!(v.len(), 1, "视图单条");
        assert_eq!(
            v[0],
            rule(2, "192.168.9.9:9000:9443", true, "改后无门"),
            "视图逐字段还原新 spec/note"
        );
        assert_eq!(v[0].auth, Auth::None, "视图回显新 auth");
        let j = serde_json::to_value(&v[0]).expect("视图序列化");
        assert_eq!(j["auth"], "none");
        assert_eq!(j["note"], "改后无门");
        assert_eq!(j["enabled"], true, "编辑重加默认启用");
        // ③ 事件序列：旧 Start(Portal) → Stop → 新 Start(None)，重挂携带新 Auth。
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "1.2.3.4:80".to_string(),
                    auth: Auth::Portal,
                },
                ProxyEvent::Stop { outer: 8443 },
                ProxyEvent::Start {
                    outer: 9443,
                    backend: "192.168.9.9:9000".to_string(),
                    auth: Auth::None,
                },
            ],
            "重挂 Start 须携带新 auth（与旧事件差分）"
        );
        // ④ records 集单一真相：恰一条新记录、逐字段等值。
        let after = Store::load(&path);
        assert_eq!(
            after.records(),
            &[px_record(2, "192.168.9.9:9000:9443", true, "改后无门", Auth::None)],
            "records 集只剩新记录（旧记录零残留）"
        );
        assert_eq!(after.next_id(), 3, "水位随轮转推进");
        // ⑤ pretty 落盘字节含新治理值、旧值零残留。
        let saved = std::fs::read_to_string(&path).expect("apply_* 已落盘");
        assert!(saved.contains(r#""auth": "none""#), "新 auth 入档（pretty 空格形）: {saved}");
        assert!(saved.contains(r#""note": "改后无门""#), "新 note 入档: {saved}");
        assert!(saved.contains(r#""id": 2"#), "新 id 入档: {saved}");
        assert!(!saved.contains("首轮门开"), "旧 note 零残留");
        assert!(!saved.contains("8443"), "旧外口零残留");
        // ① 追加探针：末条再 remove+add 仍不复签发 1/2（本会话内永不复用）。
        net.apply_remove(Kind::Proxy, nu).expect("二次 remove");
        let probe = add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("探针重加");
        assert_eq!(probe, 3, "被移除的 1/2 均不复签发，水位继续单调");
        harness::cleanup(&path);
    }

    #[tokio::test]
    async fn 恢复_保号坏条目与保留口不回写() {
        let path = harness::net_path("px_restore");
        harness::cleanup(&path);
        let raw = craft(
            &path,
            vec![
                json!({"id":3,"kind":"proxy","spec":{"spec":"hello:80:8443"},"enabled":true,"note":"","auth":"none"}),
                json!({"id":4,"kind":"proxy","spec":{"spec":"1.2.3.4:80:1026"},"enabled":true,"note":"","auth":"none"}),
                json!({"id":2,"kind":"proxy","spec":{"spec":"1.2.3.4:80:8443"},"enabled":false,"note":"停","auth":"none"}),
            ],
            5,
        );
        let (mut net, errs) = harness::assemble(&path).await;
        assert_eq!(errs.len(), 2, "解析失败+保留口逐条计错: {errs:?}");
        assert!(errs[0].starts_with("恢复失败: 规则 3（hello:80:8443）解析: "));
        assert!(errs[1].contains("端口 1026 为本服务保留"));
        let v = net.px.view();
        assert_eq!(
            v.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![3, 4, 2],
            "文件序登记"
        );
        assert_eq!(v[0].outer_port, 0, "坏条目登记为未监听占位");
        assert_eq!(v[2], rule(2, "1.2.3.4:80:8443", false, "停"), "禁用态保号还原");
        assert_eq!(net.px.occupied_ports(), vec![8443], "占位 0 与保留口不入投影");
        assert_eq!(std::fs::read(&path).unwrap(), raw, "装载/挂接零写盘");
        let a = add_proxy(&mut net, "1.2.3.4:80:18443").await.expect("next add");
        assert_eq!(a, 5, "next_id = max(5, 4+1) = 5");
        harness::cleanup(&path);
    }

    #[test]
    fn 缺失文件_空载无恐慌() {
        let path = harness::net_path("px_absent");
        harness::cleanup(&path);
        let store = Store::load(&path);
        let (px, errs) = Proxies::load_from_slice(&store.split(Kind::Proxy));
        assert!(errs.is_empty());
        assert!(px.view().is_empty());
    }

    #[tokio::test]
    async fn 事件缝失败不阻登记_变更方落盘() {
        let path = harness::net_path("px_nofile");
        harness::cleanup(&path);
        let mut px = Proxies::new();
        px.set_spawner(Box::new(|_| Err("缝测".to_string())));
        let mut net = harness::net_with_px(&path, px);
        assert!(!path.exists(), "全新安装装载零写入（D7：net.json 留给首次变更）");
        let a = add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("spawner 失败仅告警");
        assert!(a >= 1);
        assert_eq!(net.px.view().len(), 1);
        assert_eq!(Store::load(&path).records().len(), 1, "首次变更即落盘");
        net.apply_remove(Kind::Proxy, a).expect("remove ok");
        harness::cleanup(&path);
    }

    /// 装配链回归（原「真实路径」语义、改锚到夹具；Todo 7 语义强化）：
    /// 双 kind 记录（一转发 + 一反代）net.json 夹具全流程
    /// load→slice→replay→attach→真实写（`Net::apply_toggle`/`apply_set_auth`），钉死：
    /// ① **字节序稳定**：真实写后 persist→load→再 persist 产物 pretty 逐字节相同；
    ///    治理字段恰为记录外层六键、spec 身体仅 `spec` 一键（D12 单一真相源，内层零重复）；
    /// ② 夹具根（专属子目录）**net.json 之外零产物**（tmp+rename 不留 `.tmp` 残影）；
    /// ③ 真实根（`prelude::project_dir()` = `~/.config/atlas_network`）的
    ///    net.json 与旧格式 port.json/proxy.json 三个根文件在本测试前后
    ///    **absent-or-unchanged**（存在性+size+mtime+全字节快照；夹具带 tag、不占根名）。
    #[tokio::test]
    async fn 真实路径_两规则往返产物() {
        /// 三件套快照形：(文件名, 快照)；缺席=None，在案=Some{(size, mtime, 全字节)}。
        type RootSnap = Vec<(String, Option<(u64, std::time::SystemTime, Vec<u8>)>)>;
        /// 真实根三件套快照：测试前后各取一次，断言 absent-or-unchanged。
        fn root_snap() -> RootSnap {
            ["net.json", "port.json", "proxy.json"]
                .into_iter()
                .map(|name| {
                    let p = crate::prelude::project_dir().join(name);
                    let v = std::fs::metadata(&p).ok().map(|md| {
                        (md.len(), md.modified().unwrap_or(std::time::UNIX_EPOCH), std::fs::read(&p).unwrap_or_default())
                    });
                    (name.to_string(), v)
                })
                .collect()
        }
        let before = root_snap();

        // 夹具专属根：目录内只允许 net.json 一个条目（② 的断言边界）。
        let dir = harness::fixture("px_realrt.d");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("建夹具根目录");
        let path = dir.join("net.json");
        let listen = harness::free_port().await;
        let target = harness::free_port().await;
        let fw_dsl = format!("127.0.0.1,[{listen}] => localhost,[{target}]");
        let raw = craft(
            &path,
            vec![
                json!({"id":1,"kind":"forward","spec":{"spec":fw_dsl},"enabled":true,"note":"转发留底","auth":"none"}),
                json!({"id":2,"kind":"proxy","spec":{"spec":"192.168.1.9:80:8443"},"enabled":true,"note":"真机产物","auth":"none"}),
            ],
            3,
        );
        let (mut net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "全流程零错误: {errs:?}");
        assert_eq!(net.fw.view().len(), 1, "双 kind 夹具：转发切片登记");
        assert!(net.fw.view()[0].ports[0].ok, "转发切片真实绑定在听");
        assert_eq!(
            net.px.view(),
            vec![rule(2, "192.168.1.9:80:8443", true, "真机产物")],
            "反代切片装配等值（缝世界不真听，事件缺省缝吸收）"
        );
        assert_eq!(std::fs::read(&path).unwrap(), raw, "load/挂接零写盘（真实面 = 夹具面）");

        // 真实写面经 Net 唯一入口：转发停用（Term+让位）与反代改 portal 各落盘一次。
        net.apply_toggle(Kind::Forward, 1, false).await.expect("停用转发 ok");
        net.apply_set_auth(2, Auth::Portal).expect("反代改 portal ok");
        let pretty = std::fs::read(&path).expect("apply_* 已落盘");
        assert_ne!(pretty, raw, "紧凑夹具档经真实写转 pretty 产物");

        // ① persist→load→再 persist：产物逐字节相同（字段序稳定）。
        Store::load(&path).persist(&path).expect("再 persist");
        assert_eq!(std::fs::read(&path).unwrap(), pretty, "往返产物字节序稳定");
        let doc: serde_json::Value = serde_json::from_slice(&pretty).expect("产物合法 JSON");
        assert_eq!(doc["version"], 1);
        assert_eq!(doc["next_id"], 3, "治理写不推水位、不回退");
        let want = ["auth", "enabled", "id", "kind", "note", "spec"];
        let rules = doc["rules"].as_array().expect("rules 数组");
        assert_eq!(rules.len(), 2, "双记录往返齐在");
        for r in rules {
            let mut ks: Vec<String> = r.as_object().expect("记录对象").keys().cloned().collect();
            ks.sort();
            assert_eq!(ks, want, "治理字段只在记录外层（恰六键）");
            assert_eq!(
                r["spec"].as_object().expect("spec 身体").keys().collect::<Vec<_>>(),
                ["spec"],
                "内层零治理重复（D12）"
            );
        }
        assert_eq!(rules[0]["kind"], "forward");
        assert_eq!(rules[0]["enabled"], false, "停用已入库");
        assert_eq!(rules[1]["auth"], "portal", "改认证已入库（pretty 冒号后空格形）");

        // 产物再装配（往返）：冷形态占口回显、portal/note 还原、再次零写盘。
        let (again, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "往返再装配零错误: {errs:?}");
        let fv = again.fw.view();
        assert!(!fv[0].enabled && fv[0].ports[0].ok, "disabled 冷形态 = 占口未听（ok:true）");
        assert!(again.fw.occupied().iter().any(|(_, p)| *p == listen), "停用仍占口（D10）");
        let pv = again.px.view();
        assert_eq!(pv[0].auth, Auth::Portal, "auth 治理变更自 net.json 还原");
        assert_eq!(pv[0].note, "真机产物", "note 保真");
        assert_eq!(std::fs::read(&path).unwrap(), pretty, "再装配零写盘");

        // ② 夹具根零产物：唯一条目 = net.json（无 .tmp 残影、无他档）。
        let mut entries: Vec<String> = std::fs::read_dir(&dir)
            .expect("读夹具根")
            .map(|e| e.expect("目录条目").file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, ["net.json".to_string()], "net.json 之外零产物");

        std::fs::remove_dir_all(&dir).expect("清夹具根");
        // ③ 真实根三件套前后 absent-or-unchanged。
        assert_eq!(root_snap(), before, "真实根 net.json/port.json/proxy.json 全程零触碰");
    }

    /// ② 治理原语：auth none→portal 返回 Reattach 且**不自行发事件**；Todo-6 式
    /// 编排序列（缝收 Stop → reattach）后 Start 载荷携带 Auth::Portal（recorder 实证）。
    #[tokio::test]
    async fn 治理_set_auth_none到portal_重挂事件携带portal() {
        let path = harness::net_path("px_gov_auth");
        harness::cleanup(&path);
        let (sink, spawner) = harness::recorder();
        let mut net = harness::net_with_px(&path, Proxies::with_spawner(spawner));
        let id = add_proxy(&mut net, "1.2.3.4:80:8443").await.expect("add ok");
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![ProxyEvent::Start {
                outer: 8443,
                backend: "1.2.3.4:80".to_string(),
                auth: Auth::None,
            }],
            "① none 规则挂接事件 = Auth::None（无门）"
        );
        let chg = net.px.set_governance(id, None, Some(Auth::Portal)).expect("规则存在");
        assert_eq!(chg, GovChange::Reattach { outer: 8443 }, "热规则改 auth → 停后重挂");
        {
            let evs = sink.lock().expect("事件锁");
            assert_eq!(evs.len(), 1, "set_governance 零 spawner 触点（不自行发事件）");
        }
        // 编排半区（真机 = spawner.stop(outer).await + 让位确认；缝世界 = 直投 Stop）。
        (net.px.spawner)(&ProxyEvent::Stop { outer: 8443 }).expect("编排停监听");
        net.px.reattach(id).expect("重挂");
        let evs = sink.lock().expect("事件锁").clone();
        assert_eq!(
            evs,
            vec![
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "1.2.3.4:80".to_string(),
                    auth: Auth::None,
                },
                ProxyEvent::Stop { outer: 8443 },
                ProxyEvent::Start {
                    outer: 8443,
                    backend: "1.2.3.4:80".to_string(),
                    auth: Auth::Portal,
                },
            ],
            "重挂 Start 须携带新 auth 枚举"
        );
        // 幂等复调：auth 未变 → NoChange（不诱发多余挂接）。
        assert_eq!(net.px.set_governance(id, None, Some(Auth::Portal)).expect("存在"), GovChange::NoChange);
        assert!(net.px.set_governance(99, None, Some(Auth::Portal)).is_err(), "未知 id 中文 Err");
        harness::cleanup(&path);
    }

    /// ③ 冷形态：disabled 记录照常登记、attach 不发 Start（recorder 零事件）、
    /// **occupied_ports 仍含其口（D10 占口保留）**、视图 enabled=false；治理原语
    /// 对冷/热规则的 Attach/Detach/NoChange 判定逐例钉死。
    #[tokio::test]
    async fn 治理_disabled不挂接仍占口_冷热转换() {
        let path = harness::net_path("px_gov_disabled");
        harness::cleanup(&path);
        craft(
            &path,
            vec![json!({"id":1,"kind":"proxy","spec":{"spec":"1.2.3.4:80:8443"},"enabled":false,"note":"停用","auth":"portal"})],
            2,
        );
        let (sink, spawner) = harness::recorder();
        let store = Store::load(&path);
        let (mut px, errs) = Proxies::load_from_slice(&store.split(Kind::Proxy));
        px.set_spawner(spawner);
        assert!(errs.is_empty(), "冷记录照常登记: {errs:?}");
        assert!(px.attach().is_empty(), "disabled 不发 Start、不计恢复失败");
        assert!(sink.lock().expect("事件锁").is_empty(), "disabled 规则零挂接事件");
        assert_eq!(px.occupied_ports(), vec![8443], "D10：停用规则继续占口");
        let v = px.view();
        assert!(!v[0].enabled, "视图如实回显 enabled=false");
        assert_eq!(v[0].auth, Auth::Portal, "停用不改治理字段");
        // 冷规则改 auth：挂接面无动作（新值留待下次挂接携带，上侧 attach 已证冷 Start 同形）。
        assert_eq!(px.set_governance(1, None, Some(Auth::None)).expect("存在"), GovChange::NoChange);
        assert_eq!(px.set_governance(1, None, Some(Auth::Portal)).expect("存在"), GovChange::NoChange);
        // 冷→热：Attach（无需先停），reattach 发 Start 且携带 portal（冷态新值生效）。
        assert_eq!(px.set_governance(1, Some(true), None).expect("存在"), GovChange::Attach { outer: 8443 });
        px.reattach(1).expect("冷规则挂接");
        assert_eq!(
            *sink.lock().expect("事件锁"),
            vec![ProxyEvent::Start {
                outer: 8443,
                backend: "1.2.3.4:80".to_string(),
                auth: Auth::Portal,
            }],
            "冷规则重开的 Start 须携带治理后的 auth"
        );
        // 热→冷：Detach（编排方 spawner.stop；记录留表占口）。
        assert_eq!(px.set_governance(1, Some(false), None).expect("存在"), GovChange::Detach { outer: 8443 });
        assert_eq!(px.occupied_ports(), vec![8443], "toggle-off 后仍占口");
        harness::cleanup(&path);
    }

    /// ④ 视图片面：登记快照序列化即回显治理字段——auth 以 "none"/"portal"
    /// 字符串（Auth serde 线上名 = as_str 文案）、note、enabled 全量在位
    /// （api ProxyView 由此投影，auth/note 为 additive 新字段）。
    #[test]
    fn 视图_auth_note_enabled全量回显() {
        let mut px = Proxies::new();
        px.rules.push(ProxyRule {
            id: 7,
            spec: "1.2.3.4:80:8443".to_string(),
            src_addr: "1.2.3.4".to_string(),
            outer_port: 8443,
            domain: String::new(),
            inner_port: 80,
            enabled: false,
            note: "备注 ✨".to_string(),
            auth: Auth::Portal,
        });
        let j = serde_json::to_value(px.view()).expect("视图序列化");
        assert_eq!(j[0]["auth"], "portal", "auth 以字符串回显");
        assert_eq!(j[0]["note"], "备注 ✨", "note 原样回显");
        assert_eq!(j[0]["enabled"], false, "enabled 既有字段不回归");
        assert_eq!(Auth::None.as_str(), "none", "as_str 与 serde 线上名同字");
        assert_eq!(Auth::Portal.as_str(), "portal", "as_str 与 serde 线上名同字");
    }
}
