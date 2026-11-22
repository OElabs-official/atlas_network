//! 端口转发运行时：规则注册表 + 每映射一个代理任务（net.json 单锁架构，Wave 3 改锚）。
//!
//! 钉死接口与语义见 `.omo/plans/net-conf-merge.md`（Todo 3/4；语义即法律）：
//! - 规则真相在 net.json 统一记录（net_store::Store 单一写者）；本注册表是运行期
//!   投影，**不再自行落盘**——增删经 `Net::apply_*` 编排，落盘由 Store 承接。
//! - 装载面（D9 切片重放，「现场重读」契约下线）：[`Forwards::load_from_slice`]
//!   吃 net.json 转发切片做冷登记（重复 id 跳后条并 warn、spec 解析失败登记空端口），
//!   [`Forwards::replay_binds`] 逐条重展开+重绑定（**跳过停用规则**，F-2 冷形态），
//!   返回逐条 `恢复失败: ...`；两者均零写盘、绑定全失败的规则仍登记（全端口 ok:false+error）。
//! - **冷形态（F-2，跨重启 D10/IS-2）**：enabled=false 记录照常注册并展开端口占位
//!   （ok=true/error=None 语义=「占口未听」），不 bind 不 spawn、replay 跳过；
//!   与运行期 [`Forwards::set_enabled`] 的停用形一致，`occupied()` 因此继续认领其端口。
//! - 新增路径 [`Forwards::add_gated`]（仅经 `Net::apply_add`）：`spec::expand` 错误
//!   原样透传 → **跨表占用**（反代端口投影入参，同锁直读）→ 基础服务端口保留守卫
//!   （含 --http/--https 覆盖后，经 `prelude::is_reserved`）→ 自表占用 → 逐映射 bind；
//!   全部失败则不登记返回聚合错误；≥1 成功则登记（失败端口 ok:false+error）。
//!   id 唯一来源 = `store.alloc_id()`（本注册表私有计数器已退役，D1）。
//! - 占用集 [`Forwards::occupied`] 仅从已登记且 `ok == true` 的端口派生；
//!   停用规则（冷形态占位或 [`Forwards::set_enabled`](struct.Forwards.html#method.set_enabled)
//!   停用形）端口 ok 不改 → **停用继续占口**（D10/IS-6）。
//! - 运行时开关 [`Forwards::set_enabled`]（注册表侧；store 记录变更与落盘归
//!   `Net::apply_toggle`，Todo 6）：停用=Term 拆除+让位确认（≤1s，F-6）+RuleState 保留；
//!   重开=`spec::expand` 重展开逐映射重挂（binds 不携带 target，必须重展开）。
//! - accept 分支必须 `match` Result（Err 退避继续，禁止 `Ok(..)=` 模式臂——
//!   旧实现 `_deprecated_src/port_service.rs` 在 EMFILE 下会 panic）。

pub mod spec;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};

use crate::net_store::NetRecord;
use crate::prelude;
use spec::{BindMode, Mapping};

/// 单条转发连接目标 connect 超时。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// accept 出错（fd 耗尽等）后的短暂退避，防空转热循环。
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

/// 停用让位确认的共享预算（全部已绑口合计；超时放弃等待照常返回，F-6）。
const RELEASE_BUDGET: Duration = Duration::from_secs(1);

/// 让位确认的轮询间隔。
const RELEASE_POLL: Duration = Duration::from_millis(25);

/// 单个监听端口的登记视图状态。
#[derive(Serialize, Clone)]
pub struct PortStatus {
    pub listen: u16,
    pub bind: &'static str,
    pub target: String,
    pub ok: bool,
    pub error: Option<String>,
}

/// 一条规则的登记视图状态。
#[derive(Serialize, Clone)]
pub struct RuleState {
    pub id: u32,
    pub spec: String,
    /// 治理字段投影（store 记录唯一权威，D12）：视图回显 + 冷形态/重注册载体。
    pub enabled: bool,
    /// 治理字段投影（store 记录唯一权威）：视图回显；重开重建时原样保留。
    pub note: String,
    pub ports: Vec<PortStatus>,
    /// 与 `ports` 同序一一对应：该监听端口尝试绑定时的形态（占用集派生用，不出视图 JSON）。
    #[serde(skip)]
    binds: Vec<(BindMode, u16)>,
}

/// 转发规则注册表：规则状态 + 每规则的代理任务取消句柄（落盘已归 net_store::Store）。
pub struct Forwards {
    rules: Vec<RuleState>,
    tasks: HashMap<u32, Vec<oneshot::Sender<()>>>,
}

/// 基础服务端口保留守卫文案走 [`prelude::reserved_msg`]（含 --http/--https 覆盖后）。

/// 单映射代理任务：bind 结果经 `report` 回传；accept/shutdown 二选一；
/// 每连接独立 spawn（3s connect 超时 + copy_bidirectional，IO 错误仅 debug 级）。
async fn proxy_loop(
    mapping: Mapping,
    mut shutdown: oneshot::Receiver<()>,
    report: oneshot::Sender<Result<(), io::Error>>,
) {
    let target = mapping.target;
    let addr: SocketAddr = match mapping.bind.bind_addr(mapping.listen).parse() {
        Ok(a) => a,
        Err(e) => {
            let _ = report.send(Err(io::Error::new(io::ErrorKind::InvalidInput, e)));
            return;
        }
    };
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => {
            let _ = report.send(Ok(()));
            l
        }
        Err(e) => {
            let _ = report.send(Err(e));
            return;
        }
    };
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                // 必须 match Result：`Ok(..)=` 模式臂在 accept 出错（EMFILE 等）时 panic。
                match accepted {
                    Ok((mut client, _peer)) => {
                        tokio::spawn(async move {
                            match timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await {
                                Ok(Ok(mut remote)) => {
                                    if let Err(e) = copy_bidirectional(&mut client, &mut remote).await {
                                        log::debug!("转发连接结束（{target}）: {e}");
                                    }
                                }
                                Ok(Err(e)) => log::debug!("转发目标连接失败（{target}）: {e}"),
                                Err(_) => log::debug!("转发目标连接超时（{target}）"),
                            }
                        });
                    }
                    Err(e) => {
                        log::debug!("监听 {}:{} accept 失败: {e}", mapping.bind.label(), mapping.listen);
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                    }
                }
            }
        }
    }
}

/// 从 net.json 记录取转发 DSL（spec 身体 `{"spec":"<dsl>"}`，D12 单一真相源）。
fn dsl_of(rec: &NetRecord) -> Option<&str> {
    rec.spec.get("spec").and_then(serde_json::Value::as_str)
}

impl Forwards {
    /// 空注册表（装配/测试用；装载走 [`Forwards::load_from_slice`]）。
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            tasks: HashMap::new(),
        }
    }

    /// net.json 转发切片冷登记（保文件序、保号、不绑定、零写盘）：
    /// 重复 id 保留首个并 warn；spec 身体缺失 warn+跳过；DSL 解析失败登记空端口
    /// 并计入返回错误（`恢复失败: 规则 N（spec）解析: ...`，由装配方逐条告警）。
    /// 停用记录（F-2 冷形态）照常注册并展开端口占位（ok=true/error=None=「占口未听」），
    /// 不待重放即生效——`occupied()` 继续认领、视图回显 enabled=false。
    pub fn load_from_slice(records: &[NetRecord]) -> (Self, Vec<String>) {
        let mut fw = Self::new();
        let mut errors = Vec::new();
        let mut seen: Vec<u32> = Vec::new();
        for rec in records {
            if seen.contains(&rec.id) {
                log::warn!("转发配置重复 id {}，保留首个、跳过后续", rec.id);
                continue;
            }
            seen.push(rec.id);
            let Some(dsl) = dsl_of(rec) else {
                log::warn!("转发配置记录 {} 缺 spec 身体，跳过", rec.id);
                continue;
            };
            let (ports, binds) = match spec::expand(dsl) {
                Ok(mappings) => {
                    if rec.enabled {
                        (Vec::new(), Vec::new()) // 在听规则等 replay_binds 重挂填充
                    } else {
                        (
                            mappings
                                .iter()
                                .map(|m| PortStatus {
                                    listen: m.listen,
                                    bind: m.bind.label(),
                                    target: m.target.to_string(),
                                    ok: true,
                                    error: None,
                                })
                                .collect(),
                            mappings.iter().map(|m| (m.bind, m.listen)).collect(),
                        )
                    }
                }
                Err(reason) => {
                    errors.push(format!(
                        "恢复失败: 规则 {}（{}）解析: {}",
                        rec.id, dsl, reason
                    ));
                    (Vec::new(), Vec::new())
                }
            };
            fw.rules.push(RuleState {
                id: rec.id,
                spec: dsl.to_string(),
                enabled: rec.enabled,
                note: rec.note.clone(),
                ports,
                binds,
            });
        }
        (fw, errors)
    }

    /// 冷登记规则的绑定重放（原 restore 本体、去掉文件现场重读）：逐条重展开 +
    /// spawn（基础口保留闸在 spawn_rule 内生效），绑定失败逐条 `恢复失败: ...`；
    /// 永不写盘。冷登记阶段解析失败的规则（ports 恒空）此处静默跳过（错误已计）；
    /// 停用规则（F-2 冷形态）跳过重挂——保持占位、不监听（[`Forwards::set_enabled`] 重开）。
    pub async fn replay_binds(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        for idx in 0..self.rules.len() {
            if !self.rules[idx].enabled {
                continue;
            }
            let (id, spec, note) = (
                self.rules[idx].id,
                self.rules[idx].spec.clone(),
                self.rules[idx].note.clone(),
            );
            let Ok(mappings) = spec::expand(&spec) else {
                continue;
            };
            let rule = self.spawn_rule(id, &spec, &note, mappings).await;
            for p in rule.ports.iter().filter(|p| !p.ok) {
                errors.push(format!(
                    "恢复失败: 规则 {} 监听 {}:{} → {}",
                    id,
                    p.bind,
                    p.listen,
                    p.error.as_deref().unwrap_or("未知错误")
                ));
            }
            self.rules[idx] = rule;
        }
        errors
    }

    /// 新增规则（仅经 `Net::apply_add`；id 由 Store 签发）：expand → 跨表占用
    /// （`px_taken` = 反代端口投影，同锁直读）→ 基础口保留 → 自表占用 → bind。
    /// 逐条中文拒绝；绑定全失败不登记；≥1 成功登记（落盘由 Net 编排）。
    pub(crate) async fn add_gated(
        &mut self,
        id: u32,
        spec: &str,
        px_taken: &[u16],
    ) -> Result<RuleState, String> {
        let mappings = spec::expand(spec)?;
        if let Some(m) = mappings.iter().find(|m| px_taken.contains(&m.listen)) {
            return Err(format!("监听端口 {} 已被反向代理占用", m.listen));
        }
        if let Some(m) = mappings.iter().find(|m| prelude::is_reserved(m.listen)) {
            return Err(prelude::reserved_msg(m.listen));
        }
        let occupied = self.occupied();
        if let Some(m) = mappings
            .iter()
            .find(|m| occupied.contains(&(m.bind, m.listen)))
        {
            return Err(format!("监听地址 {}:{} 已被占用", m.bind.label(), m.listen));
        }
        let rule = self.spawn_rule(id, spec, "", mappings).await;
        if rule.ports.iter().all(|p| !p.ok) {
            let detail = rule
                .ports
                .iter()
                .map(|p| {
                    format!(
                        "{}:{} → {}",
                        p.bind,
                        p.listen,
                        p.error.as_deref().unwrap_or("未知错误")
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!("绑定失败: {detail}"));
        }
        self.rules.push(rule.clone());
        Ok(rule)
    }

    /// 删除规则：向全部取消句柄发信号、移除，返回被删快照（落盘归 Net）。
    /// 监听者实际关闭是异步的。
    pub(crate) fn remove(&mut self, id: u32) -> Result<RuleState, String> {
        let Some(idx) = self.rules.iter().position(|r| r.id == id) else {
            return Err("规则不存在".to_string());
        };
        let rule = self.rules.remove(idx);
        if let Some(senders) = self.tasks.remove(&id) {
            for s in senders {
                let _ = s.send(());
            }
        }
        Ok(rule)
    }

    /// 运行时启停（注册表侧；store 记录变更与 persist 归 `Net::apply_toggle`，Todo 6）：
    /// - `false`：Term 拆除（形状同 [`Forwards::remove`]），**RuleState 与端口 ok 标志
    ///   原样保留**（停用继续占口，D10）；返回前对每个已绑口 await 让位确认
    ///   （listen-refused 轮询、共享预算 ≤1s）——快速 off→on 不得对自家垂死监听重绑出假失败（F-6）。
    /// - `true`：`spec::expand` 重展开（binds 不携带 target，必须重展开）→ 逐映射过闸
    ///   （保留口 / 对侧占用 `peer_taken` / 自表占用除自身；违例记 ok:false+中文错误、继续）
    ///   → bind → spawn；RuleState 整体重建（binds/ports 全替换、enabled=true、note 保留）。
    ///   部分失败仅 warn、规则整体仍 enabled=true（视图 ok:false 如实回显）。
    /// 未知 id → `规则不存在`。
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "接线缝：生产调用方为 Todo 6 的 Net::apply_toggle；当前由本模块测试消费")
    )]
    pub(crate) async fn set_enabled(
        &mut self,
        id: u32,
        enabled: bool,
        peer_taken: &[u16],
    ) -> Result<(), String> {
        let idx = self.rules.iter().position(|r| r.id == id).ok_or("规则不存在")?;
        if !enabled {
            if let Some(senders) = self.tasks.remove(&id) {
                for s in senders {
                    let _ = s.send(());
                }
            }
            self.rules[idx].enabled = false;
            let bound: Vec<(BindMode, u16)> = self.rules[idx]
                .ports
                .iter()
                .zip(self.rules[idx].binds.iter())
                .filter(|(p, _)| p.ok)
                .map(|(_, b)| *b)
                .collect();
            confirm_released(&bound).await;
            return Ok(());
        }
        let spec = self.rules[idx].spec.clone();
        let note = self.rules[idx].note.clone();
        let mappings = spec::expand(&spec)?;
        let occupied: Vec<(BindMode, u16)> = self
            .rules
            .iter()
            .filter(|r| r.id != id)
            .flat_map(|r| {
                r.ports
                    .iter()
                    .zip(r.binds.iter())
                    .filter(|(p, _)| p.ok)
                    .map(|(_, b)| *b)
            })
            .collect();
        // 幂等缝：false 路已清空句柄；对仍在听的重赘 true 调用，旧句柄作废即让位，
        // 重绑按真实结果回显（AddrInUse → ok:false）。
        self.tasks.remove(&id);
        let mut ports: Vec<PortStatus> = Vec::with_capacity(mappings.len());
        let mut binds: Vec<(BindMode, u16)> = Vec::with_capacity(mappings.len());
        let mut failed = 0usize;
        for m in mappings {
            binds.push((m.bind, m.listen));
            let violation = if prelude::is_reserved(m.listen) {
                Some(prelude::reserved_msg(m.listen))
            } else if peer_taken.contains(&m.listen) {
                Some(format!("监听端口 {} 已被反向代理占用", m.listen))
            } else if occupied.contains(&(m.bind, m.listen)) {
                Some(format!("监听地址 {}:{} 已被占用", m.bind.label(), m.listen))
            } else {
                None
            };
            if let Some(error) = violation {
                failed += 1;
                ports.push(PortStatus {
                    listen: m.listen,
                    bind: m.bind.label(),
                    target: m.target.to_string(),
                    ok: false,
                    error: Some(error),
                });
                continue;
            }
            let status = self.bind_mapping(id, m).await;
            if !status.ok {
                failed += 1;
            }
            ports.push(status);
        }
        if failed > 0 {
            log::warn!("转发规则 {id} 重开：{failed} 个监听端口未恢复（视图 ok:false 如实回显）");
        }
        self.rules[idx] = RuleState { id, spec, enabled: true, note, ports, binds };
        Ok(())
    }

    /// 当前登记快照（含未绑定成功的端口，逐端口 ok/error 标注）。
    pub fn view(&self) -> Vec<RuleState> {
        self.rules.clone()
    }

    /// 占用集：仅已登记规则中 `ok == true` 的 (bind 形态, 端口)；
    /// 部分失败规则的失败端口不得占用。
    pub fn occupied(&self) -> Vec<(BindMode, u16)> {
        self.rules
            .iter()
            .flat_map(|r| {
                r.ports
                    .iter()
                    .zip(r.binds.iter())
                    .filter(|(p, _)| p.ok)
                    .map(|(_, b)| *b)
            })
            .collect()
    }

    /// 逐映射 spawn 代理任务并逐条等待 bind 结果，返回登记快照（enabled 恒 true，
    /// note 由调用方投影）。基础服务端口（含 --http/--https 覆盖后）不 spawn，
    /// 直接记 ok:false + 保留错误；取消句柄仅随绑定成功的任务入册（绑定失败的任务已自行退出）。
    async fn spawn_rule(
        &mut self,
        id: u32,
        spec: &str,
        note: &str,
        mappings: Vec<Mapping>,
    ) -> RuleState {
        let mut ports: Vec<PortStatus> = Vec::with_capacity(mappings.len());
        let mut binds: Vec<(BindMode, u16)> = Vec::with_capacity(mappings.len());
        for m in mappings {
            binds.push((m.bind, m.listen));
            if prelude::is_reserved(m.listen) {
                ports.push(PortStatus {
                    listen: m.listen,
                    bind: m.bind.label(),
                    target: m.target.to_string(),
                    ok: false,
                    error: Some(prelude::reserved_msg(m.listen)),
                });
                continue;
            }
            ports.push(self.bind_mapping(id, m).await);
        }
        RuleState {
            id,
            spec: spec.to_string(),
            enabled: true,
            note: note.to_string(),
            ports,
            binds,
        }
    }

    /// 单映射挂接：spawn [`proxy_loop`] 并等待其 bind 回报；成功入册取消句柄。
    async fn bind_mapping(&mut self, id: u32, mapping: Mapping) -> PortStatus {
        let mut status = PortStatus {
            listen: mapping.listen,
            bind: mapping.bind.label(),
            target: mapping.target.to_string(),
            ok: false,
            error: None,
        };
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (report_tx, report_rx) = oneshot::channel();
        tokio::spawn(proxy_loop(mapping, cancel_rx, report_tx));
        match report_rx.await {
            Ok(Ok(())) => {
                status.ok = true;
                self.tasks.entry(id).or_default().push(cancel_tx);
            }
            Ok(Err(e)) => status.error = Some(e.to_string()),
            Err(_) => status.error = Some("绑定任务已退出".to_string()),
        }
        status
    }
}

/// 让位确认：对每个已绑地址轮询至 connect-refused；共享预算 ≤1s
/// （超时放弃等待照常返回——让位迟到只影响紧随的重绑，由其真实结果回显）。
async fn confirm_released(bound: &[(BindMode, u16)]) {
    let deadline = Instant::now() + RELEASE_BUDGET;
    for (bind, port) in bound {
        let Ok(addr) = bind.bind_addr(*port).parse::<SocketAddr>() else {
            continue;
        };
        loop {
            if TcpStream::connect(addr).await.is_err() {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            sleep(RELEASE_POLL).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_store::harness;
    use crate::net_store::{Auth, Kind, Net, NetRecord, Store};
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// g) 测试端口一律先 throwaway bind :0 探测空闲（并发测试防互踩）。
    async fn free_port() -> u16 {
        harness::free_port().await
    }

    /// 回环 echo 目标；结束 abort（同时释放监听）。
    struct Echo {
        port: u16,
        task: tokio::task::JoinHandle<()>,
    }

    async fn start_echo() -> Echo {
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("echo bind");
        let port = l.local_addr().expect("echo addr").port();
        let task = tokio::spawn(async move {
            loop {
                match l.accept().await {
                    Ok((mut s, _)) => {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 1024];
                            loop {
                                match s.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if s.write_all(&buf[..n]).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        Echo { port, task }
    }

    fn loopback_spec(listen: u16, target: u16) -> String {
        format!("127.0.0.1,[{listen}] => localhost,[{target}]")
    }

    async fn roundtrip(listen: u16, payload: &[u8]) -> Vec<u8> {
        let mut c = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)))
            .await
            .expect("connect via proxy");
        c.write_all(payload).await.expect("write");
        let mut got = vec![0u8; payload.len()];
        c.read_exact(&mut got).await.expect("echo read");
        got
    }

    /// c) 用：轮询 ≤1s 探测监听关闭（监听者 drop 是异步的）。
    async fn wait_refused(listen: u16) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(1000) {
            match TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen))).await {
                Ok(_) => sleep(Duration::from_millis(25)).await,
                Err(_) => return true,
            }
        }
        false
    }

    /// 转发记录蓝本（治理字段全默认，spec 身体 D12）。
    fn fwd_record(id: u32, dsl: &str) -> NetRecord {
        NetRecord {
            id,
            kind: Kind::Forward,
            spec: serde_json::json!({ "spec": dsl }),
            enabled: true,
            note: String::new(),
            auth: Auth::None,
        }
    }

    /// 转发记录蓝本（治理字段显式：冷形态夹具用）。
    fn fwd_record_gov(id: u32, dsl: &str, enabled: bool, note: &str) -> NetRecord {
        NetRecord {
            id,
            kind: Kind::Forward,
            spec: serde_json::json!({ "spec": dsl }),
            enabled,
            note: note.to_string(),
            auth: Auth::None,
        }
    }

    /// 定标应答器（目标正确性探针）：accept 即回写自身 tag 后关闭——
    /// 监听口经代理取回哪个 tag，即证明该口指向哪个目标地址。
    struct Tagged {
        port: u16,
        task: tokio::task::JoinHandle<()>,
    }

    async fn start_tagged(tag: &'static [u8]) -> Tagged {
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("tagged bind");
        let port = l.local_addr().expect("tagged addr").port();
        let task = tokio::spawn(async move {
            loop {
                match l.accept().await {
                    Ok((mut s, _)) => {
                        tokio::spawn(async move {
                            let _ = s.write_all(tag).await;
                            let _ = s.shutdown().await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        Tagged { port, task }
    }

    /// 经监听口读到对端 EOF（命中目标的字节证明，非回显自证）。
    async fn fetch(listen: u16) -> Vec<u8> {
        let mut c = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)))
            .await
            .expect("connect via proxy (tagged)");
        let mut got = Vec::new();
        c.read_to_end(&mut got).await.expect("read to end");
        got
    }

    fn rule_of(net: &Net, id: u32) -> RuleState {
        net.fw.view().into_iter().find(|r| r.id == id).expect("登记可见")
    }

    // a) echo 目标端到端字节往返 + net.json 记录钉死（原 port.json 字节断言改锚到 Store）。
    #[tokio::test]
    async fn selftest_a_端到端回环() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = harness::net_path("fw_a");
        harness::cleanup(&path);
        let spec = loopback_spec(listen, echo.port);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(Kind::Forward, spec.clone(), String::new(), Auth::None)
                .await
                .expect("add ok");
            assert_eq!(id, 1);
            let rule = rule_of(&net, 1);
            assert!(rule.ports[0].ok && rule.ports[0].error.is_none());
            assert_eq!(rule.ports[0].bind, "localhost");
            assert_eq!(roundtrip(listen, b"ping-42").await, b"ping-42");
            let loaded = Store::load(&path);
            assert_eq!(loaded.next_id(), 2, "水位随签发推进");
            assert_eq!(loaded.records(), &[fwd_record(1, &spec)], "net.json 记录钉死");
            net.apply_remove(Kind::Forward, 1).expect("remove ok");
        }
        echo.task.abort();
        harness::cleanup(&path);
    }

    // b) 重复监听冲突逐字错误 + 基础口保留拒绝（http 1026 + https 11026）+ 不同 bind 形态不算占用。
    #[tokio::test]
    async fn selftest_b_冲突与保留端口拒绝() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let other = free_port().await;
        let path = harness::net_path("fw_b");
        harness::cleanup(&path);
        {
            let mut net = harness::empty_net(&path);
            net.apply_add(
                Kind::Forward,
                loopback_spec(listen, echo.port),
                String::new(),
                Auth::None,
            )
            .await
            .expect("first add");
            match net
                .apply_add(Kind::Forward, loopback_spec(listen, other), String::new(), Auth::None)
                .await
            {
                Ok(id) => panic!("重复监听被意外接受: id {id}"),
                Err(e) => assert_eq!(e, format!("监听地址 localhost:{listen} 已被占用")),
            }
            match net
                .apply_add(Kind::Forward, loopback_spec(1026, echo.port), String::new(), Auth::None)
                .await
            {
                Ok(id) => panic!("1026 被意外接受: id {id}"),
                Err(e) => assert_eq!(e, "端口 1026 为本服务保留"),
            }
            // https 基础口（运行时注册表值，默认 11026）同样拒绝，文案逐字同式。
            let https = prelude::base_ports().https;
            match net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(https, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
            {
                Ok(id) => panic!("https 基础口被意外接受: id {id}"),
                Err(e) => assert_eq!(e, format!("端口 {https} 为本服务保留")),
            }
            // 规则不存在逐字错误。
            match net.apply_remove(Kind::Forward, 999) {
                Ok(()) => panic!("不存在 id 被意外移除"),
                Err(e) => assert_eq!(e, "规则不存在"),
            }
        }
        echo.task.abort();
        harness::cleanup(&path);
    }

    // c) remove：轮询 ≤1s 关闭 + net.json 更新 + 同 spec 可再次 add（id 随水位前进）。
    #[tokio::test]
    async fn selftest_c_移除后关闭与重加() {
        let listen = free_port().await;
        let target = free_port().await; // 从未监听，仅为纯监听生命周期
        let path = harness::net_path("fw_c");
        harness::cleanup(&path);
        let spec = loopback_spec(listen, target);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(Kind::Forward, spec.clone(), String::new(), Auth::None)
                .await
                .expect("add ok");
            assert_eq!(Store::load(&path).records().len(), 1, "add 即落盘");
            net.apply_remove(Kind::Forward, id).expect("remove ok");
            assert!(wait_refused(listen).await, "监听应在 1s 内关闭");
            assert!(
                Store::load(&path).records().is_empty(),
                "net.json 不得再列出该规则"
            );
            let again = net
                .apply_add(Kind::Forward, spec, String::new(), Auth::None)
                .await
                .expect("close 后同 spec 可重加");
            assert_eq!(again, id + 1);
            assert!(rule_of(&net, again).ports[0].ok);
            net.apply_remove(Kind::Forward, again).ok();
        }
        harness::cleanup(&path);
    }

    // d) 装配链重放（migrate 形夹具直接落 net.json）：保号、监听复活、绑定失败规则
    //    仍登记、load/replay 零写盘、下一条 id = max(文件 next_id, 最大 id + 1)。
    #[tokio::test]
    async fn selftest_d_保号恢复与next_id() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let extra_listen = free_port().await;
        let path = harness::net_path("fw_d");
        harness::cleanup(&path);
        let good = loopback_spec(listen, echo.port);
        let reserved = loopback_spec(1026, echo.port);
        let doc = serde_json::json!({
            "version": 1,
            "next_id": 5,
            "rules": [fwd_record(3, &good), fwd_record(4, &reserved)],
        });
        let raw = serde_json::to_vec(&doc).expect("组夹具档");
        std::fs::write(&path, &raw).expect("写入夹具 net.json");
        {
            let (mut net, errs) = harness::assemble(&path).await;
            assert_eq!(errs.len(), 1, "仅 1026 规则应报错: {errs:?}");
            assert!(errs[0].starts_with("恢复失败: ") && errs[0].contains("1026"));
            let view = net.fw.view();
            assert_eq!(view.len(), 2, "两条规则都须登记");
            assert!(view[0].id == 3 && view[0].ports[0].ok, "id 保号");
            assert!(view[1].id == 4 && !view[1].ports[0].ok);
            assert_eq!(view[1].ports[0].error.as_deref(), Some("端口 1026 为本服务保留"));
            assert_eq!(roundtrip(listen, b"respawn").await, b"respawn", "监听复活");
            assert_eq!(std::fs::read(&path).unwrap(), raw, "load/replay 零写盘");
            let extra = net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(extra_listen, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
                .expect("next add");
            assert_eq!(extra, 5, "next_id = max(5, 4+1) = 5");
            net.apply_remove(Kind::Forward, 3).ok();
            net.apply_remove(Kind::Forward, 4).ok();
            net.apply_remove(Kind::Forward, 5).ok();
        }
        echo.task.abort();
        harness::cleanup(&path);
    }

    // e) 目标进程不存在：add 成功、经代理 ≤3s 拒连（EOF）不 panic。
    #[tokio::test]
    async fn selftest_e_目标拒连不panic() {
        let listen = free_port().await;
        let dead = free_port().await; // 探测后从不监听
        let path = harness::net_path("fw_e");
        harness::cleanup(&path);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(Kind::Forward, loopback_spec(listen, dead), String::new(), Auth::None)
                .await
                .expect("add ok");
            assert!(rule_of(&net, id).ports[0].ok);
            let mut c = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)))
                .await
                .expect("proxy accepts");
            let mut buf = [0u8; 8];
            let got = timeout(Duration::from_secs(3), c.read(&mut buf)).await;
            assert!(
                matches!(got, Ok(Ok(0)) | Ok(Err(_))),
                "目标拒连须以 EOF/错误在 3s 内结束连接"
            );
            net.apply_remove(Kind::Forward, id).ok();
        }
        harness::cleanup(&path);
    }

    // f) 损坏字节文件：Store fail-soft 空表启动且文件字节未被改写
    //    （「损坏整档保真」上移为 Store 级关注点，此处按装配链断言）。
    #[tokio::test]
    async fn selftest_f_损坏文件保留() {
        let path = harness::net_path("fw_f");
        let bytes: &[u8] = b"{ not-json \x00\xff\xfe";
        std::fs::write(&path, bytes).expect("write corrupt");
        let (net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "fail-soft 不生恢复错误: {errs:?}");
        assert!(net.fw.view().is_empty(), "损坏文件须空表启动");
        assert_eq!(std::fs::read(&path).unwrap().as_slice(), bytes, "不得改写原文件");
        harness::cleanup(&path);
    }

    // g) :0 探测端口 + 两个独立注册表并发添加，全部成功且数据可往返。
    #[tokio::test]
    async fn selftest_g_探测端口并发添加() {
        let e1 = start_echo().await;
        let e2 = start_echo().await;
        let p1 = free_port().await;
        let p2 = free_port().await;
        let p3 = free_port().await;
        let path_a = harness::net_path("fw_g_a");
        let path_b = harness::net_path("fw_g_b");
        harness::cleanup(&path_a);
        harness::cleanup(&path_b);
        {
            let mut na = harness::empty_net(&path_a);
            let mut nb = harness::empty_net(&path_b);
            let ra = na
                .apply_add(Kind::Forward, loopback_spec(p1, e1.port), String::new(), Auth::None)
                .await
                .expect("fa r1");
            let rb = nb
                .apply_add(Kind::Forward, loopback_spec(p2, e2.port), String::new(), Auth::None)
                .await
                .expect("fb r1");
            let ra2 = na
                .apply_add(Kind::Forward, loopback_spec(p3, e1.port), String::new(), Auth::None)
                .await
                .expect("fa r2");
            assert!(ra == 1 && rb == 1, "两夹具各自从水位 1 起发");
            assert!(rule_of(&na, ra).ports[0].ok);
            assert!(rule_of(&nb, rb).ports[0].ok);
            assert!(rule_of(&na, ra2).ports[0].ok);
            assert_eq!(roundtrip(p1, b"one").await, b"one");
            assert_eq!(roundtrip(p2, b"two").await, b"two");
            assert_eq!(roundtrip(p3, b"three").await, b"three");
            na.apply_remove(Kind::Forward, ra).ok();
            na.apply_remove(Kind::Forward, ra2).ok();
            nb.apply_remove(Kind::Forward, rb).ok();
        }
        e1.task.abort();
        e2.task.abort();
        harness::cleanup(&path_a);
        harness::cleanup(&path_b);
    }

    // 冷登记：spec 身体缺失的记录 warn+跳过（不产生半吊子规则）；重复 id 保首。
    #[tokio::test]
    async fn 冷登记_身体缺spec_跳条_重复id保首() {
        let path = harness::net_path("fw_bodyless");
        harness::cleanup(&path);
        let doc = serde_json::json!({
            "version": 1,
            "next_id": 4,
            "rules": [
                {"id": 1, "kind": "forward", "spec": {"note_only": true}},
                fwd_record(2, &loopback_spec(19501, 19502)),
                fwd_record(2, &loopback_spec(19503, 19504)),
            ],
        });
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).expect("写夹具");
        let (net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "跳条/跳重不算恢复错误: {errs:?}");
        let view = net.fw.view();
        assert_eq!(view.len(), 1, "无身体记录跳过、重复 id 保首");
        assert_eq!(view[0].id, 2);
        assert_eq!(view[0].ports[0].listen, 19501, "保留首个记录");
        harness::cleanup(&path);
    }

    // h) ① 冷停用（F-2）：load_from_slice+replay_binds 后照常登记、视图 enabled=false、
    //    端口 ok=true（占位）、连接被拒（占口未听）；occupied() 继续认领；零写盘。
    #[tokio::test]
    async fn selftest_h_冷停用登记占口不监听() {
        let listen = free_port().await;
        let target = free_port().await; // 从不监听，仅作目标地址
        let path = harness::net_path("fw_h");
        harness::cleanup(&path);
        let spec = loopback_spec(listen, target);
        let doc = serde_json::json!({
            "version": 1,
            "next_id": 8,
            "rules": [fwd_record_gov(7, &spec, false, "冷停用")],
        });
        let raw = serde_json::to_vec(&doc).expect("组夹具档");
        std::fs::write(&path, &raw).expect("写夹具");
        let (net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "冷停用不生恢复错误: {errs:?}");
        let rule = rule_of(&net, 7);
        assert!(!rule.enabled, "视图回显 enabled=false");
        assert_eq!(rule.note, "冷停用", "视图回显 note");
        let json = serde_json::to_value(&rule).expect("视图序列化");
        assert_eq!(json["enabled"], false, "/forward JSON 必须携 enabled 字段");
        assert_eq!(json["note"], "冷停用", "/forward JSON 必须携 note 字段");
        assert!(json.get("binds").is_none(), "binds 内部形不得入视图 JSON");
        assert!(rule.ports[0].ok && rule.ports[0].error.is_none(), "占位 ok=true/error=None");
        assert!(
            TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)))
                .await
                .is_err(),
            "停用即拒连（未监听）"
        );
        assert!(
            net.fw.occupied().contains(&(BindMode::Loopback, listen)),
            "停用继续占口（D10）"
        );
        assert_eq!(std::fs::read(&path).unwrap(), raw, "load/replay 零写盘");
        harness::cleanup(&path);
    }

    // i) ② 运行期停用：口让位拒连、RuleState 保留、视图 enabled=false、
    //    occupied() 仍列该口；注册表侧零写盘（记录治理字段不动，落盘归 Todo 6）。
    #[tokio::test]
    async fn selftest_i_运行期停用保留占口() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = harness::net_path("fw_i");
        harness::cleanup(&path);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(listen, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
                .expect("add ok");
            assert_eq!(roundtrip(listen, b"live").await, b"live", "停用前在听");
            net.fw.set_enabled(id, false, &[]).await.expect("停用 ok");
            assert!(wait_refused(listen).await, "set_enabled 返回即已让位");
            let rule = rule_of(&net, id);
            assert!(!rule.enabled, "视图回显 enabled=false");
            assert!(rule.ports[0].ok && rule.ports[0].error.is_none(), "ok 标志原样保留");
            assert!(
                net.fw.occupied().contains(&(BindMode::Loopback, listen)),
                "occupied() 仍列该口"
            );
            assert!(
                Store::load(&path).records()[0].enabled,
                "注册表侧零写盘：net.json 记录 enabled 不变"
            );
            net.apply_remove(Kind::Forward, id).ok();
        }
        echo.task.abort();
        harness::cleanup(&path);
    }

    // j) ③ 重开=重展开重挂：多映射规则对两个不同目标，停用再重开后每个监听口
    //    仍命中自己的目标（钉死 binds-无-target 必须重展开的修复）。
    #[tokio::test]
    async fn selftest_j_重开重展开逐口对目标() {
        let a = start_tagged(b"TARGET-A").await;
        let b = start_tagged(b"TARGET-B").await;
        let l1 = free_port().await;
        let l2 = free_port().await;
        let path = harness::net_path("fw_j");
        harness::cleanup(&path);
        let spec = format!("127.0.0.1,[{l1},{l2}] => localhost,[{},{}]", a.port, b.port);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(Kind::Forward, spec.clone(), String::new(), Auth::None)
                .await
                .expect("add ok");
            assert_eq!(fetch(l1).await, b"TARGET-A", "初始挂接：口1→目标A");
            assert_eq!(fetch(l2).await, b"TARGET-B", "初始挂接：口2→目标B");
            net.fw.set_enabled(id, false, &[]).await.expect("停用 ok");
            assert!(wait_refused(l1).await && wait_refused(l2).await, "双口让位");
            net.fw.set_enabled(id, true, &[]).await.expect("重开 ok");
            let rule = rule_of(&net, id);
            assert!(rule.enabled, "重开整体 enabled=true");
            assert!(
                rule.ports.iter().all(|p| p.ok && p.error.is_none()),
                "逐映射完整恢复（两口均 ok=true、error=None）"
            );
            assert_eq!(rule.ports[0].target, format!("127.0.0.1:{}", a.port));
            assert_eq!(rule.ports[1].target, format!("127.0.0.1:{}", b.port));
            // 目标正确性核心：重挂后 l1 仍命中 A、l2 仍命中 B（串线即字节互异）。
            assert_eq!(fetch(l1).await, b"TARGET-A", "重挂后口1→目标A");
            assert_eq!(fetch(l2).await, b"TARGET-B", "重挂后口2→目标B");
            net.apply_remove(Kind::Forward, id).ok();
        }
        a.task.abort();
        b.task.abort();
        harness::cleanup(&path);
    }

    // k) ④ 重启保持后重开：persist 的停用记录经装配链冷登记（拒连），
    //    set_enabled(true) 物化为真实监听（note 保留）。
    #[tokio::test]
    async fn selftest_k_重启后冷停用可重开() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = harness::net_path("fw_k");
        harness::cleanup(&path);
        let spec = loopback_spec(listen, echo.port);
        let doc = serde_json::json!({
            "version": 1,
            "next_id": 2,
            "rules": [fwd_record_gov(1, &spec, false, "重启重开")],
        });
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).expect("写夹具");
        let (mut net, errs) = harness::assemble(&path).await;
        assert!(errs.is_empty(), "冷停用不生恢复错误: {errs:?}");
        assert!(!rule_of(&net, 1).enabled, "重启后视图仍 enabled=false");
        assert!(wait_refused(listen).await, "重启后首段拒连（冷形态）");
        net.fw.set_enabled(1, true, &[]).await.expect("重启后重开 ok");
        let rule = rule_of(&net, 1);
        assert!(rule.enabled && rule.ports[0].ok, "重开物化为真实监听");
        assert_eq!(rule.note, "重启重开", "重开重建保留 note");
        assert_eq!(roundtrip(listen, b"woken").await, b"woken", "经代理字节往返");
        net.apply_remove(Kind::Forward, 1).ok();
        echo.task.abort();
        harness::cleanup(&path);
    }

    // l) ⑤ 停用期间互斥：本表同口 add 被拒（占口保留）、保留口政策不变；
    //    失败注入：重开时对侧占用 → 逐口 ok:false+中文错误、仍 enabled、不 panic。
    #[tokio::test]
    async fn selftest_l_停用期互斥与重开失败回显() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = harness::net_path("fw_l");
        harness::cleanup(&path);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(listen, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
                .expect("add ok");
            net.fw.set_enabled(id, false, &[]).await.expect("停用 ok");
            match net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(listen, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
            {
                Ok(extra) => panic!("停用期间重复监听被意外接受: id {extra}"),
                Err(e) => assert_eq!(e, format!("监听地址 localhost:{listen} 已被占用")),
            }
            match net
                .apply_add(
                    Kind::Forward,
                    loopback_spec(1026, echo.port),
                    String::new(),
                    Auth::None,
                )
                .await
            {
                Ok(extra) => panic!("1026 被意外接受: id {extra}"),
                Err(e) => assert_eq!(e, "端口 1026 为本服务保留"),
            }
            assert_eq!(net.fw.view().len(), 1, "被拒 add 不得登记");
            net.fw.set_enabled(id, true, &[listen])
                .await
                .expect("重开调用本身成功（逐口失败非整体 Err）");
            let rule = rule_of(&net, id);
            assert!(rule.enabled, "部分失败规则整体仍 enabled=true");
            assert!(!rule.ports[0].ok, "对侧占用口 ok:false");
            assert_eq!(
                rule.ports[0].error.as_deref(),
                Some(format!("监听端口 {listen} 已被反向代理占用")).as_deref()
            );
            assert!(net.fw.occupied().is_empty(), "重开失败释放占口（ok:false 不占位）");
            net.apply_remove(Kind::Forward, id).ok();
        }
        echo.task.abort();
        harness::cleanup(&path);
    }

    // m) ⑥ toggle 轮换端到端：反复 off/on 后删除，net.json 水位不回退、
    //    id 永不复用（重加拿新号且可往返）。
    #[tokio::test]
    async fn selftest_m_toggle轮换id不复用() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = harness::net_path("fw_m");
        harness::cleanup(&path);
        let spec = loopback_spec(listen, echo.port);
        {
            let mut net = harness::empty_net(&path);
            let id = net
                .apply_add(Kind::Forward, spec.clone(), String::new(), Auth::None)
                .await
                .expect("add ok");
            for round in 0..3u32 {
                net.fw.set_enabled(id, false, &[]).await.expect("off");
                net.fw.set_enabled(id, true, &[]).await.expect("on");
                let payload = format!("r{round}");
                assert_eq!(
                    roundtrip(listen, payload.as_bytes()).await,
                    payload.as_bytes(),
                    "churn 第 {round} 轮后仍可往返"
                );
            }
            net.apply_remove(Kind::Forward, id).expect("remove ok");
            let bytes = std::fs::read(&path).expect("读 net.json");
            let mark = br#""next_id": 2"#;
            assert!(
                bytes.windows(mark.len()).any(|w| w == mark),
                "轮换+删除后水位仍是 2（不回退）"
            );
            let reload = Store::load(&path);
            assert!(reload.records().is_empty(), "记录已删光");
            assert_eq!(reload.next_id(), 2, "水位不随记录删除回退");
            let again = net
                .apply_add(Kind::Forward, spec, String::new(), Auth::None)
                .await
                .expect("重加");
            assert_eq!(again, 2, "id 永不复用：toggle 轮换不吃水位");
            assert_eq!(roundtrip(listen, b"reborn").await, b"reborn");
            net.apply_remove(Kind::Forward, again).ok();
        }
        echo.task.abort();
        harness::cleanup(&path);
    }
}
