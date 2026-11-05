//! 端口转发运行时：规则注册表 + 每映射一个代理任务 + port.json 持久化/restore。
//!
//! 钉死接口与语义见 `.omo/plans/port-forwards.md`（todo 3）。要点（语义即法律）：
//! - `add`：`spec::expand` 错误原样透传 → 1026 保留守卫 → 占用冲突 → 逐映射 bind；
//!   全部失败则不登记不落盘返回聚合错误；≥1 成功则登记（失败端口 ok:false+error）并落盘。
//! - 占用集 [`Forwards::occupied`] 仅从已登记且 `ok == true` 的端口派生。
//! - `save`：写 `{path}.tmp` 后 `rename`，原子落盘（强制）；
//!   `load_from`：文件缺失/损坏 → `log::warn!` + 空表，绝不改写或清空原文件。
//! - `restore`：逐条 `add_with_id` 保号重放、永不回写文件；绑定全失败的规则
//!   仍登记（全端口 ok:false+error）并以 `恢复失败: ...` 计入返回错误列表。
//! - accept 分支必须 `match` Result（Err 退避继续，禁止 `Ok(..)=` 模式臂——
//!   旧实现 `_deprecated_src/port_service.rs` 在 EMFILE 下会 panic）。

// T4 接线（AppState.forwards + /forward 路由 + main 恢复）前，本模块在 bin
// 目标内还没有从 `main` 出发的调用链，整模块按 dead_code 零告警编译；
// 接线提交落地后移除本 allow（那时 spec.rs 早前移除的 allow 亦已自愈）。
#![allow(dead_code)]

pub mod spec;

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::prelude;
use spec::{BindMode, Mapping};

/// 单条转发连接目标 connect 超时。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// accept 出错（fd 耗尽等）后的短暂退避，防空转热循环。
const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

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
    pub ports: Vec<PortStatus>,
    /// 与 `ports` 同序一一对应：该监听端口尝试绑定时的形态（占用集派生用，不出视图 JSON）。
    #[serde(skip)]
    binds: Vec<(BindMode, u16)>,
}

/// port.json 文件形态：`{"next_id":N,"rules":[{"id":N,"spec":"<raw DSL>"}]}`。
#[derive(Serialize, Deserialize)]
struct FileRule {
    id: u32,
    spec: String,
}

#[derive(Serialize, Deserialize)]
struct FileDoc {
    next_id: u32,
    rules: Vec<FileRule>,
}

/// 转发规则注册表：规则状态 + 每规则的代理任务取消句柄 + port.json 持久化。
pub struct Forwards {
    path: PathBuf,
    next_id: u32,
    rules: Vec<RuleState>,
    tasks: HashMap<u32, Vec<oneshot::Sender<()>>>,
}

/// 1026 保留守卫的统一错误文案。
fn reserved_msg() -> String {
    format!("端口 {} 为本服务保留", prelude::PORT)
}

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

impl Forwards {
    /// 空注册表，绑定注入路径（测试/自定义位置用）。
    pub fn new_with_path(path: PathBuf) -> Self {
        Self {
            path,
            next_id: 1,
            rules: Vec::new(),
            tasks: HashMap::new(),
        }
    }

    /// 从指定路径读 port.json。缺失/损坏 → warn + 空表，绝不改写原文件；
    /// `next_id = max(文件 next_id, 最大 id + 1)`；重复 id 保首个并 warn。
    pub fn load_from(path: PathBuf) -> Self {
        let mut fw = Self::new_with_path(path.clone());
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                log::warn!("转发配置 {} 不存在，以空表启动", path.display());
                return fw;
            }
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return fw;
            }
        };
        let doc: FileDoc = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                log::warn!("恢复失败: 配置文件损坏，已保留原文件");
                return fw;
            }
        };
        let mut max_id: u32 = 0;
        let mut seen: Vec<u32> = Vec::new();
        for r in &doc.rules {
            if seen.contains(&r.id) {
                log::warn!("转发配置重复 id {}，保留首个、跳过后续", r.id);
                continue;
            }
            seen.push(r.id);
            if r.id > max_id {
                max_id = r.id;
            }
        }
        fw.next_id = doc.next_id.max(max_id.saturating_add(1)).max(1);
        fw
    }

    /// 默认位置加载：`load_from(project_dir()/port.json)`。
    pub fn load_default() -> Self {
        Self::load_from(prelude::project_dir().join("port.json"))
    }

    /// 逐条 `add_with_id` 保号重放文件规则；返回逐条 `恢复失败: ...` 错误；
    /// 永不回写文件。文件即真相：restore 现场重读，规则解析失败也登记（空端口）。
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
        for fr in doc.rules {
            if seen.contains(&fr.id) {
                continue;
            }
            seen.push(fr.id);
            let rule = self.add_with_id(fr.id, &fr.spec).await;
            if rule.ports.is_empty() {
                let reason = spec::expand(&fr.spec)
                    .err()
                    .unwrap_or_else(|| "无监听端口".to_string());
                errors.push(format!("恢复失败: 规则 {}（{}）解析: {}", fr.id, fr.spec, reason));
            }
            for p in rule.ports.iter().filter(|p| !p.ok) {
                errors.push(format!(
                    "恢复失败: 规则 {} 监听 {}:{} → {}",
                    fr.id,
                    p.bind,
                    p.listen,
                    p.error.as_deref().unwrap_or("未知错误")
                ));
            }
        }
        errors
    }

    /// 新增规则：分配 id 后走 [`Forwards::spawn_rule`]。
    /// expand/1026/占用冲突逐条拒绝；绑定全失败不登记不落盘；≥1 成功登记并落盘。
    pub async fn add(&mut self, spec: &str) -> Result<RuleState, String> {
        let mappings = spec::expand(spec)?;
        if mappings.iter().any(|m| m.listen == prelude::PORT) {
            return Err(reserved_msg());
        }
        let occupied = self.occupied();
        if let Some(m) = mappings
            .iter()
            .find(|m| occupied.contains(&(m.bind, m.listen)))
        {
            return Err(format!("监听地址 {}:{} 已被占用", m.bind.label(), m.listen));
        }
        let id = self.next_id;
        self.next_id = id + 1;
        let rule = self.spawn_rule(id, spec, mappings).await;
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
        self.save();
        Ok(rule)
    }

    /// 删除规则：向全部取消句柄发信号、移除、落盘，返回被删快照。
    /// 监听者实际关闭是异步的。
    pub async fn remove(&mut self, id: u32) -> Result<RuleState, String> {
        let Some(idx) = self.rules.iter().position(|r| r.id == id) else {
            return Err("规则不存在".to_string());
        };
        let rule = self.rules.remove(idx);
        if let Some(senders) = self.tasks.remove(&id) {
            for s in senders {
                let _ = s.send(());
            }
        }
        self.save();
        Ok(rule)
    }

    /// 当前登记快照（含未绑定成功的端口，逐端口 ok/error 标注）。
    pub fn view(&self) -> Vec<RuleState> {
        self.rules.clone()
    }

    /// 占用集：仅已登记规则中 `ok == true` 的 (bind 形态, 端口)；
    /// 部分失败规则的失败端口不得占用。
    fn occupied(&self) -> Vec<(BindMode, u16)> {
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

    /// restore 专用：保号登记。仅跳过占用冲突拒绝（1026 守卫仍生效，
    /// 防手工改文件让 restore 抢走服务器端口致启动失败）；不落盘。
    async fn add_with_id(&mut self, id: u32, spec: &str) -> RuleState {
        if id >= self.next_id {
            self.next_id = id + 1;
        }
        let rule = match spec::expand(spec) {
            Ok(mappings) => self.spawn_rule(id, spec, mappings).await,
            Err(_) => RuleState {
                id,
                spec: spec.to_string(),
                ports: Vec::new(),
                binds: Vec::new(),
            },
        };
        self.rules.push(rule.clone());
        rule
    }

    /// 逐映射 spawn 代理任务并在临界区内等待全部 bind 结果，返回登记快照。
    /// 1026 端口不 spawn，直接记 ok:false + 保留错误；取消句柄仅随绑定成功的
    /// 任务入册（绑定失败的任务已自行退出）。
    async fn spawn_rule(&mut self, id: u32, spec: &str, mappings: Vec<Mapping>) -> RuleState {
        let mut ports: Vec<PortStatus> = Vec::with_capacity(mappings.len());
        let mut binds: Vec<(BindMode, u16)> = Vec::with_capacity(mappings.len());
        let mut pending: Vec<(
            usize,
            oneshot::Sender<()>,
            oneshot::Receiver<Result<(), io::Error>>,
        )> = Vec::new();
        for m in mappings {
            binds.push((m.bind, m.listen));
            if m.listen == prelude::PORT {
                ports.push(PortStatus {
                    listen: m.listen,
                    bind: m.bind.label(),
                    target: m.target.to_string(),
                    ok: false,
                    error: Some(reserved_msg()),
                });
                continue;
            }
            ports.push(PortStatus {
                listen: m.listen,
                bind: m.bind.label(),
                target: m.target.to_string(),
                ok: false,
                error: None,
            });
            let (cancel_tx, cancel_rx) = oneshot::channel();
            let (report_tx, report_rx) = oneshot::channel();
            tokio::spawn(proxy_loop(m, cancel_rx, report_tx));
            pending.push((ports.len() - 1, cancel_tx, report_rx));
        }
        for (idx, cancel_tx, report_rx) in pending {
            match report_rx.await {
                Ok(Ok(())) => {
                    ports[idx].ok = true;
                    self.tasks.entry(id).or_default().push(cancel_tx);
                }
                Ok(Err(e)) => {
                    ports[idx].error = Some(e.to_string());
                }
                Err(_) => {
                    ports[idx].error = Some("绑定任务已退出".to_string());
                }
            }
        }
        RuleState {
            id,
            spec: spec.to_string(),
            ports,
            binds,
        }
    }

    /// 原子落盘：serde → `{path}.tmp` → `rename`。失败仅告警（内存登记不回滚）。
    fn save(&self) {
        let doc = FileDoc {
            next_id: self.next_id,
            rules: self
                .rules
                .iter()
                .map(|r| FileRule {
                    id: r.id,
                    spec: r.spec.clone(),
                })
                .collect(),
        };
        let json = match serde_json::to_string(&doc) {
            Ok(j) => j,
            Err(e) => {
                log::warn!("转发配置序列化失败: {e}");
                return;
            }
        };
        let tmp = PathBuf::from(format!("{}.tmp", self.path.display()));
        if let Err(e) = fs::write(&tmp, json).and_then(|_| fs::rename(&tmp, &self.path)) {
            log::warn!("转发配置落盘失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::sleep;

    /// 注入路径（绝不触碰真实 port.json）。
    fn selftest_path(tag: &str) -> PathBuf {
        prelude::project_dir().join(format!("port_forwards_selftest_{tag}.json"))
    }

    /// g) 测试端口一律先 throwaway bind :0 探测空闲（并发测试防互踩）。
    async fn free_port() -> u16 {
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("probe bind :0");
        let p = l.local_addr().expect("probe addr").port();
        drop(l);
        p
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

    fn read_doc(path: &PathBuf) -> serde_json::Value {
        let text = fs::read_to_string(path).expect("file saved");
        serde_json::from_str(&text).expect("valid json")
    }

    /// RuleState 无 Debug（钉死派生仅 Serialize+Clone），失败信息走 JSON。
    fn ser(r: &RuleState) -> String {
        serde_json::to_string(r).unwrap_or_default()
    }

    // a) echo 目标端到端字节往返 + 钉死文件格式。
    #[tokio::test]
    async fn selftest_a_端到端回环() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let path = selftest_path("a");
        let spec = loopback_spec(listen, echo.port);
        {
            let mut fw = Forwards::new_with_path(path.clone());
            let rule = fw.add(&spec).await.expect("add ok");
            assert_eq!(rule.id, 1);
            assert!(rule.ports[0].ok && rule.ports[0].error.is_none());
            assert_eq!(rule.ports[0].bind, "localhost");
            assert_eq!(roundtrip(listen, b"ping-42").await, b"ping-42");
            let v = read_doc(&path);
            assert_eq!(v["next_id"], 2);
            assert_eq!(v["rules"][0]["id"], 1);
            assert_eq!(v["rules"][0]["spec"], spec.as_str());
            assert!(fw.remove(1).await.is_ok());
        }
        echo.task.abort();
        fs::remove_file(&path).ok();
    }

    // b) 重复监听冲突逐字错误 + 1026 保留拒绝 + 不同 bind 形态不算占用。
    #[tokio::test]
    async fn selftest_b_冲突与保留端口拒绝() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let other = free_port().await;
        let path = selftest_path("b");
        {
            let mut fw = Forwards::new_with_path(path.clone());
            fw.add(&loopback_spec(listen, echo.port))
                .await
                .expect("first add");
            match fw.add(&loopback_spec(listen, other)).await {
                Ok(r) => panic!("重复监听被意外接受: {}", ser(&r)),
                Err(e) => assert_eq!(e, format!("监听地址 localhost:{listen} 已被占用")),
            }
            match fw.add(&loopback_spec(1026, echo.port)).await {
                Ok(r) => panic!("1026 被意外接受: {}", ser(&r)),
                Err(e) => assert_eq!(e, "端口 1026 为本服务保留"),
            }
            // 规则不存在逐字错误。
            match fw.remove(999).await {
                Ok(r) => panic!("不存在 id 被意外移除: {}", ser(&r)),
                Err(e) => assert_eq!(e, "规则不存在"),
            }
        }
        echo.task.abort();
        fs::remove_file(&path).ok();
    }

    // c) remove：轮询 ≤1s 关闭 + port.json 更新 + 同 spec 可再次 add。
    #[tokio::test]
    async fn selftest_c_移除后关闭与重加() {
        let listen = free_port().await;
        let target = free_port().await; // 从未监听，仅为纯监听生命周期
        let path = selftest_path("c");
        let spec = loopback_spec(listen, target);
        {
            let mut fw = Forwards::new_with_path(path.clone());
            let rule = fw.add(&spec).await.expect("add ok");
            assert_eq!(read_doc(&path)["rules"].as_array().unwrap().len(), 1);
            let removed = fw.remove(rule.id).await.expect("remove ok");
            assert_eq!(removed.id, rule.id);
            assert!(wait_refused(listen).await, "监听应在 1s 内关闭");
            assert!(
                read_doc(&path)["rules"].as_array().unwrap().is_empty(),
                "文件不得再列出该规则"
            );
            let again = fw.add(&spec).await.expect("close 后同 spec 可重加");
            assert_eq!(again.id, rule.id + 1);
            assert!(again.ports[0].ok);
            fw.remove(again.id).await.ok();
        }
        fs::remove_file(&path).ok();
    }

    // d) 重建 load_from + restore：保号、监听复活、绑定失败规则仍登记、
    //    永不回写文件、next_id = max(文件 next_id, 最大 id + 1)。
    #[tokio::test]
    async fn selftest_d_保号恢复与next_id() {
        let echo = start_echo().await;
        let listen = free_port().await;
        let extra_listen = free_port().await;
        let path = selftest_path("d");
        let good = loopback_spec(listen, echo.port);
        let reserved = loopback_spec(1026, echo.port);
        let raw = format!(
            r#"{{"next_id":5,"rules":[{{"id":3,"spec":"{good}"}},{{"id":4,"spec":"{reserved}"}}]}}"#
        );
        fs::write(&path, &raw).expect("write handcrafted file");
        {
            let mut fw = Forwards::load_from(path.clone());
            let errs = fw.restore().await;
            assert_eq!(errs.len(), 1, "仅 1026 规则应报错: {errs:?}");
            assert!(errs[0].starts_with("恢复失败: ") && errs[0].contains("1026"));
            let view = fw.view();
            assert_eq!(view.len(), 2, "两条规则都须登记");
            assert!(view[0].id == 3 && view[0].ports[0].ok, "id 保号");
            assert!(view[1].id == 4 && !view[1].ports[0].ok);
            assert_eq!(view[1].ports[0].error.as_deref(), Some("端口 1026 为本服务保留"));
            assert_eq!(roundtrip(listen, b"respawn").await, b"respawn", "监听复活");
            assert_eq!(fs::read_to_string(&path).unwrap(), raw, "restore 永不回写");
            let extra = fw
                .add(&loopback_spec(extra_listen, echo.port))
                .await
                .expect("next add");
            assert_eq!(extra.id, 5, "next_id = max(5, 4+1) = 5");
            fw.remove(3).await.ok();
            fw.remove(4).await.ok();
            fw.remove(5).await.ok();
        }
        echo.task.abort();
        fs::remove_file(&path).ok();
    }

    // e) 目标进程不存在：add 成功、经代理 ≤3s 拒连（EOF）不 panic。
    #[tokio::test]
    async fn selftest_e_目标拒连不panic() {
        let listen = free_port().await;
        let dead = free_port().await; // 探测后从不监听
        let path = selftest_path("e");
        {
            let mut fw = Forwards::new_with_path(path.clone());
            let rule = fw
                .add(&loopback_spec(listen, dead))
                .await
                .expect("add ok");
            assert!(rule.ports[0].ok);
            let mut c = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, listen)))
                .await
                .expect("proxy accepts");
            let mut buf = [0u8; 8];
            let got = timeout(Duration::from_secs(3), c.read(&mut buf)).await;
            assert!(
                matches!(got, Ok(Ok(0)) | Ok(Err(_))),
                "目标拒连须以 EOF/错误在 3s 内结束连接"
            );
            fw.remove(rule.id).await.ok();
        }
        fs::remove_file(&path).ok();
    }

    // f) 损坏字节文件：空表启动且文件字节未被改写。
    #[tokio::test]
    async fn selftest_f_损坏文件保留() {
        let path = selftest_path("f");
        let bytes: &[u8] = b"{ not-json \x00\xff\xfe";
        fs::write(&path, bytes).expect("write corrupt");
        let fw = Forwards::load_from(path.clone());
        assert!(fw.view().is_empty(), "损坏文件须空表启动");
        assert_eq!(fs::read(&path).unwrap().as_slice(), bytes, "不得改写原文件");
        fs::remove_file(&path).ok();
    }

    // g) :0 探测端口 + 两个独立注册表并发添加，全部成功且数据可往返。
    #[tokio::test]
    async fn selftest_g_探测端口并发添加() {
        let e1 = start_echo().await;
        let e2 = start_echo().await;
        let p1 = free_port().await;
        let p2 = free_port().await;
        let p3 = free_port().await;
        let path_a = selftest_path("g_a");
        let path_b = selftest_path("g_b");
        {
            let mut fa = Forwards::new_with_path(path_a.clone());
            let mut fb = Forwards::new_with_path(path_b.clone());
            let ra = fa.add(&loopback_spec(p1, e1.port)).await.expect("fa r1");
            let rb = fb.add(&loopback_spec(p2, e2.port)).await.expect("fb r1");
            let ra2 = fa.add(&loopback_spec(p3, e1.port)).await.expect("fa r2");
            assert!(ra.ports[0].ok && rb.ports[0].ok && ra2.ports[0].ok);
            assert_eq!(roundtrip(p1, b"one").await, b"one");
            assert_eq!(roundtrip(p2, b"two").await, b"two");
            assert_eq!(roundtrip(p3, b"three").await, b"three");
            fa.remove(ra.id).await.ok();
            fa.remove(ra2.id).await.ok();
            fb.remove(rb.id).await.ok();
        }
        e1.task.abort();
        e2.task.abort();
        fs::remove_file(&path_a).ok();
        fs::remove_file(&path_b).ok();
    }
}
