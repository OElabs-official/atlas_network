//! 单聚合锁的净体（D8）：转发/反代两注册表与唯一 Store 装进同一把锁挂上 AppState。
//!
//! 编排纪律（`.omo/plans/net-conf-merge.md` Todo 3/6）：
//! - 写路径唯一入口 = `Net::apply_add` / `apply_remove` / [`Net::apply_toggle`] /
//!   [`Net::apply_set_auth`]：注册表校验/动作先行（跨表占用互查 = 同锁直读对侧
//!   投影），记录变更与 `Store::persist` 随后；注册表不再自行落盘。
//! - id 唯一来源 = `Store::alloc_id()`（签发即入水位，D1）；注册表私有计数器已退役。
//! - 落盘失败仅 warn 不回滚内存登记（镜像旧注册表 save 语义，API 行为逐字节不变；
//!   `apply_add`/`apply_toggle`/`apply_set_auth` 三处同一策略=warn+2xx 分歧窗口）。
//! - toggle/改认证（`apply_toggle`/`apply_set_auth`）：锁内「注册表动作（即校验，
//!   未知/错 kind id 在此出 `规则不存在` 中文 404 域）→ 记录治理字段写回 → persist」；
//!   转发侧运行期动作（`fw.set_enabled`，含锁内让位确认）在返回前完成，回 `None`；
//!   反代侧 spawner 属主的优雅停/重挂（TlsSpawner ⟂ Net 锁正交）**不在锁内做**，
//!   以 [`GovChange`] 回给 handler 出锁编排（停→让位确认→重挂→单次退避→500）。

use std::path::PathBuf;

use serde_json::json;

use super::{Auth, Kind, NetRecord, Store};
use crate::http_proxy::{GovChange, Proxies};
use crate::port_forwards::Forwards;

/// 网络面聚合：唯一 Store + 两运行期注册表（AppState 持 `tokio::sync::Mutex<Net>`
/// 单锁；跨表占用互查与组合落盘一次锁内完成，规则变更频率极低、单锁串行代价可忽略）。
pub struct Net {
    /// net.json 唯一真相源（记录全集 + id 水位；persist 只在 apply_* 内调用）。
    pub(crate) store: Store,
    /// 转发注册表（运行期投影）。
    pub(crate) fw: Forwards,
    /// 反代注册表（运行期投影；内建 peer 快照槽已废除，对端占用改同锁直读）。
    pub(crate) px: Proxies,
    /// 落盘路径（Store 的文件格式逻辑保持纯函数——路径由聚合持有）。
    pub(crate) net_path: PathBuf,
}

impl Net {
    /// 装配空载 Net（openai 降级态测试等的占位夹具；不读盘、不落盘）。
    #[cfg(test)]
    pub(crate) fn empty_over(path: PathBuf) -> Self {
        Self { store: Store::empty(), fw: Forwards::new(), px: Proxies::new(), net_path: path }
    }

    /// 新增规则：Store 签发 id → 注册表带闸登记（跨表占用 = 对侧投影入参）→
    /// 记录入集 → persist。注册表拒绝则记录不落、水位不回退（id 永不复用）。
    /// 返回签发 id；错误为注册表中文文案（api 原样 400）。
    pub(crate) async fn apply_add(
        &mut self,
        kind: Kind,
        dsl: String,
        note: String,
        auth: Auth,
    ) -> Result<u32, String> {
        let id = self.store.alloc_id();
        match kind {
            Kind::Forward => {
                let px_taken = self.px.occupied_ports();
                // note 直传登记投影（add 期回显/重开保留载体），记录侧持原值。
                self.fw.add_gated(id, &dsl, &note, &px_taken).await?;
            }
            Kind::Proxy => {
                let fw_taken: Vec<u16> =
                    self.fw.occupied().into_iter().map(|(_, p)| p).collect();
                // auth 枚举直传注册表（全链唯一 bool 映射点在 proxy.rs into_spawner，
                // D13）；note 按值入瞬入参形，记录侧仍持原值（低频路径、一次 clone）。
                self.px.add_gated(id, &dsl, auth, note.clone(), &fw_taken)?;
            }
        }
        let record =
            NetRecord { id, kind, spec: json!({ "spec": dsl }), enabled: true, note, auth };
        self.store.push(record);
        self.persist_warn();
        Ok(id)
    }

    /// 删除规则：注册表摘除先行（不存在 → `规则不存在` 中文错误原样上抛，api 出 404），
    /// 记录随摘 → persist。
    pub(crate) fn apply_remove(&mut self, kind: Kind, id: u32) -> Result<(), String> {
        match kind {
            Kind::Forward => {
                self.fw.remove(id)?;
            }
            Kind::Proxy => {
                self.px.remove(id)?;
            }
        }
        if self.store.remove_record(id).is_none() {
            log::warn!("net 记录 {id} 与注册表不一致（已随注册表摘除）");
        }
        self.persist_warn();
        Ok(())
    }

    /// 运行时启停（Todo 6）：注册表动作先行（即校验：id 不存在 / kind 域不符 →
    /// 中文 `规则不存在` 上抛，api 出 404，记录与磁盘零触碰），记录 enabled 写回
    /// + persist 随后（失败 warn 不回滚，同 `apply_add` 分歧窗口语义）。
    /// - 转发：`fw.set_enabled` 锁内 await（Term 拆除自带 ≤1s 让位确认；重开走
    ///   spec 重展开重挂，对侧占用 = 同锁直读反代投影），完成回 `Ok(None)`。
    /// - 反代：`px.set_governance` 只改在记忆记录并回挂接动作；spawner 优雅停/
    ///   重挂由 handler 出锁按 [`GovChange`] 编排（本函数零 spawner 触点）。
    pub(crate) async fn apply_toggle(
        &mut self,
        kind: Kind,
        id: u32,
        enabled: bool,
    ) -> Result<Option<GovChange>, String> {
        let change = match kind {
            Kind::Forward => {
                let px_taken = self.px.occupied_ports();
                self.fw.set_enabled(id, enabled, &px_taken).await?;
                None
            }
            Kind::Proxy => Some(self.px.set_governance(id, Some(enabled), None)?),
        };
        self.store.set_governance(id, Some(enabled), None);
        self.persist_warn();
        Ok(change)
    }

    /// 反代改认证方式（Todo 6）：auth 是反代专有治理字段——转发记录 → 中文
    /// `转发规则不适用 auth`（api 出 400，与 404 域文案以「不含不存在」区分）；
    /// id 不存在 / 反代注册表缺条 → `规则不存在`（404）。挂接动作编排同
    /// [`Net::apply_toggle`] 反代侧（冷规则改 auth 回 `NoChange`，下次挂接携带新值）。
    pub(crate) fn apply_set_auth(
        &mut self,
        id: u32,
        auth: Auth,
    ) -> Result<Option<GovChange>, String> {
        if self.store.record(id).is_some_and(|r| r.kind == Kind::Forward) {
            return Err("转发规则不适用 auth（启停用 /forward/toggle）".to_string());
        }
        let change = self.px.set_governance(id, None, Some(auth))?;
        self.store.set_governance(id, None, Some(auth));
        self.persist_warn();
        Ok(Some(change))
    }

    /// 落盘失败仅告警（内存登记不回滚，镜像旧注册表 save 语义）。
    fn persist_warn(&self) {
        if let Err(e) = self.store.persist(&self.net_path) {
            log::warn!("{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_proxy::{ProxyEvent, Proxies};
    use crate::net_store::harness;
    use crate::net_store::migrator::{migrate_if_needed, Outcome};
    use std::fs;
    use tokio::io::AsyncWriteExt;

    /// 验收②'：apply_toggle/apply_set_auth 的 Net 层直测（不经 HTTP、记录型 spawner 缝）
    /// ——Reattach/Detach/Attach/NoChange 四类映射 + 记录写回 + 落盘 + 404/错 kind 域。
    #[tokio::test]
    async fn 治理toggle_反代四类动作映射与落库() {
        let path = harness::net_path("gov_px");
        harness::cleanup(&path);
        let (sink, spawner) = harness::recorder();
        let mut net = harness::net_with_px(&path, Proxies::with_spawner(spawner));
        let outer = harness::free_port().await;
        let id = net
            .apply_add(Kind::Proxy, format!("1.2.3.4:80:{outer}"), "冷启动".into(), Auth::None)
            .await
            .expect("add ok");
        assert_eq!(sink.lock().expect("sink").len(), 1, "add 发一条 Start");
        // ① 热停用 → Detach；set_governance 自身零 spawner 触点。
        let ch = net.apply_toggle(Kind::Proxy, id, false).await.expect("off ok");
        assert!(matches!(ch, Some(GovChange::Detach { outer: o }) if o == outer), "{ch:?}");
        assert_eq!(sink.lock().expect("sink").len(), 1, "治理变更不发事件（编排属主在 handler）");
        assert!(!net.store.records()[0].enabled, "记录 enabled 写回");
        // ② 重开 → Attach。
        let ch = net.apply_toggle(Kind::Proxy, id, true).await.expect("on ok");
        assert!(matches!(ch, Some(GovChange::Attach { outer: o }) if o == outer), "{ch:?}");
        // ③ 同值 toggle → NoChange。
        let ch = net.apply_toggle(Kind::Proxy, id, true).await.expect("noop ok");
        assert_eq!(ch, Some(GovChange::NoChange));
        // ④ 热改 auth → Reattach；编排重挂半区（reattach）Start 携带新 auth。
        let ch = net.apply_set_auth(id, Auth::Portal).expect("set_auth ok");
        assert!(matches!(ch, Some(GovChange::Reattach { outer: o }) if o == outer), "{ch:?}");
        net.px.reattach(id).expect("重挂缝投递");
        let evs = sink.lock().expect("sink").clone();
        assert!(
            matches!(&evs[1], ProxyEvent::Start { outer: o, auth: Auth::Portal, .. } if *o == outer),
            "重挂事件携带 portal: {:?}",
            evs[1]
        );
        // ⑤ 冷改 auth → NoChange（值入库，下次挂接携带）。
        net.apply_toggle(Kind::Proxy, id, false).await.expect("off2 ok");
        let ch = net.apply_set_auth(id, Auth::None).expect("冷改 ok");
        assert_eq!(ch, Some(GovChange::NoChange));
        // 错误域：未知 id（toggle/set_auth）与错 kind 域（转发面打反代 id）皆中文 404 文案。
        let e = net.apply_toggle(Kind::Proxy, 999, false).await.expect_err("未知 id 须 Err");
        assert!(e.contains("不存在"), "{e}");
        let e = net.apply_set_auth(999, Auth::None).expect_err("未知 id set_auth 须 Err");
        assert!(e.contains("不存在"), "{e}");
        let e = net.apply_toggle(Kind::Forward, id, false).await.expect_err("错 kind 域须 Err");
        assert!(e.contains("不存在"), "{e}");
        // 真相源回盘：重载后终态 = disabled + none + note 保真；pretty 字节钉。
        let re = Store::load(&path);
        let r = re.records().iter().find(|r| r.id == id).expect("记录在案");
        assert!(!r.enabled);
        assert_eq!(r.auth, Auth::None);
        assert_eq!(r.note, "冷启动");
        let raw = fs::read_to_string(&path).expect("已落盘");
        assert!(raw.contains("\"enabled\": false") && raw.contains("\"auth\": \"none\""), "{raw}");
        harness::cleanup(&path);
    }

    /// 验收②'（转发侧）：apply_toggle 锁内完成（回 None）、停用让位+占口保留、
    /// 重开 spec 重展开真实恢复（定标应答器证据）、set_auth 对转发记录出 400 域。
    #[tokio::test]
    async fn 治理toggle_转发停用让位_重开重展开真实恢复() {
        let path = harness::net_path("gov_fw");
        harness::cleanup(&path);
        let mut net = harness::empty_net(&path);
        let listen = harness::free_port().await;
        let target = harness::free_port().await;
        // 定标应答器：每连接应答 TAG（串线时字节可辨；探针连接也占用应答、逐条独立）。
        let resp = tokio::spawn(async move {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", target)).await.expect("应答绑定");
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    let _ = s.write_all(b"GOV-TAG\n").await;
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                });
            }
        });
        let id = net
            .apply_add(
                Kind::Forward,
                format!("127.0.0.1,[{listen}] => localhost,[{target}]"),
                "备注A".into(),
                Auth::None,
            )
            .await
            .expect("add ok");
        let probe = |net: &Net| {
            std::net::TcpStream::connect(("127.0.0.1", net.fw.view()[0].ports[0].listen)).is_ok()
        };
        assert!(probe(&net), "首挂即听");
        // 停用：锁内 Term+让位确认，返回即拒连；ok 保留（占口未听，D10）。
        let ch = net.apply_toggle(Kind::Forward, id, false).await.expect("off ok");
        assert!(ch.is_none(), "转发侧无锁外编排动作");
        assert!(!probe(&net), "set_enabled 返回时已让位");
        let view = net.fw.view();
        assert!(!view[0].enabled && view[0].ports[0].ok && view[0].note == "备注A");
        // 停用期同口 add 拒（自表闸）——占口语义延伸断言。
        let e = net
            .apply_add(Kind::Forward, format!("127.0.0.1,[{listen}] => localhost,[{target}]"), String::new(), Auth::None)
            .await
            .expect_err("停用口拒同口 add");
        assert!(e.contains("已被占用"), "{e}");
        // 重开：spec 重展开重挂，应答器证据 = 目标地址无串线。
        let ch = net.apply_toggle(Kind::Forward, id, true).await.expect("on ok");
        assert!(ch.is_none());
        assert!(probe(&net), "重开恢复监听");
        // 异步读应答（current_thread 运行时：阻塞读会饿死同运行时代理任务）。
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", listen)).await.expect("连转发口");
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            tokio::io::AsyncReadExt::read(&mut s, &mut buf),
        )
        .await
        .expect("应答超时")
        .expect("读应答");
        assert_eq!(&buf[..n], b"GOV-TAG\n", "重展开必须导回原目标");
        resp.abort();
        // set_auth 对转发记录 = 400 域（不含「不存在」）。
        let e = net.apply_set_auth(id, Auth::Portal).expect_err("转发不适用 auth");
        assert!(e.contains("不适用") && !e.contains("不存在"), "{e}");
        // 真相源回盘：重开终态 enabled=true、note 保真。
        let re = Store::load(&path);
        let r = re.records().iter().find(|r| r.id == id).expect("记录在案");
        assert!(r.enabled);
        assert_eq!(r.note, "备注A");
        harness::cleanup(&path);
    }

    /// 装配链冒烟（迁移→装载→切片→重放）：旧 port.json 一条规则经首启迁移与
    /// load_from_slice/replay_binds 全链路后产出真实在听的转发规则（Wave 3 闸）。
    #[tokio::test]
    async fn 装配链_迁移_装载_重放产出在听规则() {
        let net_p = harness::fixture("wiring_net.json");
        let port_p = harness::fixture("wiring_port.json");
        let proxy_p = harness::fixture("wiring_proxy.json");
        harness::cleanup(&net_p);
        let _ = fs::remove_file(&port_p);
        let _ = fs::remove_file(&proxy_p);
        let listen = harness::free_port().await;
        let target = harness::free_port().await;
        fs::write(
            &port_p,
            format!(
                r#"{{"next_id":2,"rules":[{{"id":1,"spec":"127.0.0.1,[{listen}] => localhost,[{target}]"}}]}}"#
            ),
        )
        .expect("写旧 port.json");
        let out = migrate_if_needed(&net_p, &port_p, &proxy_p, &|_| false).expect("迁移不致错");
        assert!(
            matches!(&out, Outcome::Migrated { records: 1, reassigned } if reassigned.is_empty()),
            "{out:?}"
        );
        let (net, errs) = harness::assemble(&net_p).await;
        assert!(errs.is_empty(), "装配零错误: {errs:?}");
        assert_eq!(net.store.records().len(), 1, "迁移产物即 net.json 唯一真相");
        let view = net.fw.view();
        assert_eq!(view.len(), 1);
        assert_eq!(view[0].id, 1, "保号");
        assert!(view[0].ports[0].ok, "重放产出真实在听规则");
        assert!(
            PathBuf::from(format!("{}.migrated", port_p.display())).is_file(),
            "旧文件改名留底"
        );
        assert!(!port_p.exists());
        harness::cleanup(&net_p);
        let _ = fs::remove_file(format!("{}.migrated", port_p.display()));
    }
}
