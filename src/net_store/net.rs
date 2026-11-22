//! 单聚合锁的净体（D8）：转发/反代两注册表与唯一 Store 装进同一把锁挂上 AppState。
//!
//! 编排纪律（`.omo/plans/net-conf-merge.md` Todo 3）：
//! - 写路径唯一入口 [`Net::apply_add`] / [`Net::apply_remove`]：注册表校验/绑定先行
//!   （跨表占用互查 = 同锁直读对侧投影），记录增删与 `Store::persist` 随后
//!   （顺序=校验/绑定→落盘）；注册表不再自行落盘。
//! - id 唯一来源 = `Store::alloc_id()`（签发即入水位，D1）；注册表私有计数器已退役。
//! - 落盘失败仅 warn 不回滚内存登记（镜像旧注册表 save 语义，API 行为逐字节不变）。
//! - toggle/改认证便捷方法（`apply_toggle`/`apply_set_auth`）属 Todo 6；本波只有增删。

use std::path::PathBuf;

use serde_json::json;

use super::{Auth, Kind, NetRecord, Store};
use crate::http_proxy::Proxies;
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
                self.fw.add_gated(id, &dsl, &px_taken).await?;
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
    use crate::net_store::harness;
    use crate::net_store::migrator::{migrate_if_needed, Outcome};
    use std::fs;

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
