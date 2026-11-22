//! net.json 存储核心：统一网络规则（转发+反代）的记录形、id 水位与原子落盘。
//!
//! 语义钉死于 `.omo/plans/net-conf-merge.md`（Todo 1 / D1/D2/D3/D9/D12）：
//! - **单一真相源（D12）**：治理字段（id/kind/enabled/note/auth）只在记录外层，
//!   `spec` 仅装 kind 私有身体（forward/proxy 均为 `{"spec":"<dsl>"}`），内层不重复。
//! - 文件面：`{"version":1,"next_id":N,"rules":[...]}`，pretty serde_json、字段序稳定。
//! - `load`：文件缺失/IO 错/非法 JSON/版本≠1 → `log::warn!` + 空 Store，
//!   **绝不改写磁盘**；未知 kind（或单条非法）跳过该条并 warn，其余保留。
//! - id 水位：`next_id` 只升不降（`alloc_id` 签发即推进、`observe` 跟随 max），
//!   末条删除后 persist 也不回退——id 永不复用。
//! - `persist`：serde → `{path}.tmp` → `rename` 原子落盘（范式=port_forwards `save()`）。
//!
/// 首启迁移器：旧 port.json / proxy.json → net.json（Todo 2）。
pub mod migrator;
/// 单聚合锁的净体：`Net{store, fw, px}` 与写路径编排（`apply_add`/`apply_remove`）。
mod net;
pub use net::Net;

#[cfg(test)]
pub(crate) mod harness;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 规则类别（net.json 外层 kind 字段；serde snake_case）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// 端口转发（spec 身体 `{"spec":"<dsl>"}`）。
    Forward,
    /// 域名反代（spec 身体 `{"spec":"<dsl>"}`）。
    Proxy,
}

/// 反代认证方式（net.json 外层 auth 字段；serde 小写）。转发不消费，仅存储。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    /// 无门直通（缺省值）。
    #[default]
    None,
    /// 本地登录门户遮蔽（303÷401 门控）。
    Portal,
}

impl Auth {
    /// 视图文案（GET /proxy 的 ProxyView.auth 回显；与 serde 线上名同字，
    /// 单一文案来源，视图层不再各自手写字符串）。
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Portal => "portal",
        }
    }
}

fn default_enabled() -> bool {
    true
}

/// 一条网络规则记录：治理字段全在外层（单一真相源），`spec` 只装 kind 私有身体。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NetRecord {
    pub id: u32,
    pub kind: Kind,
    pub spec: serde_json::Value,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub auth: Auth,
}

/// net.json 文件形态：`{"version":1,"next_id":N,"rules":[...]}`。
/// `rules` 以原值承载：反序列化按条解析，坏条/未知 kind 可逐条跳过而不误伤整文件。
#[derive(Serialize, Deserialize)]
struct FileDoc {
    version: u32,
    next_id: u32,
    rules: Vec<serde_json::Value>,
}

/// 规则全集 + id 水位（同步结构；锁与注册表聚合属 Wave 3）。
#[derive(Debug)]
pub struct Store {
    records: Vec<NetRecord>,
    next_id: u32,
}

impl Store {
    /// 从 `path` 装载。缺失/IO 错/非法 JSON/版本≠1 → warn + 空 Store（next_id=1），
    /// 绝不改写磁盘；未知 kind / 单条非法 → 跳过该条并 warn，其余保留。
    /// 有效装载时 `next_id = max(文件 next_id, 最大 id + 1)`（且 ≥1）。
    pub fn load(path: &Path) -> Self {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                log::warn!("net 配置 {} 不存在，以空表启动", path.display());
                return Self::empty();
            }
            Err(_) => {
                log::warn!("net 配置 {} 读取失败，以空表启动（不改写原文件）", path.display());
                return Self::empty();
            }
        };
        let doc: FileDoc = match serde_json::from_str(&text) {
            Ok(d) => d,
            Err(_) => {
                log::warn!("net 配置 {} 非法 JSON，以空表启动（不改写原文件）", path.display());
                return Self::empty();
            }
        };
        if doc.version != 1 {
            log::warn!("net 配置 {} 版本 {} 不识别，以空表启动", path.display(), doc.version);
            return Self::empty();
        }
        let mut records: Vec<NetRecord> = Vec::new();
        let mut max_id: u32 = 0;
        for raw in doc.rules {
            match serde_json::from_value::<NetRecord>(raw) {
                Ok(r) => {
                    max_id = max_id.max(r.id);
                    records.push(r);
                }
                Err(e) => log::warn!("net 配置跳过不可识别记录（未知 kind 或字段非法）: {e}"),
            }
        }
        let next_id = doc.next_id.max(max_id.saturating_add(1)).max(1);
        Self { records, next_id }
    }

    pub(crate) fn empty() -> Self {
        Self { records: Vec::new(), next_id: 1 }
    }

    /// 签发下一个 id 并推进水位（add 路径唯一 id 来源，D1）。
    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// 外部保号（迁移转派保留等）时跟随水位：只升到 `id+1`，绝不下降。
    pub fn observe(&mut self, id: u32) {
        self.next_id = self.next_id.max(id.saturating_add(1));
    }

    /// 当前 id 水位（下一条待签发 id）；本波仅测试断言消费（生产写径走 alloc_id/observe）。
    #[cfg(test)]
    pub fn next_id(&self) -> u32 {
        self.next_id
    }

    /// 记录全集只读视图（保序）；本波仅测试断言消费（生产写径走 push/remove_record）。
    #[cfg(test)]
    pub fn records(&self) -> &[NetRecord] {
        &self.records
    }

    /// 追加一条记录（仅由 `Net::apply_add` 在注册表成功后调用）。
    pub(crate) fn push(&mut self, record: NetRecord) {
        self.records.push(record);
    }

    /// 按 id 摘除记录（id 全局唯一，kind 由调用方定；仅由 `Net::apply_remove` 调用）。
    pub(crate) fn remove_record(&mut self, id: u32) -> Option<NetRecord> {
        let idx = self.records.iter().position(|r| r.id == id)?;
        Some(self.records.remove(idx))
    }

    /// 单条记录只读（`Net::apply_set_auth` 的 kind 判定缝：转发记录改 auth → 400 域）。
    pub(crate) fn record(&self, id: u32) -> Option<&NetRecord> {
        self.records.iter().find(|r| r.id == id)
    }

    /// 治理字段写回（enabled/auth 任选；仅由 `Net::apply_toggle`/`apply_set_auth`
    /// 在注册表投影变更成功后调用）。注册表先行 ⇒ id 必在记录集，缺条静默无操作。
    pub(crate) fn set_governance(&mut self, id: u32, enabled: Option<bool>, auth: Option<Auth>) {
        if let Some(r) = self.records.iter_mut().find(|r| r.id == id) {
            if let Some(e) = enabled {
                r.enabled = e;
            }
            if let Some(a) = auth {
                r.auth = a;
            }
        }
    }

    /// 按 kind 取切片（克隆、保序）：注册表 restore 重放切片（D9）。
    pub fn split(&self, kind: Kind) -> Vec<NetRecord> {
        self.records.iter().filter(|r| r.kind == kind).cloned().collect()
    }

    /// 原子落盘：由当前记录 + 水位组 FileDoc（version=1）→ pretty serde_json →
    /// `{path}.tmp` → `rename`（范式=port_forwards `fn save()`）；错误映射 String 上抛。
    pub fn persist(&self, path: &Path) -> Result<(), String> {
        let rules: Result<Vec<serde_json::Value>, serde_json::Error> =
            self.records.iter().map(serde_json::to_value).collect();
        let doc = FileDoc { version: 1, next_id: self.next_id, rules: rules.map_err(|e| e.to_string())? };
        let json = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        fs::write(&tmp, json)
            .and_then(|_| fs::rename(&tmp, path))
            .map_err(|e| format!("net 配置落盘失败: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::env;

    fn tmp_path(tag: &str) -> PathBuf {
        env::temp_dir().join(format!("netstore_selftest_{tag}.json"))
    }

    fn cleanup(path: &Path) {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(format!("{}.tmp", path.display()));
    }

    fn rec(id: u32, kind: Kind, spec: serde_json::Value, enabled: bool, note: &str, auth: Auth) -> NetRecord {
        NetRecord { id, kind, spec, enabled, note: note.to_string(), auth }
    }

    #[test]
    fn persist_load_往返保序保字节含_unicode_与转义() {
        let path = tmp_path("roundtrip");
        cleanup(&path);
        let store = Store {
            records: vec![
                rec(1, Kind::Forward, json!({"spec": "10260->127.0.0.1:22"}), true, "", Auth::None),
                rec(
                    2,
                    Kind::Proxy,
                    json!({"spec": "中文 \"quoted\" 反代 \\\t\n"}),
                    false,
                    "备注 ünïcode ✨",
                    Auth::Portal,
                ),
            ],
            next_id: 3,
        };
        store.persist(&path).expect("首次 persist");
        let first = fs::read(&path).expect("读回");
        let loaded = Store::load(&path);
        assert_eq!(loaded.records(), store.records(), "往返必须保序保内容（含 Unicode/转义 spec）");
        assert_eq!(loaded.next_id(), 3);
        loaded.persist(&path).expect("二次 persist");
        assert_eq!(fs::read(&path).expect("二次读回"), first, "字段序必须字节稳定");
        cleanup(&path);
    }

    #[test]
    fn 手写_json_缺治理字段_回落默认() {
        let path = tmp_path("defaults");
        cleanup(&path);
        let hand = r#"{"version":1,"next_id":2,"rules":[{"id":1,"kind":"forward","spec":{"spec":"10260->127.0.0.1:22"}}]}"#;
        fs::write(&path, hand).expect("写入手写文档");
        let loaded = Store::load(&path);
        assert_eq!(loaded.records().len(), 1);
        let r = &loaded.records()[0];
        assert!(r.enabled, "enabled 缺省必须为 true");
        assert_eq!(r.note, "", "note 缺省必须为空串");
        assert_eq!(r.auth, Auth::None, "auth 缺省必须为 none");
        assert_eq!(loaded.next_id(), 2);
        cleanup(&path);
    }

    #[test]
    fn 未知_kind_记录跳过_兄弟保留() {
        let path = tmp_path("unknownkind");
        cleanup(&path);
        let hand = r#"{"version":1,"next_id":4,"rules":[
            {"id":1,"kind":"forward","spec":{"spec":"10260->127.0.0.1:22"},"enabled":true,"note":"","auth":"none"},
            {"id":2,"kind":"telepathy","spec":{"spec":"?"}},
            {"id":3,"kind":"proxy","spec":{"spec":"api.test -> 127.0.0.1:8080"},"auth":"portal"}
        ]}"#;
        fs::write(&path, hand).expect("写入手写文档");
        let loaded = Store::load(&path);
        let ids: Vec<u32> = loaded.records().iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![1, 3], "未知 kind 只跳自身，兄弟按原序保留");
        assert_eq!(loaded.records()[1].auth, Auth::Portal);
        assert_eq!(loaded.split(Kind::Forward).len(), 1);
        assert_eq!(loaded.split(Kind::Proxy).len(), 1);
        assert_eq!(loaded.next_id(), 4);
        cleanup(&path);
    }

    #[test]
    fn 非法_json_空_store_且磁盘字节不变() {
        let path = tmp_path("badjson");
        cleanup(&path);
        let broken = b"{ not json at all ]";
        fs::write(&path, broken).expect("写入损坏文档");
        let loaded = Store::load(&path);
        assert!(loaded.records().is_empty(), "非法 JSON 必须 fail-soft 为空表");
        assert_eq!(loaded.next_id(), 1, "fail-soft 水位必须为 1");
        assert_eq!(fs::read(&path).expect("读回"), broken, "load 绝不改写磁盘字节");
        cleanup(&path);
    }

    #[test]
    fn 删末条重存_水位不回退_id_永不复用() {
        let path = tmp_path("watermark");
        cleanup(&path);
        let store = Store {
            records: vec![
                rec(1, Kind::Forward, json!({"spec": "10260->127.0.0.1:22"}), true, "", Auth::None),
                rec(2, Kind::Forward, json!({"spec": "10261->127.0.0.1:80"}), true, "", Auth::None),
                rec(3, Kind::Proxy, json!({"spec": "a.test -> 127.0.0.1:8080"}), true, "", Auth::None),
            ],
            next_id: 4,
        };
        store.persist(&path).expect("首次 persist");
        let mut mid = Store::load(&path);
        assert_eq!(mid.next_id(), 4);
        mid.records.pop().expect("删除末条");
        mid.persist(&path).expect("删末条后 persist");
        let after = Store::load(&path);
        assert_eq!(after.records().len(), 2);
        assert_eq!(after.next_id(), 4, "末条删除后水位不得回退");
        let mut reused = after;
        assert_eq!(reused.alloc_id(), 4, "id 永不复用：下一条必须是 4");
        cleanup(&path);
    }

    #[test]
    fn observe_水位只升不降() {
        let mut store = Store { records: Vec::new(), next_id: 10 };
        store.observe(3);
        assert_eq!(store.next_id(), 10, "observe 低位不得拉低水位");
        store.observe(10);
        assert_eq!(store.next_id(), 11, "observe 同水位推进到 id+1");
        store.observe(50);
        assert_eq!(store.next_id(), 51, "observe 高位升水位");
        store.observe(1);
        assert_eq!(store.next_id(), 51, "observe 再低位仍不动");
    }
}
