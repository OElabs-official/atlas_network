//! 首启迁移器：旧 port.json / proxy.json 一次性合成唯一 net.json（纯函数，Todo 2）。
//!
//! 语义钉死于 `.omo/plans/net-conf-merge.md`（D3/D7/D12/D14）：
//! - **幂等（D7）**：net.json 已存在 → `Skipped`，零文件系统副作用（不读旧文件、不写、不改名）。
//! - **全新安装**：两旧文件皆无 → `Skipped`，零写入；net.json 留给首次变更创建。
//! - 旧文件用本模块自带的旧版形态解析（不依赖注册表类型）；读取/解析失败 →
//!   warn + 该侧按空合成，**但照常改名留底**（防二次迁移死循环，D14）。
//! - 合成规则：转发补 `enabled=true`/`note=""`/`auth=none`（旧文件携带 auth →
//!   仅 warn 不写入）；反代 `auth:true→portal / false→none`，保留旧 enabled/note；
//!   spec 身体只装 `{"spec":"<dsl>"}`，治理字段剥离（单一真相源，D12）。
//! - id 撞号：转发保号、反代经组合 Store 转派（warn 含 old→new）；
//!   水位种子 = `max(两旧 next_id, 全局 max(id)+1)`。
//! - 保留口闸（仅告警，绑定期复核）：转发只查箭头左侧 outer 各项最左整数、
//!   反代只查尾部 `:outer`；形态不合即跳过该记录。
//! - 先写 net.json（`Store::persist`，tmp+rename）：**写失败 → Err 且不改名**
//!   （net.json 缺席 → 下次启动重迁移自愈）；写成功后旧文件逐个改名
//!   `*.migrated`（撞名追加 unix 秒），改名失败仅 warn、不影响迁移结果。
//!
//! `reserved` 为 `prelude::is_reserved` 的可注入接缝（Wave 3 传真实闸，测试传假闸）；
//! 本模块不读全局状态、不碰注册表、无 async。

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;

use super::{Auth, Kind, NetRecord, Store};

/// 迁移结局：`Migrated` = 已合成落盘并逐个改名留底；`Skipped` = 未迁移的原因（幂等/全新）。
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// 迁移完成：`reassigned` 为反代撞号转派映射（旧 id → 新 id），`records` 为落盘记录总数。
    Migrated { reassigned: Vec<(u32, u32)>, records: usize },
    /// 未迁移（net.json 已存在 / 全新安装），零副作用。
    Skipped(&'static str),
}

/// 旧 port.json 记录形（参照 port_forwards 旧 FileRule `{id, spec}`；
/// `auth` 仅为防御性探测——转发不消费该字段，出现只 warn 不写入）。
#[derive(Deserialize)]
struct LegacyFwdRule {
    id: u32,
    spec: String,
    #[serde(default)]
    auth: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct LegacyFwdDoc {
    next_id: u32,
    rules: Vec<LegacyFwdRule>,
}

/// 旧 proxy.json 记录形（参照 http_proxy 旧 FileRule `{id, spec, enabled, note, auth:bool}`）。
#[derive(Deserialize)]
struct LegacyPxRule {
    id: u32,
    spec: String,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    note: String,
    #[serde(default)]
    auth: bool,
}

#[derive(Deserialize)]
struct LegacyPxDoc {
    next_id: u32,
    rules: Vec<LegacyPxRule>,
}

fn default_enabled() -> bool {
    true
}

/// 首启迁移：`net_path` 缺席且任一旧文件在场时，合成双表写入 net.json 并把在场
/// 旧文件逐个改名 `*.migrated`。幂等；net.json 写失败返回 `Err` 且不改名（下次启动重试）。
///
/// # Errors
/// net.json 落盘失败（目录不可写、路径非法等）时返回落盘错误文案；
/// 旧文件损坏/改名失败均不致错（warn 承载）。
pub fn migrate_if_needed(
    net_path: &Path,
    port_path: &Path,
    proxy_path: &Path,
    reserved: &dyn Fn(u16) -> bool,
) -> Result<Outcome, String> {
    if path_exists(net_path) {
        return Ok(Outcome::Skipped("net.json already present"));
    }
    let port_exists = path_exists(port_path);
    let proxy_exists = path_exists(proxy_path);
    if !port_exists && !proxy_exists {
        return Ok(Outcome::Skipped("fresh install"));
    }

    // 旧侧解析：缺失即 None；在场但损坏 → warn 后也按 None 合成（exists 仍驱动改名）。
    let port_doc: Option<LegacyFwdDoc> =
        if port_exists { parse_side(port_path, "转发旧配置") } else { None };
    let proxy_doc: Option<LegacyPxDoc> =
        if proxy_exists { parse_side(proxy_path, "反代旧配置") } else { None };

    // 水位种子 = max(两旧 next_id, 全局 max(id)+1)；记录级冲突处理见下。
    let mut next_id = 1u32;
    if let Some(doc) = &port_doc {
        next_id = next_id.max(doc.next_id);
        for rule in &doc.rules {
            next_id = next_id.max(rule.id.saturating_add(1));
        }
    }
    if let Some(doc) = &proxy_doc {
        next_id = next_id.max(doc.next_id);
        for rule in &doc.rules {
            next_id = next_id.max(rule.id.saturating_add(1));
        }
    }
    let mut store = Store { records: Vec::new(), next_id };
    // 已占用 id 集（规则量级为个位数，线性查找即够）。转发先行 = 转发保号。
    let mut used: Vec<u32> = Vec::new();

    if let Some(doc) = &port_doc {
        for rule in &doc.rules {
            if rule.auth.is_some() {
                log::warn!("net 迁移：转发规则 {} 携带 auth 字段，转发不消费，已忽略", rule.id);
            }
            if used.contains(&rule.id) {
                log::warn!("net 迁移：旧转发文件内部重复 id {}，保留首个、丢弃后条", rule.id);
                continue;
            }
            used.push(rule.id);
            store.records.push(NetRecord {
                id: rule.id,
                kind: Kind::Forward,
                spec: json!({ "spec": rule.spec }),
                enabled: true,
                note: String::new(),
                auth: Auth::None,
            });
        }
    }
    let mut reassigned: Vec<(u32, u32)> = Vec::new();
    if let Some(doc) = &proxy_doc {
        for rule in &doc.rules {
            let id = if used.contains(&rule.id) {
                let fresh = store.alloc_id();
                log::warn!("net 迁移：反代 id {} 转派为 {fresh}", rule.id);
                reassigned.push((rule.id, fresh));
                fresh
            } else {
                store.observe(rule.id);
                rule.id
            };
            used.push(id);
            store.records.push(NetRecord {
                id,
                kind: Kind::Proxy,
                spec: json!({ "spec": rule.spec }),
                enabled: rule.enabled,
                note: rule.note.clone(),
                auth: if rule.auth { Auth::Portal } else { Auth::None },
            });
        }
    }

    // 保留口闸（warning-only，绑定期复核）：只查可廉价定位的听口。
    for record in &store.records {
        let dsl = spec_dsl(record);
        let ports = match record.kind {
            Kind::Forward => fwd_listen_ports(dsl),
            Kind::Proxy => px_outer_ports(dsl),
        };
        for port in ports {
            if reserved(port) {
                log::warn!(
                    "net 迁移：记录 {} 端口 {port} 属保留口（迁移期仅告警，绑定期复核）",
                    record.id
                );
            }
        }
    }

    // 先落盘、后改名：写失败 → Err 且零改名，下次启动重迁移自愈（D14）。
    if let Err(e) = store.persist(net_path) {
        log::warn!(
            "net 迁移：写入 {} 失败，本次迁移中止（下次启动自动重试）: {e}",
            net_path.display()
        );
        return Err(e);
    }
    for old in [port_path, proxy_path] {
        if !path_exists(old) {
            continue;
        }
        let mut target = PathBuf::from(format!("{}.migrated", old.display()));
        if path_exists(&target) {
            target = PathBuf::from(format!("{}.migrated.{}", old.display(), unix_secs()));
        }
        if let Err(e) = fs::rename(old, &target) {
            log::warn!(
                "net 迁移：{} 改名留底 {} 失败（不影响迁移结果）: {e}",
                old.display(),
                target.display()
            );
        }
    }
    Ok(Outcome::Migrated { reassigned, records: store.records.len() })
}

/// stat 不确定（权限等异常）按「存在」处理：宁可少动一次，不误覆盖读不到的路径。
fn path_exists(p: &Path) -> bool {
    p.try_exists().unwrap_or(true)
}

/// 单侧旧文件解析：读取或 JSON/形态不合 → warn + None（按空合成）。
fn parse_side<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Option<T> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            log::warn!("net 迁移：{label} {} 读取失败（按空合成）: {e}", path.display());
            return None;
        }
    };
    match serde_json::from_str::<T>(&text) {
        Ok(doc) => Some(doc),
        Err(e) => {
            log::warn!("net 迁移：{label} {} 不合旧版形态（按空合成）: {e}", path.display());
            None
        }
    }
}

/// 取记录的 spec 身体文本（组合器恒写 `{"spec": "<dsl>"}`；异常形态按空串跳过闸）。
fn spec_dsl(record: &NetRecord) -> &str {
    record
        .spec
        .get("spec")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
}

/// 转发 DSL `ip,[outer] => mode,[inner]`：只取左侧 outer 段各项最左整数
/// （单口 `p` 取本身；区段 `a-b`/`a..b` 取首口 `a`——听口带是左项）。
/// 形态不合（无 `=>`、左侧无逗号）→ 空集，跳过该记录的保留口检查。
fn fwd_listen_ports(dsl: &str) -> Vec<u16> {
    let Some((lhs, _)) = dsl.split_once("=>") else { return Vec::new() };
    let Some((_, outer)) = lhs.split_once(',') else { return Vec::new() };
    outer.split(',').filter_map(|item| leading_port(item.trim())).collect()
}

/// 反代 DSL `ip:内部端口:外部端口`：只取末段（rsplitn 尾项）且须纯整数 1..=65535。
/// 裸 v6 段名尾项非纯数字即跳过（inner 口撞保留口由绑定期复核兜底）。
fn px_outer_ports(dsl: &str) -> Vec<u16> {
    let tail = dsl.rsplit(':').next().unwrap_or_default();
    leading_port(tail.trim()).map(|p| vec![p]).unwrap_or_default()
}

/// 取字符串最左连续十进制串并按 u16 端口解析（0 与超宽均视为不合、跳过）。
fn leading_port(item: &str) -> Option<u16> {
    let digits: String = item.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u16>().ok().filter(|p| *p != 0)
}

/// unix 秒（`.migrated` 撞名后缀）；时钟异常回退 0（仅影响后缀可读性）。
fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::os::unix::fs::PermissionsExt;
    use std::time::SystemTime;

    /// 每个测试独占 temp 子目录（唯一 tag 名），收尾整目录删除。
    fn sandbox(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("netmig_selftest_{tag}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("创建 temp 子目录");
        dir
    }

    fn teardown(dir: &Path) {
        // 555 只读子目录会卡 remove_dir_all：回收前置回可写。
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let _ = fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(dir);
    }

    /// 字节级出现次数断言辅助（pretty JSON 单空格钉死）。
    fn count(hay: &[u8], needle: &[u8]) -> usize {
        hay.windows(needle.len()).filter(|w| *w == needle).count()
    }

    fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>, Option<SystemTime>)> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).expect("读目录") {
            let p = entry.expect("目录项").path();
            let meta = fs::metadata(&p).expect("stat");
            out.push((
                p.file_name().expect("文件名").to_string_lossy().into_owned(),
                fs::read(&p).unwrap_or_default(),
                meta.modified().ok(),
            ));
        }
        out.sort();
        out
    }

    #[test]
    fn 双旧文件_合成双表_改名留底_水位取种子最大值() {
        let dir = sandbox("both");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":10,"rules":[
            {"id":3,"spec":"127.0.0.1,10260 => localhost,22"},
            {"id":5,"spec":"127.0.0.1,10261 => localhost,80"}]}"#)
            .expect("写 port.json");
        fs::write(&proxy, r#"{"next_id":4,"rules":[
            {"id":1,"spec":"1.2.3.4:80:8443","enabled":false,"note":"web","auth":false}]}"#)
            .expect("写 proxy.json");
        let seen = std::cell::RefCell::new(Vec::new());
        let reserved = |p: u16| {
            seen.borrow_mut().push(p);
            false
        };
        let out = migrate_if_needed(&net, &port, &proxy, &reserved)
            .expect("双文件必须迁移成功");
        let Outcome::Migrated { reassigned, records } = out else {
            panic!("双旧文件在场不得 Skipped: {out:?}");
        };
        assert_eq!((reassigned.as_slice(), records), (&[][..], 3), "无撞号、共 3 条记录");

        let loaded = Store::load(&net);
        assert_eq!(loaded.records().len(), 3);
        assert_eq!(loaded.next_id(), 10, "水位=max(旧 next_id 10/4, max id 5+1)=10");
        let fwd = loaded.split(Kind::Forward);
        let px = loaded.split(Kind::Proxy);
        assert_eq!(fwd.len(), 2);
        assert_eq!(px.len(), 1);
        // 转发补默认：enabled=true / note="" / auth=none；spec 身体只装 dsl（D12）。
        assert!(fwd[0].enabled && fwd[0].note.is_empty() && fwd[0].auth == Auth::None);
        assert_eq!(fwd[0].spec, json!({"spec": "127.0.0.1,10260 => localhost,22"}));
        // 反代保留旧治理字段；身体剥离 enabled/note/auth（D12）。
        assert!(!px[0].enabled);
        assert_eq!(px[0].note, "web");
        assert_eq!(px[0].spec, json!({"spec": "1.2.3.4:80:8443"}));
        // 改名留底：旧名消失、*.migrated 在场。
        assert!(!port.exists() && !proxy.exists());
        assert!(port.with_extension("json.migrated").exists());
        assert!(proxy.with_extension("json.migrated").exists());
        // 口抽取双侧生效：转发取各 outer 最左整数、反代取尾部 :outer。
        let mut seen = seen.into_inner();
        seen.sort_unstable();
        assert_eq!(seen, vec![8443, 10260, 10261], "保留口闸须收到全部听口");
        teardown(&dir);
    }

    #[test]
    fn id撞号_反代转派_记录映射_转派id在net_json恰出现一次() {
        let dir = sandbox("collision");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":2,"rules":[{"id":1,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        fs::write(
            &proxy,
            r#"{"next_id":3,"rules":[{"id":1,"spec":"1.2.3.4:80:8443"},{"id":2,"spec":"5.6.7.8:80:8444"}]}"#,
        )
        .expect("写 proxy.json");
        let reserved = |_p: u16| false;
        let out =
            migrate_if_needed(&net, &port, &proxy, &reserved).expect("迁移成功");
        let Outcome::Migrated { reassigned, records } = out else {
            panic!("须 Migrated: {out:?}");
        };
        assert_eq!(reassigned, vec![(1, 3)], "反代 id1 撞转发 id1 → 转派水位种子 3");
        assert_eq!(records, 3);
        let bytes = fs::read(&net).expect("读 net.json");
        assert_eq!(
            count(&bytes, br#""id": 3"#),
            1,
            "转派 id 只许出现在记录外层一次（内层无残留，D12）"
        );
        let loaded = Store::load(&net);
        assert_eq!(loaded.next_id(), 4, "转派 alloc 后水位推进");
        let px = loaded.split(Kind::Proxy);
        let ids: Vec<u32> = px.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![3, 2], "撞号条转派、兄弟条保号");
        teardown(&dir);
    }

    #[test]
    fn net_json已存在_跳过_三文件字节与mtime零副作用() {
        let dir = sandbox("idempotent");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":2,"rules":[{"id":1,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        fs::write(&proxy, r#"{"next_id":2,"rules":[{"id":1,"spec":"1.2.3.4:80:8443"}]}"#)
            .expect("写 proxy.json");
        fs::write(&net, r#"{"version":1,"next_id":9,"rules":[]}"#).expect("写 net.json");
        let before = snapshot(&dir);
        let reserved = |_p: u16| false;
        let out = migrate_if_needed(&net, &port, &proxy, &reserved);
        assert_eq!(out, Ok(Outcome::Skipped("net.json already present")));
        assert_eq!(snapshot(&dir), before, "三文件名字节 mtime 全量零变化");
        teardown(&dir);
    }

    /// 改名失败注入 = 旧文件所在子目录 chmod 0o555（Termux /data 为 ext4/f2fs，
    /// POSIX 权限生效；owner 无写位则目录内 rename 必 EACCES，且不依赖时钟/竞态）。
    #[test]
    fn 改名失败注入_迁移仍成功_再启动跳过不重复() {
        let dir = sandbox("halfway");
        let ro = dir.join("ro");
        let rw = dir.join("rw");
        fs::create_dir_all(&ro).expect("建 ro");
        fs::create_dir_all(&rw).expect("建 rw");
        let port = ro.join("port.json");
        let proxy = rw.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":2,"rules":[{"id":1,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        fs::write(&proxy, r#"{"next_id":2,"rules":[{"id":1,"spec":"1.2.3.4:80:8443"}]}"#)
            .expect("写 proxy.json");
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).expect("chmod 555");
        let reserved = |_p: u16| false;
        let out = migrate_if_needed(&net, &port, &proxy, &reserved)
            .expect("改名失败不改 Ok");
        let Outcome::Migrated { records, .. } = out else {
            panic!("须 Migrated: {out:?}");
        };
        assert_eq!(records, 2);
        assert!(net.exists(), "net.json 照常落盘");
        assert!(proxy.with_extension("json.migrated").exists(), "可写侧改名成功");
        assert!(port.exists(), "只读侧旧文件仍在");
        assert!(!ro.join("port.json.migrated").exists(), "只读侧 .migrated 不得出现");
        // 半程后再启动（现场 = net.json 在场 + 旧文件残留）：跳过、不重复迁移。
        let out2 = migrate_if_needed(&net, &port, &proxy, &reserved);
        assert_eq!(out2, Ok(Outcome::Skipped("net.json already present")), "半程现场重启必跳过");
        teardown(&dir);
    }

    #[test]
    fn auth布尔映射_true转portal_false转none() {
        let dir = sandbox("authmap");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":2,"rules":[{"id":1,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        fs::write(
            &proxy,
            r#"{"next_id":3,"rules":[{"id":2,"spec":"1.2.3.4:80:8443","auth":true},
               {"id":3,"spec":"1.2.3.4:80:8444","auth":false}]}"#,
        )
        .expect("写 proxy.json");
        let reserved = |_p: u16| false;
        migrate_if_needed(&net, &port, &proxy, &reserved).expect("迁移成功");
        let bytes = fs::read(&net).expect("读 net.json");
        assert_eq!(count(&bytes, br#""auth": "portal""#), 1, "auth:true 恰好映射一条 portal");
        assert_eq!(count(&bytes, br#""auth": "none""#), 2, "false→none 与转发补 none 共两条");
        let loaded = Store::load(&net);
        let px = loaded.split(Kind::Proxy);
        assert_eq!(px[0].auth, Auth::Portal);
        assert_eq!(px[1].auth, Auth::None);
        assert!(px[0].enabled && px[0].note.is_empty(), "旧缺省 enabled/note 补齐默认");
        teardown(&dir);
    }

    #[test]
    fn 全新安装_跳过_目录零新文件() {
        let dir = sandbox("fresh");
        let net = dir.join("net.json");
        let reserved = |_p: u16| false;
        let out = migrate_if_needed(
            &net,
            &dir.join("port.json"),
            &dir.join("proxy.json"),
            &reserved,
        );
        assert_eq!(out, Ok(Outcome::Skipped("fresh install")));
        assert_eq!(fs::read_dir(&dir).expect("读目录").count(), 0, "零写入含零 .tmp");
        teardown(&dir);
    }

    #[test]
    fn 仅存单一旧文件_按存在侧合成_另一侧视为空() {
        let reserved = |_p: u16| false;
        // 只旧转发：反代侧缺席 = 空、不报错。
        let dir = sandbox("onlyport");
        let port = dir.join("port.json");
        let net = dir.join("net.json");
        fs::write(&port, r#"{"next_id":4,"rules":[{"id":3,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        let out = migrate_if_needed(&net, &port, &dir.join("proxy.json"), &reserved)
            .expect("单侧可迁移");
        let Outcome::Migrated { reassigned, records } = out else {
            panic!("须 Migrated: {out:?}");
        };
        assert_eq!((reassigned.as_slice(), records), (&[][..], 1));
        assert!(dir.join("port.json.migrated").exists());
        assert_eq!(Store::load(&net).next_id(), 4);
        teardown(&dir);
        // 只旧反代：转发侧缺席 = 空。
        let dir = sandbox("onlyproxy");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&proxy, r#"{"next_id":9,"rules":[{"id":7,"spec":"1.2.3.4:80:8443","auth":true}]}"#)
            .expect("写 proxy.json");
        let out = migrate_if_needed(&net, &dir.join("port.json"), &proxy, &reserved);
        assert!(matches!(out, Ok(Outcome::Migrated { records: 1, .. })));
        assert!(dir.join("proxy.json.migrated").exists());
        let loaded = Store::load(&net);
        assert_eq!(loaded.next_id(), 9, "水位取旧反代 next_id=9（max id 7+1=8 更低）");
        assert_eq!(loaded.split(Kind::Proxy)[0].auth, Auth::Portal);
        teardown(&dir);
    }

    #[test]
    fn 旧文件损坏_按空合成_照常改名防二次循环() {
        let dir = sandbox("corrupt");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        fs::write(&port, "{] 这不是 JSON").expect("写损坏 port.json");
        fs::write(&proxy, r#"{"next_id":2,"rules":[{"id":1,"spec":"1.2.3.4:80:8443"}]}"#)
            .expect("写 proxy.json");
        let reserved = |_p: u16| false;
        let out = migrate_if_needed(&net, &port, &proxy, &reserved)
            .expect("损坏侧按空、仍 Ok");
        let Outcome::Migrated { records, .. } = out else {
            panic!("须 Migrated: {out:?}");
        };
        assert_eq!(records, 1, "损坏转发 = 空侧，只合成反代");
        assert!(!port.exists() && dir.join("port.json.migrated").exists(), "损坏件照常改名");
        let loaded = Store::load(&net);
        assert_eq!(loaded.records().len(), 1);
        assert_eq!(loaded.next_id(), 2, "损坏侧不提供水位");
        teardown(&dir);
    }

    #[test]
    fn net写失败_返回err_两旧文件均不改名() {
        let dir = sandbox("writefail");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        // net.json 指向不存在的嵌套目录 → tmp 写入必败。
        let net = dir.join("deep/nest/net.json");
        fs::write(&port, r#"{"next_id":2,"rules":[{"id":1,"spec":"127.0.0.1,10260 => localhost,22"}]}"#)
            .expect("写 port.json");
        fs::write(&proxy, r#"{"next_id":2,"rules":[{"id":1,"spec":"1.2.3.4:80:8443"}]}"#)
            .expect("写 proxy.json");
        let reserved = |_p: u16| false;
        let out = migrate_if_needed(&net, &port, &proxy, &reserved);
        assert!(out.is_err(), "落盘失败必须 Err: {out:?}");
        assert!(port.exists() && proxy.exists(), "Err 分支零改名");
        assert!(!dir.join("port.json.migrated").exists());
        assert!(!dir.join("proxy.json.migrated").exists());
        teardown(&dir);
    }

    #[test]
    fn 转发携带auth被忽略_保留口违规仅告警不剔除() {
        let dir = sandbox("resvwarn");
        let port = dir.join("port.json");
        let proxy = dir.join("proxy.json");
        let net = dir.join("net.json");
        // 转发携带 auth（仅 warn）；outer 含保留口 1026 与区段 18900-18905（取首口）。
        fs::write(&port, r#"{"next_id":4,"rules":[
            {"id":1,"spec":"127.0.0.1,1026 => localhost,22","auth":true},
            {"id":3,"spec":"127.0.0.1,18900-18905 => localhost,22"}]}"#)
            .expect("写 port.json");
        // 反代尾部 :1026 亦撞保留闸。
        fs::write(&proxy, r#"{"next_id":2,"rules":[{"id":2,"spec":"1.2.3.4:80:1026"}]}"#)
            .expect("写 proxy.json");
        let seen = std::cell::RefCell::new(Vec::new());
        let reserved = |p: u16| {
            seen.borrow_mut().push(p);
            p == 1026
        };
        let out = migrate_if_needed(&net, &port, &proxy, &reserved)
            .expect("违规仅告警不改结局");
        let Outcome::Migrated { records, .. } = out else {
            panic!("须 Migrated: {out:?}");
        };
        assert_eq!(records, 3, "保留口违规记录保留不剔除");
        let loaded = Store::load(&net);
        let fwd = loaded.split(Kind::Forward);
        assert_eq!(fwd[0].auth, Auth::None, "转发携带的 auth 不写入（外层 none）");
        let mut seen = seen.into_inner();
        seen.sort_unstable();
        assert_eq!(seen, vec![1026, 1026, 18900], "区段取最左首口、双侧各送闸一次");
        teardown(&dir);
    }
}
