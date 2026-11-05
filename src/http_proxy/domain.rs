//! 域名证书库（计划 http-proxy T3）：`ssldomain.json` 域名列表 + `certs/` 自签证书。
//!
//! 持久化与 `port_forwards` 同构的边界纪律：
//!   `read_json`：文件缺失/损坏 → `log::warn!` + 空表，绝不改写或清空原文件（字节保真）。
//!   落盘：`serde_json` 紧凑数组（去重/小写/排序后）→ tmp + rename 原子写。
//! 签发一律经 `scripts/selfsign.sh`（`tokio::process::Command`，禁 std 阻塞 shell-out）；
//! 域名校验先于任何 Command（注入零 shell-out）。
//! 换表缝：`Option<Reload>`（T2 CertTable 接线）；回调 Err 仅 warn、不回滚（T1 缝语义）。

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::process::Command;
use tokio::sync::RwLock;

use crate::prelude;

/// 换表回调（T2 热加载接线）：Err 仅 warn、不回滚已提交的 json 与内存表。
pub type Reload = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// 剩余有效期低于该阈值（30 天）视为“过期边缘”，`regenerate_pass` 补签。
const EXPIRING_SOON_SECS: u64 = 30 * 24 * 60 * 60;

/// 域名白名单校验（计划 IS-10/D12）：trim + 小写归一后，Ipv4Addr 字面量或
/// `^[a-z0-9][a-z0-9.-]{0,99}$` 且逐点分段非空、不以 '-' 起止。
/// 每类违规一条独立中文错误（均提到“域名”）；**校验先于任何 Command**。
pub fn validate(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_lowercase();
    if s.is_empty() {
        return Err("域名不能为空".to_string());
    }
    if s.chars().count() > 100 {
        return Err(format!(
            "域名长度超过 100 字符（{} 字符）",
            s.chars().count()
        ));
    }
    if s.chars().any(char::is_whitespace) {
        return Err("域名不能包含空白字符".to_string());
    }
    for c in [';', '`', '$'] {
        if s.contains(c) {
            return Err(format!("域名不能包含注入字符 '{c}'"));
        }

    }
    if s.contains('/') {
        return Err("域名不能包含 '/'（禁止路径穿越）".to_string());
    }
    if s.contains('\\') {
        return Err("域名不能包含 '\\'（禁止路径穿越）".to_string());
    }
    if s.contains("..") {
        return Err("域名不能包含连续点 '..'".to_string());
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return Ok(s);
    }
    let first = s.as_bytes()[0];
    if !first.is_ascii_alphanumeric() {
        return Err("域名须以字母或数字开头".to_string());
    }
    for c in s.chars() {
        if !(c.is_ascii_alphanumeric() || c == '.' || c == '-') {
            return Err(format!("域名包含非法字符 '{c}'"));
        }
    }
    for seg in s.split('.') {
        if seg.is_empty() {
            return Err("域名每段不能为空".to_string());
        }
        if seg.starts_with('-') || seg.ends_with('-') {
            return Err("域名段不能以 '-' 起止".to_string());
        }
    }
    Ok(s)
}

/// 域名证书库：`json` 为权威列表（去重/小写/排序），`certs` 为 `selfsign.sh` 产物目录。
pub struct DomainStore {
    certs: PathBuf,
    json: PathBuf,
    script: PathBuf,
    /// 测试注入：PATH 前置目录（假 openssl 等），None = 继承环境 PATH。
    bin_prefix: Option<PathBuf>,
    domains: RwLock<Vec<String>>,
    reload: RwLock<Option<Reload>>,
}

impl DomainStore {
    /// 从指定路径装配（测试注入用）；列表读取遵循字节保真（缺失/损坏 → 空表、不改写）。
    pub fn new(certs: PathBuf, json: PathBuf, script: PathBuf) -> Self {
        let domains = read_json(&json);
        Self {
            certs,
            json,
            script,
            bin_prefix: None,
            domains: RwLock::new(domains),
            reload: RwLock::new(None),
        }
    }

    /// 生产装配：`{project_dir}/certs` + `{project_dir}/ssldomain.json` + 仓内脚本。
    pub fn load_default() -> Self {
        let proj = prelude::project_dir();
        Self::new(
            proj.join("certs"),
            proj.join("ssldomain.json"),
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh"),
        )
    }

    /// 注入 PATH 前置目录（builder），用于假 openssl 失败注入测试。
    pub fn with_bin_prefix(mut self, prefix: PathBuf) -> Self {
        self.bin_prefix = Some(prefix);
        self
    }

    /// 证书目录（reload 闭包重签发/重建用）。
    pub fn certs_dir(&self) -> &Path {
        &self.certs
    }

    /// 域名列表文件路径（reload 闭包重读用）。
    pub fn json_path(&self) -> &Path {
        &self.json
    }

    /// 域名列表快照（已排序）。
    pub async fn list(&self) -> Vec<String> {
        self.domains.read().await.clone()
    }

    /// 接换表回调（T2 CertTable）；每次入库/删除/补签后触发，Err 仅 warn。
    pub async fn set_reload(&self, reload: Reload) {
        *self.reload.write().await = Some(reload);
    }

    /// 签发入库：validate → CA 确保（脚本 ca）→ leaf（脚本内 tmp→mv 原子）→
    /// json tmp+rename → reload 回调。任何失败零污染（json 不落、无残留文件）；
    /// reload Err 仅 warn、不回滚（T1 缝语义）。
    pub async fn add(&self, raw: &str) -> Result<(), String> {
        let name = validate(raw)?;
        let mut guard = self.domains.write().await;
        if guard.contains(&name) {
            return Err(format!("域名 {name} 已存在"));
        }
        let dir_os: OsString = self.certs.clone().into();
        self.run_script(vec!["ca".into(), dir_os.clone()])
            .await
            .map_err(|e| format!("确保根CA失败: {e}"))?;
        self.run_script(vec!["leaf".into(), dir_os, name.clone().into()])
            .await
            .map_err(|e| format!("签发失败: {name}: {e}"))?;
        guard.push(name.clone());
        guard.sort();
        if let Err(e) = self.persist(&guard) {
            // json 未落 = 零污染：回滚刚签出的叶文件与内存表。
            fs::remove_file(self.certs.join(format!("{name}.crt"))).ok();
            fs::remove_file(self.certs.join(format!("{name}.key"))).ok();
            guard.retain(|d| d != &name);
            return Err(e);
        }
        drop(guard);
        self.fire_reload().await;
        Ok(())
    }

    /// 删除：json 先落（失败则回滚内存表、叶文件未动 = 零污染），再删 `<域名>.crt/.key`
    /// （缺失视为已删），CA 永留；空表合法（落盘 `[]`）。
    pub async fn remove(&self, raw: &str) -> Result<(), String> {
        let name = validate(raw)?;
        let mut guard = self.domains.write().await;
        let Some(idx) = guard.iter().position(|d| *d == name) else {
            return Err(format!("域名不存在: {name}"));
        };
        guard.remove(idx);
        if let Err(e) = self.persist(&guard) {
            guard.insert(idx, name.clone());
            return Err(e);
        }
        fs::remove_file(self.certs.join(format!("{name}.crt"))).ok();
        fs::remove_file(self.certs.join(format!("{name}.key"))).ok();
        drop(guard);
        self.fire_reload().await;
        Ok(())
    }

    /// 补签遍历：列表内证书缺文件或 `openssl x509 -checkend 30d` 判过期 → 重签；
    /// 逐条中文错误返回、绝不断链；有重签则触发一次 reload（Err 仅 warn）。
    pub async fn regenerate_pass(&self) -> Vec<String> {
        let snapshot = self.domains.read().await.clone();
        let mut errors = Vec::new();
        let mut reissued = false;
        for name in snapshot {
            let crt = self.certs.join(format!("{name}.crt"));
            let key = self.certs.join(format!("{name}.key"));
            let needs = !crt.is_file() || !key.is_file() || self.cert_expiring(&crt).await;
            if !needs {
                continue;
            }
            let dir_os: OsString = self.certs.clone().into();
            match self
                .run_script(vec!["leaf".into(), dir_os, name.clone().into()])
                .await
            {
                Ok(()) => reissued = true,
                Err(e) => errors.push(format!("重新签发失败: {name}: {e}")),
            }
        }
        if reissued {
            self.fire_reload().await;
        }
        errors
    }

    /// 原子落盘：紧凑 JSON 数组 → `{json}.tmp` → rename；失败清 tmp。
    fn persist(&self, domains: &[String]) -> Result<(), String> {
        let bytes = serde_json::to_vec(&domains)
            .map_err(|e| format!("域名列表序列化失败: {e}"))?;
        let tmp = self.json.with_extension("json.tmp");
        fs::write(&tmp, &bytes)
            .map_err(|e| {
                fs::remove_file(&tmp).ok();
                format!("域名列表落盘失败: {e}")
            })?;
        fs::rename(&tmp, &self.json).map_err(|e| {
            fs::remove_file(&tmp).ok();
            format!("域名列表落盘失败: {e}")
        })?;
        Ok(())
    }

    /// 跑 `bash <script> <args…>`（argv 传参）；失败取 stderr 末行非空（脚本保证为中文原因）。
    async fn run_script(&self, args: Vec<OsString>) -> Result<(), String> {
        let mut cmd = Command::new("bash");
        cmd.arg(&self.script).args(&args);
        self.apply_bin_prefix(&mut cmd)?;
        let out = cmd
            .output()
            .await
            .map_err(|e| format!("无法执行签发脚本: {e}"))?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let reason = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("签发脚本失败");
        Err(reason.trim().to_string())
    }

    /// `openssl x509 -checkend 30d`：判过期边缘；执行失败按“需要补签”处理（不断链）。
    async fn cert_expiring(&self, crt: &Path) -> bool {
        let mut cmd = Command::new("openssl");
        if let Err(e) = self.apply_bin_prefix(&mut cmd) {
            log::warn!("无法检查证书有效期（按需补签处理）: {e}");
            return true;
        }
        let horizon = EXPIRING_SOON_SECS.to_string();
        cmd.args(["x509", "-checkend", &horizon, "-in"])
            .arg(crt)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        match cmd.output().await {
            Ok(out) => !out.status.success(),
            Err(_) => true,
        }
    }

    /// 若注入了 `bin_prefix` 则前置 PATH（其余命令继承环境）。
    fn apply_bin_prefix(&self, cmd: &mut Command) -> Result<(), String> {
        let Some(prefix) = &self.bin_prefix else {
            return Ok(());
        };
        let base = env::var_os("PATH").unwrap_or_default();
        let joined = env::join_paths(
            std::iter::once(prefix.clone()).chain(env::split_paths(&base)),
        )
        .map_err(|e| format!("构造 PATH 失败: {e}"))?;
        cmd.env("PATH", joined);
        Ok(())
    }

    /// 触发换表回调（锁外执行，避免与 `list()` 读锁死锁）；Err 仅 warn、不回滚。
    async fn fire_reload(&self) {
        let cb = self.reload.read().await.clone();
        if let Some(cb) = cb
            && let Err(e) = cb()
        {
            log::warn!("证书表热加载失败（不回滚）: {e}");
        }
    }
}

/// 读取域名列表：缺失/损坏 → warn + 空表，绝不改写原文件；成功则归一（小写/去重/排序）。
fn read_json(path: &Path) -> Vec<String> {
    let s = match fs::read_to_string(path) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound) => {
            log::warn!("域名列表 {} 不存在，以空表启动", path.display());
            return Vec::new();
        }
        Err(e) => {
            log::warn!(
                "恢复失败: 域名列表 {} 无法读取（{e}），已保留原文件",
                path.display()
            );
            return Vec::new();
        }
        Ok(s) => s,
    };
    match serde_json::from_str::<Vec<String>>(&s) {
        Err(e) => {
            log::warn!("恢复失败: 域名列表损坏（{e}），已保留原文件");
            Vec::new()
        }
        Ok(v) => normalize(v),
    }
}

/// 归一：逐条 trim+小写、去空、排序、去重（边界解析，落盘即此形态）。
fn normalize(mut v: Vec<String>) -> Vec<String> {
    for d in &mut v {
        *d = d.trim().to_lowercase();
    }
    v.retain(|d| !d.is_empty());
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// selftest 目录（project_dir 下独立命名空间），先清后建，测试尾再清。
    fn fixture_dir(tag: &str) -> PathBuf {
        let dir = prelude::project_dir().join(format!("selftest_t3_{tag}"));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(dir.join("certs")).expect("创建 selftest 目录");
        dir
    }

    fn script_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scripts/selfsign.sh")
    }

    fn fixture(tag: &str) -> (DomainStore, PathBuf) {
        let dir = fixture_dir(tag);
        let store = DomainStore::new(
            dir.join("certs"),
            dir.join("ssldomain.json"),
            script_path(),
        );
        (store, dir)
    }

    fn teardown(dir: &Path) {
        fs::remove_dir_all(dir).expect("清理 selftest 目录");
    }

    /// 真 openssl 读证书文本（测试内 std 阻塞可接受：仅测试线程）。
    fn x509_text(crt: &Path, extra: &[&str]) -> String {
        let out = std::process::Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(crt)
            .arg("-noout")
            .args(extra)
            .output()
            .expect("openssl 在 PATH");
        assert!(out.status.success(), "openssl 输出: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn checkend(crt: &Path, secs: &str) -> bool {
        // checkend 成功与否看退出码（stdout 有 "Certificate will not expire" 文本）
        let out = std::process::Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(crt)
            .arg("-noout")
            .arg("-checkend")
            .arg(secs)
            .output()
            .expect("openssl 在 PATH");
        out.status.success()
    }

    #[test]
    fn validate_白名单通过表() {
        // Given/When/Then: 过表逐条归一返回
        assert_eq!(validate("nas.lan").unwrap(), "nas.lan");
        assert_eq!(validate(" a1.b2.c3 ").unwrap(), "a1.b2.c3");
        assert_eq!(validate("192.168.1.50").unwrap(), "192.168.1.50");
        assert_eq!(validate("NAS.LAN").unwrap(), "nas.lan"); // 大写归一后须过
        let edge = format!("x{}", "y".repeat(99)); // 100 字符边缘
        assert_eq!(validate(&edge).unwrap().len(), 100);
    }

    #[test]
    fn validate_白名单拒绝表() {
        let long = "a".repeat(101);
        let rejects: &[(&str, &str)] = &[
            ("A_B.LAN", "非法字符"),
            ("nas;rm", "';'"),
            ("nas`id", "'`'"),
            ("nas$HOME", "'$'"),
            ("../etc/passwd", "路径"),
            ("nas\\lan", "路径"),
            ("nas..lan", "'..'"),
            ("-nas.lan", "开头"),
            ("nas-.lan", "'-'"),
            ("na s", "空白"),
            (long.as_str(), "100"),
        ];
        for (input, marker) in rejects {
            let e = validate(input).unwrap_err();
            assert!(e.contains("域名"), "{input} → {e}");
            assert!(e.contains(marker), "{input} → {e} 应提到 {marker}");
        }
        assert!(validate("").is_err());
    }

    #[tokio::test]
    async fn add_签发入库820天与SAN() {
        let (store, dir) = fixture("add");
        // When: DNS 域名入库（真 openssl 全链）
        store.add("NAS.lan").await.expect("签发成功");
        // Then: json 有序含项、叶文件在位、≈820 天、SAN 匹配、CA 自举
        let json = fs::read_to_string(dir.join("ssldomain.json")).expect("json 已落盘");
        assert_eq!(json, r#"["nas.lan"]"#);
        let crt = dir.join("certs").join("nas.lan.crt");
        assert!(crt.is_file() && dir.join("certs").join("nas.lan.key").is_file());
        assert!(dir.join("certs").join("ca.crt").is_file(), "CA 自举在位");
        assert!(checkend(&crt, "70416000"), "≥815 天有效期");
        assert!(!checkend(&crt, "71366400"), "≤826 天有效期（≈820）");
        assert!(x509_text(&crt, &["-ext", "subjectAltName"]).contains("DNS:nas.lan"));
        // When: IPv4 入库 Then: SAN 走 IP:、json 排序
        store.add("192.168.1.50").await.expect("IPv4 签发");
        assert_eq!(
            fs::read_to_string(dir.join("ssldomain.json")).unwrap(),
            r#"["192.168.1.50","nas.lan"]"#
        );
        let ip_crt = dir.join("certs").join("192.168.1.50.crt");
        assert!(x509_text(&ip_crt, &["-ext", "subjectAltName"])
            .contains("IP Address:192.168.1.50"));
        assert_eq!(store.list().await, vec!["192.168.1.50".to_string(), "nas.lan".to_string()]);
        teardown(&dir);
    }

    #[tokio::test]
    async fn add_幂等中文冲突() {
        let (store, dir) = fixture("idempotent");
        store.add("nas.lan").await.expect("首加");
        let before = fs::read_to_string(dir.join("ssldomain.json")).unwrap();
        // When: 同域二加（大写变体，归一后同域）
        let e = store.add("NAS.LAN").await.unwrap_err();
        // Then: 中文冲突、json 字节不变
        assert!(e.contains("域名") && e.contains("已存在"), "{e}");
        assert_eq!(fs::read_to_string(dir.join("ssldomain.json")).unwrap(), before);
        teardown(&dir);
    }

    #[tokio::test]
    async fn add_失败零污染_假openssl() {
        let (store, dir) = fixture("fake");
        let fakebin = dir.join("fakebin");
        fs::create_dir_all(&fakebin).expect("fakebin");
        fs::write(fakebin.join("openssl"), "#!/bin/sh\necho \"假 openssl：故意失败\" >&2\nexit 1\n")
            .expect("写假 openssl");
        fs::set_permissions(fakebin.join("openssl"), fs::Permissions::from_mode(0o755)).unwrap();
        let store = store.with_bin_prefix(fakebin);
        // When: PATH 前置假 openssl → add 失败
        let e = store.add("nas.lan").await.unwrap_err();
        // Then: 中文原因、json 未落、certs 零残留（无 .crt/.key/.tmp）
        assert!(e.contains("根CA生成失败") || e.contains("确保根CA失败"), "{e}");
        assert!(!dir.join("ssldomain.json").exists(), "json 字节不变（未落盘）");
        let entries: Vec<_> = fs::read_dir(dir.join("certs"))
            .expect("certs 目录")
            .collect();
        assert_eq!(entries.len(), 0, "certs 零残留: {entries:?}");
        assert_eq!(store.list().await, Vec::<String>::new(), "内存表未换");
        teardown(&dir);
    }

    #[tokio::test]
    async fn remove_删叶留CA空表合法() {
        let (store, dir) = fixture("remove");
        store.add("nas.lan").await.expect("首加");
        let certs = dir.join("certs");
        // When: 删除（大写变体归一）
        store.remove("NAS.LAN").await.expect("删除成功");
        // Then: 叶文件消失、ca.crt 存活、json 更新为空表
        assert!(!certs.join("nas.lan.crt").exists());
        assert!(!certs.join("nas.lan.key").exists());
        assert!(certs.join("ca.crt").is_file() && certs.join("ca.key").is_file(), "CA 永留");
        assert_eq!(fs::read_to_string(dir.join("ssldomain.json")).unwrap(), "[]");
        // When: 再删 Then: 中文不存在错误
        let e = store.remove("nas.lan").await.unwrap_err();
        assert!(e.contains("域名") && e.contains("不存在"), "{e}");
        teardown(&dir);
    }

    #[tokio::test]
    async fn 落盘排序去重小写字节() {
        let (store, dir) = fixture("sort");
        // When: 乱序+大写交错入库
        store.add("z.lan").await.expect("z");
        store.add("A.lan").await.expect("A");
        store.add("m.lan").await.expect("m");
        // Then: 落盘字节 = 去重/小写/排序紧凑数组
        assert_eq!(
            fs::read_to_string(dir.join("ssldomain.json")).unwrap(),
            r#"["a.lan","m.lan","z.lan"]"#
        );
        teardown(&dir);
    }

    #[tokio::test]
    async fn regenerate_补缺复原() {
        let (store, dir) = fixture("regen");
        store.add("nas.lan").await.expect("nas");
        store.add("z.lan").await.expect("z");
        let certs = dir.join("certs");
        let z_crt = certs.join("z.lan.crt");
        let z_before = fs::read(&z_crt).expect("z 叶在位");
        // When: 手删一叶后跑补签
        fs::remove_file(certs.join("nas.lan.crt")).expect("手删");
        let errors = store.regenerate_pass().await;
        // Then: 零错误、缺者复原可读、未缺者字节不变（绝不断链、不误伤）
        assert_eq!(errors, Vec::<String>::new(), "{errors:?}");
        let nas_crt = certs.join("nas.lan.crt");
        assert!(nas_crt.is_file(), "补缺复原");
        assert!(checkend(&nas_crt, "70416000"), "补签证书有效期达标");
        assert_eq!(fs::read(&z_crt).expect("z 仍读"), z_before, "未缺者不动");
        teardown(&dir);
    }

    #[tokio::test]
    async fn 损坏列表_空表字节保真() {
        let dir = fixture_dir("corrupt");
        let json = dir.join("ssldomain.json");
        let garbage = "{ not valid json ]";
        fs::write(&json, garbage).expect("写损坏文件");
        // When: 从损坏文件装配
        let store = DomainStore::new(dir.join("certs"), json.clone(), script_path());
        // Then: 空表 + 原文件字节保真（绝不改写）
        assert_eq!(store.list().await, Vec::<String>::new());
        assert_eq!(fs::read_to_string(&json).unwrap(), garbage);
        teardown(&dir);
    }

    #[tokio::test]
    async fn reload_回调触发与Err不回滚() {
        let (store, dir) = fixture("reload");
        let count = Arc::new(AtomicUsize::new(0));
        let cb: Reload = {
            let c = Arc::clone(&count);
            Arc::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        };
        store.set_reload(cb).await;
        // When: 成功回调下入库 Then: 回调触发一次
        store.add("nas.lan").await.expect("首加");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // When: 换故意失败的回调再入库 Then: add 仍 Ok、json 已提交（不回滚）
        let bad: Reload = Arc::new(|| Err("证书表换表故意失败".to_string()));
        store.set_reload(bad).await;
        store.add("z.lan").await.expect("reload Err 不回滚");
        assert_eq!(count.load(Ordering::SeqCst), 1, "失败回调不计数");
        assert_eq!(
            fs::read_to_string(dir.join("ssldomain.json")).unwrap(),
            r#"["nas.lan","z.lan"]"#
        );
        teardown(&dir);
    }

    #[test]
    fn ca幂等与leaf自动bootstrap() {
        let dir = fixture_dir("caboot");
        let certs = dir.join("certs");
        let s = script_path();
        // When: ca 首跑+二跑 Then: 存在即跳过、ca.crt 字节一致
        let out1 = std::process::Command::new("bash")
            .arg(&s).args(["ca"]).arg(&certs)
            .output().expect("bash");
        assert!(out1.status.success(), "ca 首跑: {out1:?}");
        let b1 = fs::read(certs.join("ca.crt")).expect("ca.crt");
        let out2 = std::process::Command::new("bash")
            .arg(&s).args(["ca"]).arg(&certs)
            .output().expect("bash");
        assert!(out2.status.success(), "ca 二跑: {out2:?}");
        assert_eq!(fs::read(certs.join("ca.crt")).expect("ca.crt"), b1, "幂等字节一致");
        // When: 删 CA 后直接 leaf Then: 自动 bootstrap CA + 叶在位
        fs::remove_file(certs.join("ca.crt")).unwrap();
        fs::remove_file(certs.join("ca.key")).unwrap();
        let out3 = std::process::Command::new("bash")
            .arg(&s).args(["leaf"]).arg(&certs).arg("boot.lan")
            .output().expect("bash");
        assert!(out3.status.success(), "leaf bootstrap: {out3:?}");
        assert!(certs.join("ca.crt").is_file(), "CA 自动重建");
        assert!(certs.join("boot.lan.crt").is_file(), "叶在位");
        teardown(&dir);
    }
}
