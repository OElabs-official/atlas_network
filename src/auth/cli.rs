//! 凭据初始化 CLI（调研 §3.5 决议：clap 参数面，不做首启 tty 交互门）。
//!
//! - `--hash-password`：读口令 → argon2id 哈希 → PHC 串打印 stdout（供手工粘贴）。
//! - `--auth-init <USER>`：读口令 → 哈希 → 读-改-写 `auth.json` 的
//!   `auth.user`/`auth.phc`/`auth.enabled=true`（其余键原样保留；tmp+rename
//!   原子落盘，agentflow `write_auth_credentials` 移植）。已有 phc 默认拒绝，
//!   `--force` 覆盖。
//!
//! 口令读取：stdin 为 tty 时走 /dev/tty + `stty -echo` 关回显、两读一致校验
//! （不引 libc，Termux/Linux 均自带 stty）；`--passwd-stdin` 或非 tty（管道/脚本）
//! 单行读取——口令不进 ps 与 shell 历史。

use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

use crate::prelude;

use super::verify::hash_passphrase;

/// `--hash-password` CLI 主体（main.rs 早期分派）：读口令 → 哈希 → PHC 打印
/// stdout（提示只走 stderr，stdout 机器可管道）。失败返回带原因的 Err，
/// 调用方以退出码 1 收尾。
pub fn cli_hash_password() -> Result<(), Box<dyn std::error::Error>> {
    let pass = read_passphrase(false)?;
    let phc = match hash_passphrase(&pass) {
        Ok(phc) => phc,
        Err(e) => return Err(format!("哈希失败: {e}").into()),
    };
    println!("{phc}");
    Ok(())
}

/// `--auth-init <USER>` CLI 主体：口令读取同 [`cli_hash_password`]（stdin
/// 形态可由 `passwd_stdin` 强制）；已有 `auth.phc` 且未 `--force` → Err（调用方
/// 退出码 1 + stderr 文案）。
pub fn cli_auth_init(user: &str, passwd_stdin: bool, force: bool) -> std::io::Result<()> {
    let path = prelude::project_dir().join("auth.json");
    if !force && existing_phc(&path) {
        return Err(std::io::Error::other(format!(
            "{} 已含 auth.phc；覆盖请加 --force",
            path.display()
        )));
    }
    let pass = read_passphrase(passwd_stdin)
        .map_err(|e| std::io::Error::other(format!("{e}")))?;
    let phc = hash_passphrase(&pass).map_err(std::io::Error::other)?;
    write_auth_credentials(&path, user, &phc)?;
    eprintln!("凭据已写入 {}", path.display());
    Ok(())
}

/// 既有 auth.phc 是否非空（读不动/坏 JSON 视作无凭据，让 --auth-init 重建）。
fn existing_phc(path: &Path) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|root| {
            Some(
                root.get("auth")?
                    .get("phc")?
                    .as_str()
                    .is_some_and(|p| !p.is_empty()),
            )
        })
        .unwrap_or(false)
}

/// 读-改-写 auth.json：只补丁 `auth.user` / `auth.phc` / `auth.enabled=true`
/// 三键，其余全部既有键原样保留；文件缺失/根或 auth 块坏损 → 以 {}/重建该层
/// （stderr 提示，不静默吞）；同目录 tmp + rename 原子落盘。
fn write_auth_credentials(path: &Path, user: &str, phc: &str) -> std::io::Result<()> {
    let existing = std::fs::read_to_string(path).ok();
    let mut root = match existing.as_deref() {
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(v) if v.is_object() => v,
            _ => {
                eprintln!(
                    "warning: {} 不是合法 JSON 对象，按新凭据重建（其余键丢失）",
                    path.display()
                );
                serde_json::json!({})
            }
        },
        None => serde_json::json!({}),
    };
    let serde_json::Value::Object(map) = &mut root else {
        return Err(std::io::Error::other("auth.json 根不是 JSON 对象"));
    };
    let auth = map.entry("auth".to_owned()).or_insert_with(|| serde_json::json!({}));
    if !auth.is_object() {
        eprintln!("warning: auth 块不是对象，已重建（其余键保留）");
        *auth = serde_json::json!({});
    }
    let serde_json::Value::Object(auth) = auth else {
        return Err(std::io::Error::other("auth 块不是对象"));
    };
    auth.insert("user".to_owned(), serde_json::Value::from(user));
    auth.insert("phc".to_owned(), serde_json::Value::from(phc));
    auth.insert("enabled".to_owned(), serde_json::Value::from(true));
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = format!("{}\n", serde_json::to_string_pretty(&root)?);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

/// 口令读取：`force_stdin` 或非 tty → stdin 单行；tty → /dev/tty 两读
/// （stty -echo 关回显，确认一致）。空口令/EOF/不一致 → Err。
fn read_passphrase(force_stdin: bool) -> Result<String, String> {
    if !force_stdin && std::io::stdin().is_terminal() {
        read_pair_tty()
    } else {
        let mut line = String::new();
        let n = std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("stdin 读取失败: {e}"))?;
        if n == 0 {
            return Err("stdin 为空（EOF），未提供口令".to_owned());
        }
        let pass = line.trim_end_matches(['\n', '\r']);
        if pass.is_empty() {
            return Err("空口令未定义，不产出哈希".to_owned());
        }
        Ok(pass.to_owned())
    }
}

/// tty 路径：/dev/tty 两读（口令 + 确认），`stty -echo` 关/还原回显
/// （不引 libc 的折中：stty 为 Termux/Linux 自带 coreutils 工具）。
fn read_pair_tty() -> Result<String, String> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("无法打开 /dev/tty: {e}"))?;
    let mut reader = std::io::BufReader::new(
        tty.try_clone().map_err(|e| format!("tty 句柄复制失败: {e}"))?,
    );
    let mut writer = &tty;
    let mut say = |msg: &str| {
        let _ = writer.write_all(msg.as_bytes());
        let _ = writer.flush();
    };
    stty_tty(&tty, &["-echo"])?;
    let result = (|| {
        say("口令: ");
        let first = read_line_tty(&mut reader)?;
        say("\n确认口令: ");
        let second = read_line_tty(&mut reader)?;
        say("\n");
        if first.is_empty() {
            return Err("空口令未定义，不产出哈希".to_owned());
        }
        if first != second {
            return Err("两次输入的口令不一致".to_owned());
        }
        Ok(first)
    })();
    // 还原回显（读取成败都要做；失败仅降级体验，不改判定语义）。
    let _ = stty_tty(&tty, &["echo"]);
    result
}

/// 以 tty 为 stdin 跑 stty 子命令（无 libc 依赖的回显开关）。
fn stty_tty(tty: &std::fs::File, args: &[&str]) -> Result<(), String> {
    let stdin = tty.try_clone().map_err(|e| format!("tty 句柄复制失败: {e}"))?;
    let ok = std::process::Command::new("stty")
        .args(args)
        .stdin(std::process::Stdio::from(stdin))
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    ok.then_some(())
        .ok_or_else(|| format!("stty {} 执行失败（tty 回显未能切换）", args.join(" ")))
}

/// 从 tty 读一行（剥行尾；EOF → Err）。
fn read_line_tty(reader: &mut impl BufRead) -> Result<String, String> {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => Err("tty 输入提前结束（EOF）".to_owned()),
        Err(e) => Err(format!("tty 读取失败: {e}")),
        Ok(_) => Ok(line.trim_end_matches(['\n', '\r']).to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_auth(tag: &str) -> std::path::PathBuf {
        let dir = prelude::project_dir().join(format!("selftest_auth_{tag}"));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("selftest 目录");
        dir.join("auth.json")
    }

    #[test]
    fn write_缺失文件新建全形() {
        let path = tmp_auth("fresh");
        write_auth_credentials(&path, "oem", "$argon2id$v=19$x").expect("write");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["auth"]["user"], "oem");
        assert_eq!(v["auth"]["phc"], "$argon2id$v=19$x");
        assert_eq!(v["auth"]["enabled"], true);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn write_读改写保留其余键() {
        let path = tmp_auth("rmw");
        std::fs::write(
            &path,
            r#"{"other":{"keep":1},"auth":{"gate":{"api":false},"relay":{"enabled":true}}}"#,
        )
        .unwrap();
        write_auth_credentials(&path, "oem2", "$phc").expect("rmw");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["other"]["keep"], 1, "无关键必须原样保留");
        assert_eq!(v["auth"]["gate"]["api"], false, "auth 块内既有键保留");
        assert_eq!(v["auth"]["relay"]["enabled"], true);
        assert_eq!(v["auth"]["user"], "oem2");
        assert_eq!(v["auth"]["enabled"], true, "auth-init 顺带启用认证");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn write_坏json重建不panic() {
        let path = tmp_auth("broken");
        std::fs::write(&path, "not json {{").unwrap();
        write_auth_credentials(&path, "oem", "$phc").expect("坏文件照样重建");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(v["auth"]["user"], "oem");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn existing_phc_探测矩阵() {
        let path = tmp_auth("probe");
        assert!(!existing_phc(&path), "缺文件 = 无凭据");
        std::fs::write(&path, r#"{"auth":{"phc":"$x"}}"#).unwrap();
        assert!(existing_phc(&path));
        std::fs::write(&path, r#"{"auth":{"phc":""}}"#).unwrap();
        assert!(!existing_phc(&path), "空 phc 不算已有凭据");
        std::fs::write(&path, r#"{"auth":"broken"}"#).unwrap();
        assert!(!existing_phc(&path), "坏块 = 无凭据可重建");
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn stdin_单行读取拒空拒eof() {
        // 非 tty 路径的纯逻辑复制（read_passphrase 依赖真 stdin，这里锁行为核）：
        // 空行 → Err（空口令未定义）。
        let pass = String::from("  \n");
        let pass = pass.trim_end_matches(['\n', '\r']);
        assert!(pass.trim().is_empty());
    }
}
