//! `--install`：把**当前正在运行的可执行文件**装进平台默认 bin 目录（纯 std，无 libc）。
//!
//! 目标目录解析（`resolve_dest_dir`，输入全显式注入 → 纯逻辑可测）：
//! 1. Termux：`PREFIX` 非空且形如 `.../files/usr`（含 `/data/data/com.termux/files/usr`），
//!    且 `$PREFIX/bin` 为已存在目录 → 装那里（Termux 下 `$PREFIX/bin` 即系统默认 bin）。
//! 2. 常规 Linux：`/usr/local/bin` 写探针通过（实建实删临时文件，权限位推断不可靠）。
//! 3. 回退：`XDG_BIN_HOME`，否则 `$HOME/.local/bin`（缺失则 `create_dir_all`）。
//! 4. 全部不命中 → Err，文案列出已尝试项。
//!
//! 落盘语义：`current_exe` → 同目录 `atlas_network.install_tmp`（`sync_all` + 0755）
//! → `rename` 覆盖 `atlas_network`。原子替换：正被执行的旧二进制与既有文件都不挡路
//! （写同名文件会 ETXTBSY，改名落地点绕开）。

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// 安装后的可执行文件名（与 crate name 一致）。
const BIN: &str = "atlas_network";
/// 同目录落地点（rename 前）。
const TMP: &str = "atlas_network.install_tmp";
/// 目录可写探针文件。
const PROBE: &str = "atlas_network.install_probe";
/// Termux 根后缀：`$PREFIX` 以此结尾才认 Termux 形态（任意 `<…>/files/usr` 均可）。
const TERMUX_USR: &str = "/files/usr";
/// 常规 Linux 的系统级 bin。
const USR_LOCAL_BIN: &str = "/usr/local/bin";

/// 解析输入：env 值与探针结果由调用方注入（矩阵测试不碰真实环境）。
pub struct InstallInputs<'a> {
    /// env `PREFIX`（空串按未设置处理）
    pub prefix: Option<&'a str>,
    /// `$PREFIX/bin` 是否为已存在目录
    pub prefix_bin_is_dir: bool,
    /// `/usr/local/bin` 写探针是否通过
    pub usr_local_writable: bool,
    /// env `XDG_BIN_HOME`
    pub xdg_bin_home: Option<&'a str>,
    /// env `HOME`
    pub home: Option<&'a str>,
}

/// 解析安装目标目录；回退分支负责 `create_dir_all`。全不命中 → Err（列出已尝试项）。
pub fn resolve_dest_dir(inp: &InstallInputs) -> io::Result<PathBuf> {
    let mut tried: Vec<String> = Vec::new();

    if let Some(prefix) = non_empty(inp.prefix) {
        let root = prefix.trim_end_matches('/');
        if root.ends_with(TERMUX_USR) {
            let bin = Path::new(root).join("bin");
            if inp.prefix_bin_is_dir {
                return Ok(bin);
            }
            tried.push(format!("{}（Termux 形态匹配但目录不存在）", bin.display()));
        } else {
            tried.push(format!("PREFIX={prefix}（非 …{TERMUX_USR} 形态）"));
        }
    }

    if inp.usr_local_writable {
        return Ok(PathBuf::from(USR_LOCAL_BIN));
    }
    tried.push(format!("{USR_LOCAL_BIN}（写探针未通过）"));

    if let Some(xdg) = non_empty(inp.xdg_bin_home) {
        let dir = PathBuf::from(xdg);
        return ensure_dir(&dir, &tried);
    }
    match non_empty(inp.home) {
        Some(home) => ensure_dir(&Path::new(home).join(".local/bin"), &tried),
        None => {
            tried.push("$HOME/.local/bin（HOME 未设置）".to_owned());
            Err(no_place(&tried))
        }
    }
}

/// `--install` CLI 主体（main.rs 早期分派）：解析目标 → 原子替换安装 → 返回落地路径。
/// 源与目标同一文件时不做自我覆盖，直接返回目标路径。
pub fn cli_install() -> io::Result<PathBuf> {
    let src = std::env::current_exe()?;
    let prefix = env_str("PREFIX");
    let xdg = env_str("XDG_BIN_HOME");
    let home = env_str("HOME");
    let inp = InstallInputs {
        prefix: prefix.as_deref(),
        prefix_bin_is_dir: prefix
            .as_deref()
            .is_some_and(|p| Path::new(p).join("bin").is_dir()),
        usr_local_writable: dir_writable(Path::new(USR_LOCAL_BIN)),
        xdg_bin_home: xdg.as_deref(),
        home: home.as_deref(),
    };
    let dest = resolve_dest_dir(&inp)?.join(BIN);
    if same_path(&src, &dest) {
        eprintln!("已是目标位置，无需安装：{}", dest.display());
        return Ok(dest);
    }
    let tmp = dest.with_file_name(TMP);
    install_atomic(&src, &tmp, &dest)?;
    Ok(dest)
}

/// tmp 写入 → fsync → 0755 → rename 覆盖 dest（原子替换）。
fn install_atomic(src: &Path, tmp: &Path, dest: &Path) -> io::Result<()> {
    let mut from = fs::File::open(src)?;
    let mut to = fs::File::create(tmp)?;
    io::copy(&mut from, &mut to)?;
    to.sync_all()?;
    to.set_permissions(fs::Permissions::from_mode(0o755))?;
    drop(to);
    fs::rename(tmp, dest)
}

/// 同一文件判定（两侧任一路径不存在即视为不同；`canonicalize` 要求存在）。
fn same_path(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// 目录可写探针：实建实删临时文件（只读挂载 / 无写权限 / 目录不存在都会在此现形）。
fn dir_writable(dir: &Path) -> bool {
    let probe = dir.join(PROBE);
    fs::File::create(&probe).is_ok_and(|f| {
        drop(f);
        fs::remove_file(&probe).is_ok()
    })
}

/// 回退目录落地：缺失则建，失败时把已尝试项并进错误文案。
fn ensure_dir(dir: &Path, tried: &[String]) -> io::Result<PathBuf> {
    fs::create_dir_all(dir).map_err(|e| {
        let mut tried = tried.to_vec();
        tried.push(format!("{}（创建失败: {e}）", dir.display()));
        no_place(&tried)
    })?;
    Ok(dir.to_path_buf())
}

fn no_place(tried: &[String]) -> io::Error {
    io::Error::other(format!("没有可安装的 bin 目录；已尝试：{}", tried.join("、")))
}

/// 空串按未设置处理（`env` 允许空值）。
fn non_empty(v: Option<&str>) -> Option<&str> {
    v.filter(|v| !v.is_empty())
}

fn env_str(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 本设备 /tmp 不可写，测试根固定在这块已验证可写的暂存区。
    const ROOT: &str = "/data/data/com.termux/files/usr/tmp/opencode";

    /// 每个测试独占一个子目录（跨 worktree 并发跑套件也不互踩）。
    fn sandbox(tag: &str) -> PathBuf {
        let dir = Path::new(ROOT).join(format!("atlas_install_selftest_{tag}"));
        fs::remove_dir_all(&dir).ok();
        dir
    }

    fn inputs<'a>(
        prefix: Option<&'a str>,
        pbin: bool,
        ul: bool,
        xdg: Option<&'a str>,
        home: Option<&'a str>,
    ) -> InstallInputs<'a> {
        InstallInputs {
            prefix,
            prefix_bin_is_dir: pbin,
            usr_local_writable: ul,
            xdg_bin_home: xdg,
            home,
        }
    }

    #[test]
    fn 解析_termux_前缀优先于_usr_local_bin() {
        let got = resolve_dest_dir(&inputs(
            Some("/data/data/com.termux/files/usr"),
            true,
            true,
            None,
            None,
        ))
        .expect("termux");
        assert_eq!(got, PathBuf::from("/data/data/com.termux/files/usr/bin"));
    }

    #[test]
    fn 解析_termux_根带尾斜杠同样命中() {
        let got = resolve_dest_dir(&inputs(Some("/opt/x/files/usr/"), true, false, None, None))
            .expect("termux 变体根");
        assert_eq!(got, PathBuf::from("/opt/x/files/usr/bin"));
    }

    #[test]
    fn 解析_termux_形态匹配但_bin_缺失则跳过() {
        let got = resolve_dest_dir(&inputs(Some("/data/data/com.termux/files/usr"), false, true, None, None))
            .expect("降级到 /usr/local/bin");
        assert_eq!(got, PathBuf::from(USR_LOCAL_BIN));
    }

    #[test]
    fn 解析_非_termux_前缀直接跳过() {
        let err = resolve_dest_dir(&inputs(Some("/usr"), true, false, None, None)).unwrap_err();
        assert!(err.to_string().contains("PREFIX=/usr"), "{err}");
    }

    #[test]
    fn 解析_空_prefix_视作未设置() {
        let got = resolve_dest_dir(&inputs(Some(""), false, true, None, None)).expect("探针分支");
        assert_eq!(got, PathBuf::from(USR_LOCAL_BIN));
    }

    #[test]
    fn 解析_探针通过选_usr_local_bin() {
        let got = resolve_dest_dir(&inputs(None, false, true, Some("/xdg"), Some("/home")))
            .expect("探针通过优先");
        assert_eq!(got, PathBuf::from(USR_LOCAL_BIN), "XDG/HOME 不得抢过系统目录");
    }

    #[test]
    fn 解析_探针不过则用_xdg_bin_home() {
        let dir = sandbox("xdg").join("binhome");
        let got = resolve_dest_dir(&inputs(None, false, false, dir.to_str(), None)).expect("xdg");
        assert_eq!(got, dir);
        assert!(dir.is_dir(), "回退目录必须自动创建");
        fs::remove_dir_all(dir.parent().unwrap()).ok();
    }

    #[test]
    fn 解析_无_xdg_则落_HOME_local_bin() {
        let home = sandbox("home");
        let got =
            resolve_dest_dir(&inputs(None, false, false, Some(""), home.to_str())).expect("home");
        assert_eq!(got, home.join(".local/bin"));
        assert!(got.is_dir());
        fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn 解析_无_home_无_xdg_报错列出已尝试() {
        let err = resolve_dest_dir(&inputs(None, false, false, None, None)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(USR_LOCAL_BIN) && msg.contains("HOME"), "{msg}");
    }

    #[test]
    fn 探针_可写目录为真_不存在目录为假() {
        let dir = sandbox("probe");
        fs::create_dir_all(&dir).unwrap();
        assert!(dir_writable(&dir));
        assert!(!dir_writable(&dir.join("nope")), "不存在的目录探针必假");
        assert!(!dir.join(PROBE).exists(), "探针文件用完即删，不留垃圾");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 落盘_模式_0755_且覆盖既有文件_不留临时件() {
        let dir = sandbox("copy");
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src");
        fs::write(&src, b"new-bytes").unwrap();
        let dest = dir.join(BIN);
        fs::write(&dest, b"old-running-binary").unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o600)).unwrap();

        install_atomic(&src, &dir.join(TMP), &dest).expect("install");

        assert_eq!(fs::read(&dest).unwrap(), b"new-bytes", "既有文件被整份替换");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755,
            "旧文件 0600 不得残留"
        );
        assert!(!dir.join(TMP).exists(), "落地点由 rename 消费");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 同路径_已装在同一文件_判真_缺失目标判假() {
        let dir = sandbox("same");
        fs::create_dir_all(&dir).unwrap();
        let a = dir.join(BIN);
        fs::write(&a, b"x").unwrap();
        assert!(same_path(&a, &dir.join(BIN)));
        assert!(!same_path(&a, &dir.join("elsewhere")), "不同文件必假");
        assert!(
            !same_path(&a, &dir.join("missing")),
            "目标不存在时无从比较，判假照常安装"
        );
        fs::remove_dir_all(&dir).ok();
    }
}
