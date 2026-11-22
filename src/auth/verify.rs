//! 口令校验（移植自 atlas_agentflow `auth.rs`，剥离 PAM/后端选择分支）：
//! argon2id PHC 比对 + 校验线程模型 + 失败冷却。
//!
//! # 校验线程模型
//! argon2 是内存/计算密集操作，绝不在 async 线程上跑：[`argon2_verify`] 每次派生
//! **专用 std::thread** 并经 mpsc 回传结果；全局 [`HASH_LOCK`] 串行化并发校验
//! （防并行哈希 DoS，全进程同时至多一个 argon2 实例）。[`verify_login`] 因此是
//! **阻塞函数**，HTTP 处理器须经 `web::block` 调用（见 `login::login_post`）。
//!
//! # 失败冷却
//! 任一失败（无凭据/用户不符/口令错/空口令）后全局记录失败时刻（[`LAST_FAIL`]）：
//! 该次调用垫满 [`FAIL_COOLDOWN`]，下一次调用先补足余额。冷却簿记锁只覆盖时间戳
//! 读写，睡眠不持锁。空口令不送哈希；错误用户名也照常付一次哈希成本
//! （用户枚举与口令错误的耗时对齐，timing oracle 收敛）。

use std::fmt;
use std::sync::mpsc::channel;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;

use super::{AuthCfg, config};

/// 失败冷却时长：任一校验失败后，该次调用与下一次调用各至少被垫到此刻长。
pub const FAIL_COOLDOWN: Duration = Duration::from_millis(500);

/// 全局校验串行锁：临界区 = 一次 off-thread argon2 哈希（worker 线程内持有）。
static HASH_LOCK: Mutex<()> = Mutex::new(());

/// 最近一次校验失败时刻（冷却簿记；锁只保护时间戳读写，睡眠不持锁）。
static LAST_FAIL: Mutex<Option<Instant>> = Mutex::new(None);

/// 校验失败类型（登录面映射：NoCredential → 503、BadCredentials → 401）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// 服务端未配置凭据（无 phc）。
    NoCredential,
    /// 用户或口令不符（含空口令）。
    BadCredentials,
}

/// 一次 off-thread 哈希的时序凭据：结果 + 临界区时间窗 + 执行线程
/// （供测试断言「串行无重叠」「不在调用方线程上执行」）。
#[derive(Clone)]
pub struct VerifyTiming {
    /// phc 解析成功且口令匹配。
    pub ok: bool,
    /// 校验开始时刻（已持有 [`HASH_LOCK`]）。
    pub hash_start: Instant,
    /// 校验结束时刻（仍持有 [`HASH_LOCK`]，释放紧随其后）。
    pub hash_end: Instant,
    /// 实际执行校验的专用线程。
    pub hash_thread: thread::ThreadId,
}

impl fmt::Debug for VerifyTiming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyTiming")
            .field("ok", &self.ok)
            .field(
                "hash_micros",
                &self.hash_end.saturating_duration_since(self.hash_start).as_micros(),
            )
            .field("hash_thread", &self.hash_thread)
            .finish()
    }
}

/// 一次校验的完整结局：判定 + 哈希时序（空口令/无凭据跳过哈希 → None）。
pub struct VerifyOutcome {
    pub res: Result<(), AuthError>,
    pub timing: Option<VerifyTiming>,
}

/// 校验所需的配置快照（owned：经 `web::block` 移入 worker，不受生命周期束缚）。
pub struct VerifyCtx {
    /// 配置用户名（空 = 未配置，比对侧必败）。
    pub cfg_user: String,
    /// 配置 PHC 串（调用方保证非 None 才构造本快照）。
    pub phc: String,
}

/// 登录校验公共入口（阻塞；HTTP 侧经 `web::block` 调用）：读生效配置后走
/// [`verify_material`]，无 phc 直接 NoCredential（含冷却垫底）。
pub fn verify_login(user: &str, pass: &str) -> Result<(), AuthError> {
    attempt(config(), user, pass).res
}

/// 配置注入切口（测试直接驱动，不依赖本机 auth.json）。
pub(crate) fn attempt(cfg: &AuthCfg, user: &str, pass: &str) -> VerifyOutcome {
    let Some(phc) = cfg.phc.clone() else {
        let t0 = Instant::now();
        wait_out_cooldown();
        register_failure(t0);
        return VerifyOutcome { res: Err(AuthError::NoCredential), timing: None };
    };
    verify_material(VerifyCtx { cfg_user: cfg.user.clone(), phc }, user.to_owned(), pass.to_owned())
}

/// 校验主体：冷却前置 → 空口令跳过哈希 → 专用线程 argon2 → 常数时间用户比对 →
/// 失败登记冷却。用户不符仍照常哈希一次（计时侧信道对齐，同 agentflow）。
pub(crate) fn verify_material(ctx: VerifyCtx, user: String, pass: String) -> VerifyOutcome {
    let t0 = Instant::now();
    wait_out_cooldown();
    let timing = if pass.is_empty() {
        None
    } else {
        Some(argon2_verify(&ctx.phc, pass.as_bytes()))
    };
    let user_ok = !ctx.cfg_user.is_empty() && ct_eq(user.as_bytes(), ctx.cfg_user.as_bytes());
    if user_ok && timing.as_ref().is_some_and(|t| t.ok) {
        VerifyOutcome { res: Ok(()), timing }
    } else {
        register_failure(t0);
        VerifyOutcome { res: Err(AuthError::BadCredentials), timing }
    }
}

/// 专用线程 + mpsc（agentflow PTY reader 模式）执行 argon2id 校验；
/// [`HASH_LOCK`] 全局串行化并发哈希。worker 中毒/panic 降级为校验失败。
fn argon2_verify(phc: &str, pass: &[u8]) -> VerifyTiming {
    let (tx, rx) = channel();
    let phc = phc.to_owned();
    let pass = pass.to_vec();
    let worker = thread::spawn(move || {
        let serial = HASH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let start = Instant::now();
        let ok = PasswordHash::new(&phc)
            .map(|parsed| Argon2::default().verify_password(&pass, &parsed).is_ok())
            .unwrap_or(false);
        let end = Instant::now();
        drop(serial);
        let _ = tx.send(VerifyTiming {
            ok,
            hash_start: start,
            hash_end: end,
            hash_thread: thread::current().id(),
        });
    });
    rx.recv().unwrap_or_else(|_| VerifyTiming {
        ok: false,
        hash_start: Instant::now(),
        hash_end: Instant::now(),
        hash_thread: worker.thread().id(),
    })
}

/// 冷却前置：距上次失败不足 [`FAIL_COOLDOWN`] 时补足余额（读时间戳后即放锁再睡）。
fn wait_out_cooldown() {
    let pending = LAST_FAIL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map_or(Duration::ZERO, |t| FAIL_COOLDOWN.saturating_sub(t.elapsed()));
    if pending > Duration::ZERO {
        thread::sleep(pending);
    }
}

/// 冷却登记：记录失败时刻（瞬态临界区），再把本次调用垫满 [`FAIL_COOLDOWN`]。
fn register_failure(since: Instant) {
    *LAST_FAIL.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    if let Some(sleep) = FAIL_COOLDOWN.checked_sub(since.elapsed()) {
        thread::sleep(sleep);
    }
}

/// 无时长泄漏的等长比对：XOR 累加器覆盖全长输入（agentflow main.rs 移植，
/// 用户名 / 中继 token 比对共用）。
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

/// 口令 → argon2id PHC 串（随机 16 字节盐，`Argon2::default()` 参数自描述）。
/// `--hash-password` / `--auth-init` CLI 与测试往返共用此切口。
pub(crate) fn hash_passphrase(pass: &str) -> Result<String, argon2::password_hash::Error> {
    Argon2::default()
        .hash_password(pass.as_bytes())
        .map(|phc| phc.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 冷却垫底断言的容差：sleep 粒度只多不少，留 50ms 防 flake。
    const COOLDOWN_GUARD: Duration = Duration::from_millis(450);

    fn cfg_with(user: &str, phc: Option<String>) -> AuthCfg {
        AuthCfg { user: user.to_owned(), phc, ..AuthCfg::default() }
    }

    /// 往返：CLI 同款 hash_passphrase 产出 `$argon2id$` PHC，verify 接受且哈希
    /// 落在专用线程；错口令/空口令/用户不符/篡改 PHC 一律 BadCredentials 且垫满
    /// 冷却（agentflow 已知 PHC 测试移植）。
    #[test]
    fn argon2往返与拒绝矩阵() {
        let phc = hash_passphrase("correct horse battery").expect("hash ok");
        assert!(phc.starts_with("$argon2id$"), "PHC 形态: {phc}");
        let cfg = cfg_with("oem", Some(phc.clone()));

        let out = attempt(&cfg, "oem", "correct horse battery");
        assert_eq!(out.res, Ok(()));
        let t = out.timing.expect("正确口令必须真哈希");
        assert!(t.ok && t.hash_end >= t.hash_start);
        assert_ne!(
            t.hash_thread,
            thread::current().id(),
            "哈希必须在专用线程执行，不得落在调用方线程"
        );

        for (label, user, pass) in [
            ("wrong-pass", "oem", "nope"),
            ("empty-pass", "oem", ""),
            ("wrong-user", "intruder", "correct horse battery"),
        ] {
            let t0 = Instant::now();
            let out = attempt(&cfg, user, pass);
            assert_eq!(out.res, Err(AuthError::BadCredentials), "{label}");
            assert!(t0.elapsed() >= COOLDOWN_GUARD, "{label} 未垫满冷却: {:?}", t0.elapsed());
            if label == "wrong-user" {
                assert!(out.timing.is_some(), "{label} 也必须付一次哈希成本（计时对齐）");
            }
        }

        // 篡改 PHC 末位 → 拒绝。
        let mut tampered = phc.clone();
        let last = tampered.pop().expect("non-empty phc");
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        let out = attempt(&cfg_with("oem", Some(tampered)), "oem", "correct horse battery");
        assert_eq!(out.res, Err(AuthError::BadCredentials), "篡改 PHC 必须被拒绝");
    }

    /// 无 phc：NoCredential（含冷却垫底）；空用户空口令对真实配置必 Err 不 panic。
    #[test]
    fn 无凭据路径含冷却() {
        let cfg = cfg_with("u", None);
        let t0 = Instant::now();
        assert_eq!(attempt(&cfg, "u", "anything").res, Err(AuthError::NoCredential));
        assert!(t0.elapsed() >= COOLDOWN_GUARD, "NoCredential 亦走冷却");
        assert!(verify_login("", "").is_err(), "真实配置下空用户空口令不得通过");
    }

    /// 两次错误尝试：每次自身 ≥500ms 且两次起点间隔 ≥500ms（冷却前置补余额）。
    #[test]
    fn 两次失败被冷却隔开() {
        let cfg = cfg_with("oem", Some(hash_passphrase("pw").unwrap()));
        let start1 = Instant::now();
        assert_eq!(attempt(&cfg, "oem", "bad-1").res, Err(AuthError::BadCredentials));
        let d1 = start1.elapsed();
        let start2 = Instant::now();
        assert_eq!(attempt(&cfg, "oem", "bad-2").res, Err(AuthError::BadCredentials));
        assert!(d1 >= COOLDOWN_GUARD, "第一次错误尝试未垫满冷却: {d1:?}");
        assert!(
            start2 - start1 >= COOLDOWN_GUARD,
            "两次错误尝试间隔 < 冷却: {:?}",
            start2 - start1
        );
    }

    /// 并发双人错误尝试（就绪握手起跑）：两次哈希时间窗互不重叠
    /// （HASH_LOCK 串行化，全进程同时至多一个哈希）。
    #[test]
    fn 并发哈希被串行化() {
        let cfg = Arc::new(cfg_with("oem", Some(hash_passphrase("pw").unwrap())));
        let ready = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for i in 0..2 {
            let cfg = Arc::clone(&cfg);
            let ready = Arc::clone(&ready);
            handles.push(thread::spawn(move || {
                ready.fetch_add(1, Ordering::Release);
                while ready.load(Ordering::Acquire) < 2 {
                    std::hint::spin_loop();
                }
                attempt(&cfg, "oem", &format!("bad-{i}")).timing
            }));
        }
        let out: Vec<_> = handles.into_iter().map(|h| h.join().expect("racer 不得 panic")).collect();
        let (ta, tb) = (&out[0], &out[1]);
        let (ta, tb) = (ta.as_ref(), tb.as_ref());
        assert!(ta.is_some() && tb.is_some(), "错口令必须真哈希");
        let (ta, tb) = (ta.unwrap(), tb.unwrap());
        eprintln!("[evidence] serialized windows: {ta:?} {tb:?}");
        assert!(
            ta.hash_end <= tb.hash_start || tb.hash_end <= ta.hash_start,
            "两次哈希窗口重叠（未被 HASH_LOCK 串行化）: {ta:?} {tb:?}"
        );
    }
}
