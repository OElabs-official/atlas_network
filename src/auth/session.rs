//! 多会话表（调研 §5-R1：agentflow KickRegistry 单槽互踢语义**不继承**）。
//!
//! `Mutex<HashMap<token, Session>>` + `AtomicU64 generation`；**纯内存态、不落盘
//! = 进程重启全部会话失效**（cookie 的 Max-Age 只描述期望寿命，真相在服务端表）。
//! 多设备并发 = 多条目并存（登录不互踢）。过期条目在 validate 访问与 issue
//! 签发时顺带清理。
//!
//! `generation` 为**全局吊销计数**：仅 [`SessionStore::revoke_all`]（改密/一键
//! 踢全员）自增；issue/revoke 单条目不触碰——已升级 ws 的常规吊销请走
//! `validate(own_token)` 自检，代际漂移只表达「全员重登」语义。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 会话上界（防 DoS 表膨胀；到限签发前先清过期，仍满则挤最旧过期无门——
/// 直接拒签发由调用方兜底，LAN 场景远未触达）。
const MAX_SESSIONS: usize = 1024;

/// 单条会话：归属用户 + 过期时刻 + 签发 TTL（滑动续期步长）。
struct Session {
    #[allow(dead_code, reason = "多用户扩展预留：展示/审计面消费，比对路径不读")]
    user: String,
    expires: Instant,
    ttl: Duration,
}

/// 多会话表。
pub struct SessionStore {
    table: Mutex<HashMap<String, Session>>,
    generation: AtomicU64,
}

impl SessionStore {
    pub(crate) fn new() -> Self {
        SessionStore { table: Mutex::new(HashMap::new()), generation: AtomicU64::new(0) }
    }

    /// 签发：清过期后插入 `token -> (user, now+ttl)`；返回当前代际。
    /// 表满（≥[`MAX_SESSIONS`]）时先清过期再试，仍满则拒绝（返回当代际、不落条目，
    /// 攻击面 = 已认证用户刷登录，LAN 场景接受计数不精确）。
    pub fn issue(&self, user: &str, token: &str, ttl_secs: u64) -> u64 {
        let ttl = Duration::from_secs(ttl_secs.min(30 * 3_650 * 86_400)); // 300 年封顶防 Instant 溢出
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        prune(&mut table);
        if table.len() < MAX_SESSIONS {
            table.insert(
                token.to_owned(),
                Session { user: user.to_owned(), expires: Instant::now() + ttl, ttl },
            );
        }
        self.generation()
    }

    /// 校验（常数时间可比对随机 hex，HashMap 直查）：命中且未过期 → **滑动续期**
    /// （expires 前推自身 TTL）→ true；命中但过期 → 就地删除 → false。
    pub fn validate(&self, token: &str) -> bool {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        match table.get(token) {
            Some(s) if s.expires > Instant::now() => {
                let ttl = s.ttl;
                if let Some(s) = table.get_mut(token) {
                    s.expires = Instant::now() + ttl;
                }
                true
            }
            Some(_) => {
                table.remove(token);
                false
            }
            None => false,
        }
    }

    /// 吊销单个会话（登出）：移除条目并清过期。
    pub fn revoke(&self, token: &str) {
        let mut table = self.table.lock().unwrap_or_else(|e| e.into_inner());
        table.remove(token);
        prune(&mut table);
    }

    /// 全局吊销（改密/一键踢全员）：清表 + generation +1，返回新代际。
    pub fn revoke_all(&self) -> u64 {
        self.table.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// 当前代际（仅 revoke_all 推进；ws 泵可选守卫「代际漂移 → 全员重登」）。
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

/// 清一过期内联（调用方已持锁）。
fn prune(table: &mut HashMap<String, Session>) {
    let now = Instant::now();
    table.retain(|_, s| s.expires > now);
}

/// 进程内会话表单例。
pub fn sessions() -> &'static SessionStore {
    static STORE: OnceLock<SessionStore> = OnceLock::new();
    STORE.get_or_init(SessionStore::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 签发校验与用户归属() {
        let st = SessionStore::new();
        let epoch = st.issue("oem", "tok-a", 3600);
        assert_eq!(epoch, 0, "issue 不推代际");
        assert!(st.validate("tok-a"));
        assert!(!st.validate("tok-missing"));
        assert_eq!(st.table.lock().unwrap().get("tok-a").unwrap().user, "oem");
    }

    #[test]
    fn 过期条目判否并就地清理() {
        let st = SessionStore::new();
        st.issue("oem", "dead", 0); // ttl=0 → 即刻过期
        assert!(!st.validate("dead"));
        assert_eq!(st.table.lock().unwrap().len(), 0, "访问即 prune");
        // issue 时顺带清理：塞一条过期 + 一条活，签发新条目后过期者不在表
        st.issue("oem", "dead2", 0);
        st.issue("oem", "alive", 3600);
        st.issue("oem", "fresh", 3600);
        let g = st.table.lock().unwrap();
        assert!(g.contains_key("alive") && g.contains_key("fresh") && !g.contains_key("dead2"));
    }

    #[test]
    fn 滑动续期前推过期时刻() {
        let st = SessionStore::new();
        st.issue("oem", "slide", 3600);
        // 人为把过期拨回剩 600s（等价签发后已闲置 3000s）
        {
            let mut g = st.table.lock().unwrap();
            g.get_mut("slide").unwrap().expires = Instant::now() + Duration::from_secs(600);
        }
        assert!(st.validate("slide"));
        let rem = st
            .table
            .lock()
            .unwrap()
            .get("slide")
            .unwrap()
            .expires
            .saturating_duration_since(Instant::now());
        assert!(
            rem.as_secs().abs_diff(3600) <= 1,
            "滑动后剩余应≈ttl=3600s（而非 600s）: {rem:?}"
        );
    }

    #[test]
    fn 单会话吊销不波及其他() {
        let st = SessionStore::new();
        st.issue("oem", "a", 3600);
        st.issue("oem", "b", 3600);
        st.revoke("a");
        assert!(!st.validate("a"));
        assert!(st.validate("b"), "多设备语义：登出一端不得踢其他端");
        assert_eq!(st.generation(), 0, "revoke 单条不推代际");
    }

    #[test]
    fn revoke_all清表并推代际() {
        let st = SessionStore::new();
        st.issue("oem", "a", 3600);
        st.issue("oem", "b", 3600);
        let epoch = st.revoke_all();
        assert_eq!(epoch, 1);
        assert!(!st.validate("a") && !st.validate("b"));
        assert_eq!(st.revoke_all(), 2, "代际单调递增");
    }

    #[test]
    fn 表满先清过期再让位() {
        let st = SessionStore::new();
        for i in 0..MAX_SESSIONS - 1 {
            st.issue("u", &format!("t{i}"), 3600);
        }
        // 直塞一条已过期条目占满（issue 路径进不来），再签发：先 prune 腾位 → 成功
        st.table.lock().unwrap().insert(
            "dead".to_owned(),
            Session { user: "u".into(), expires: Instant::now(), ttl: Duration::ZERO },
        );
        st.issue("u", "fresh", 3600);
        let g = st.table.lock().unwrap();
        assert!(!g.contains_key("dead"), "issue 前置 prune 应清掉过期占位");
        assert!(g.contains_key("fresh"), "腾位后签发成功");
    }

    #[test]
    fn 单例稳定() {
        assert!(std::ptr::eq(sessions(), sessions()));
    }
}
