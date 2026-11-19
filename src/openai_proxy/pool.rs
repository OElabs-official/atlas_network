//! 在途并发闸 + per-(endpoint,group) 升档轮询游标（计划 openai-pool-upscale「存储 v2」
//! 同域结构，执行语义消费方为 relay 升档探测，闸仅在该路径生效）。
//!
//! 语义（钉死于计划与决议账）：
//! - [`LoadGauge::try_admit`]：`limit=0` 恒准入（不限，同样计入在途数供 loads 如实
//!   呈现）；`limit>0` 满员拒 `None`，准入则计数 +1，**并发不超卖**（CAS 环）。
//! - [`Guard`]：RAII 计数 −1，三路径（作用域退出 / 显式 `drop` / 提前 `return`）
//!   恰好一次递减；`Send + Sync`（可随 SseBody 跨任务体移动，Todo 2 接线）。
//! - [`LoadGauge::rr_cursor`]：内表 `(endpoint, group) → AtomicUsize`，同键共享
//!   同一游标；[`RrCursor::next`] 环游 `0..len`，`len=0` 返回 0 且无 panic。
//! - 锁面：两表均为进程内 `Mutex<HashMap>`，锁内仅表操作零 I/O 零 await；
//!   计数增减走原子量，不入锁。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// 在途占用守卫：Drop 即对所属端点计数 −1（至多一次，RAII 天然保证）。
/// 显式 `drop`、作用域退出、`return` 携带栈上展开三路共用同一 Drop 路径。
#[derive(Debug)]
pub struct Guard {
    counter: Arc<AtomicU64>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// per-(endpoint, group) 轮询游标句柄（共享 LoadGauge 内表同一计数单元）。
#[derive(Clone, Debug)]
pub struct RrCursor(Arc<AtomicUsize>);

impl RrCursor {
    /// 环游取下一个下标：`0..len` 循环；`len=0`（空组）返回 0 且不推进、不 panic。
    pub fn next(&self, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        self.0.fetch_add(1, Ordering::Relaxed) % len
    }
}

/// 端点在途闸 + RR 游标表（AppState 装载归 Todo 2 装配波）。
#[derive(Debug, Default)]
pub struct LoadGauge {
    counts: Mutex<HashMap<u32, Arc<AtomicU64>>>,
    cursors: Mutex<HashMap<(u32, usize), Arc<AtomicUsize>>>,
}

impl LoadGauge {
    /// 构造（钉死返回 `Arc<Self>`：装配面 AppState 直接持有）。
    #[allow(clippy::new_ret_no_self, reason = "钉死 API：单例语义由装配面 Arc 持有")]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 取（或惰性建）端点计数单元。锁内仅表操作。
    fn counter(&self, endpoint: u32) -> Arc<AtomicU64> {
        let mut table = self.counts.lock().expect("在途表锁不复活（锁内零 I/O）");
        Arc::clone(table.entry(endpoint).or_default())
    }

    /// 尝试准入：`limit=0` 恒 `Some`（不限）；否则 CAS 环上 `current < limit` 才 +1，
    /// 满员 `None`。多线程并发不超卖（超限判定与自增同 CAS 原子对）。
    pub fn try_admit(&self, endpoint: u32, limit: u32) -> Option<Guard> {
        let counter = self.counter(endpoint);
        if limit == 0 {
            counter.fetch_add(1, Ordering::AcqRel);
            return Some(Guard { counter });
        }
        let limit = u64::from(limit);
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Guard { counter }),
                Err(seen) => current = seen,
            }
        }
    }

    /// 端点当前在途数（无表项 = 0）。
    pub fn active(&self, endpoint: u32) -> u64 {
        self.counts
            .lock()
            .expect("在途表锁不复活")
            .get(&endpoint)
            .map_or(0, |c| c.load(Ordering::Acquire))
    }

    /// 取（或惰性建）`(endpoint, group)` 共享 RR 游标。
    pub fn rr_cursor(&self, endpoint: u32, group: usize) -> RrCursor {
        let mut table = self.cursors.lock().expect("游标表锁不复活（锁内零 I/O）");
        let cell = table.entry((endpoint, group)).or_default();
        RrCursor(Arc::clone(cell))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn limit边界_满员拒准入_零为不限() {
        let g = LoadGauge::new();
        assert_eq!(g.active(1), 0, "无占用读数 0");
        let a = g.try_admit(1, 2).expect("1/2 准入");
        let b = g.try_admit(1, 2).expect("2/2 准入");
        assert_eq!(g.active(1), 2);
        assert!(g.try_admit(1, 2).is_none(), "满员拒准入");
        drop(a);
        assert_eq!(g.active(1), 1, "释放一位后回到阈下");
        assert!(g.try_admit(1, 2).is_some(), "阈下恢复准入");
        drop(b);
        assert_eq!(g.active(1), 0, "两位守卫配平归零");
        // limit=0 不限：连发恒 Some，且如实计数（loads 可超阈呈现）。
        let guards: Vec<Guard> = (0..8).filter_map(|_| g.try_admit(9, 0)).collect();
        assert_eq!(guards.len(), 8, "0 = 不限恒准入");
        assert_eq!(g.active(9), 8, "不限路径同样计入在途读数");
    }

    #[test]
    fn 多线程并发准入不超卖() {
        let g = LoadGauge::new();
        const THREADS: usize = 8;
        const LIMIT: u32 = 3;
        let barrier = Arc::new(std::sync::Barrier::new(THREADS));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let g = Arc::clone(&g);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..200 {
                        if let Some(guard) = g.try_admit(7, LIMIT) {
                            // 持闸期间任意时刻读数都不得越限（CAS 环的守恒观察）。
                            assert!(g.active(7) <= u64::from(LIMIT), "超卖！");
                            std::thread::yield_now();
                            drop(guard);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().expect("线程收尾");
        }
        assert_eq!(g.active(7), 0, "全部守卫配平归零");
    }

    #[test]
    fn guard三路径_作用域显式drop提前return_皆恰一次配平() {
        let g = LoadGauge::new();
        // 路径①：作用域退出。
        {
            let _a = g.try_admit(1, 5).expect("admit");
            assert_eq!(g.active(1), 1);
        }
        assert_eq!(g.active(1), 0, "作用域退出 −1");
        // 路径②：显式 drop。
        let b = g.try_admit(1, 5).expect("admit");
        assert_eq!(g.active(1), 1);
        drop(b);
        assert_eq!(g.active(1), 0, "显式 drop −1");
        // 路径③：提前 return（守卫随早退栈展开释放）。
        fn early_return(g: &LoadGauge) -> Option<u64> {
            let _guard = g.try_admit(1, 5).expect("admit");
            assert_eq!(g.active(1), 1, "早退前占位在途");
            None // 带守卫早退
        }
        assert_eq!(early_return(&g), None);
        assert_eq!(g.active(1), 0, "提前 return −1 恰一次");
    }

    #[test]
    fn rr游标环游覆盖全下标() {
        let g = LoadGauge::new();
        let c = g.rr_cursor(3, 0);
        let seen: BTreeSet<usize> = (0..4).map(|_| c.next(4)).collect();
        assert_eq!(seen, BTreeSet::from([0, 1, 2, 3]), "一环覆盖全下标");
        // 跨环持续轮转（4..8 又见全集）。
        let seen2: BTreeSet<usize> = (0..4).map(|_| c.next(4)).collect();
        assert_eq!(seen2, BTreeSet::from([0, 1, 2, 3]));
    }

    #[test]
    fn rr游标len零返零不panic_组间端点间独立() {
        let g = LoadGauge::new();
        let c = g.rr_cursor(1, 0);
        assert_eq!(c.next(0), 0, "len=0 返 0 不 panic");
        assert_eq!(c.next(0), 0, "空组反复调用照常");
        // 同 (endpoint, group) 共享游标；不同组/不同端点各自独立。
        let same = g.rr_cursor(1, 0);
        assert_eq!(c.next(3), 0, "初始游标自 0 起");
        assert_eq!(same.next(3), 1, "同键共享推进");
        let other_group = g.rr_cursor(1, 1);
        assert_eq!(other_group.next(3), 0, "组间独立");
        let other_ep = g.rr_cursor(2, 0);
        assert_eq!(other_ep.next(3), 0, "端点间独立");
    }

    #[test]
    fn guard与游标为Send加Sync_且active未知端点恒零() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Guard>();
        assert_send_sync::<RrCursor>();
        assert_send_sync::<LoadGauge>();
        let g = LoadGauge::new();
        assert_eq!(g.active(404), 0, "未占用端点读数恒 0");
        // Guard 可跨线程搬运（SseBody 生命周期预演）。
        let guard = g.try_admit(5, 0).expect("admit");
        assert_eq!(g.active(5), 1);
        let g2 = Arc::clone(&g);
        let t = std::thread::spawn(move || {
            assert_eq!(g2.active(5), 1, "跨线程读数一致");
            drop(guard); // 在他线程终结 −1
        });
        t.join().expect("线程收尾");
        assert_eq!(g.active(5), 0);
    }
}
