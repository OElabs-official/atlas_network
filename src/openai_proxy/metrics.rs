//! 计量域：每请求用量总量 + 60 秒滚动秒窗速度计（计划 openai-proxy T2）。
//!
//! 语义：
//! - 总量轴单调递增、无 reset（重启清零，无持久化）；
//! - 环窗 60 × 1 秒桶：写侧懒旋转（按 epoch 秒归桶，轮转赢家清零该桶），
//!   读侧陈旧清零（age ≥ 60s 的桶快照时报 0，只影响窗口视图、不动总量）；
//! - 轮转竞态（秒边界双写）最多丢一次记账的**窗口桶**贡献，总量轴独立精确；
//! - 时钟经 [`Clock`] 注入：生产走系统 epoch 秒，测试用伪时钟，零墙钟等待。

// 波次接线：本域面由 T3（relay 落账）/ T4（GET /openai/metrics）消费，接线前无生产调用方。
#![allow(dead_code, reason = "域面波次接线：T3 落账 / T4 装配消费")]

use std::array;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// 环窗宽度（秒）：每秒一桶，共 60 桶。
pub const RING_SECS: usize = 60;

/// 时钟注入面：返回当前 Unix epoch 秒。
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// 每请求落账单元（tokens 按 `usage::resolve` 优先级口径产出；字节为独立轴）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct UsageRecord {
    pub prompt_tokens: u64,
    /// embeddings 上游不报 completion_tokens → None（按 0 计入总量）。
    pub completion_tokens: Option<u64>,
    pub total_tokens: u64,
    pub in_bytes: u64,
    pub out_bytes: u64,
    /// true = tokens 走了 bytes/4 兜底（分词器不可用或 delta 累积超 1MB 熔断）。
    pub estimated: bool,
}

/// 1 秒桶。`epoch = 0` 表示从未写入。
struct Slot {
    epoch: AtomicU64,
    reqs: AtomicU64,
    tokens: AtomicU64,
    bytes: AtomicU64,
}

impl Slot {
    const fn new() -> Self {
        Slot {
            epoch: AtomicU64::new(0),
            reqs: AtomicU64::new(0),
            tokens: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }
}

/// 内存计量：总量 + 60s 环窗（内部可变；外层 Arc 共享，无锁）。
pub struct Metrics {
    reqs: AtomicU64,
    prompt_tokens: AtomicU64,
    completion_tokens: AtomicU64,
    total_tokens: AtomicU64,
    in_bytes: AtomicU64,
    out_bytes: AtomicU64,
    estimated_count: AtomicU64,
    /// 升档转发成功事件计数（relay 池执行器 ④.1 命中，独立于 record）。
    upscale_count: AtomicU64,
    /// failover 跳成功承接事件计数（容灾链上目标转发成功，④.3）。
    failover_count: AtomicU64,
    /// 升档败退回基座事件计数（探测阶段全败/无空闲后落基座，④.1→④.2）。
    fallback_count: AtomicU64,
    ring: [Slot; RING_SECS],
    clock: Clock,
}

/// 总量视图（JSON 就绪）。三个切换计数为池执行器事件轴（独立于 record，
/// 语义钉死于 relay 模块头 ⑨：升档转发成功 / failover 跳成功承接 / 升档败退回基座）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TotalsView {
    pub reqs: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub estimated_count: u64,
    pub upscale_count: u64,
    pub failover_count: u64,
    pub fallback_count: u64,
}

/// 秒桶视图：陈旧桶（age ≥ RING_SECS 或从未写入）计数报 0。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SlotView {
    pub epoch: u64,
    pub age_secs: u64,
    pub reqs: u64,
    pub tokens: u64,
    pub bytes: u64,
}

/// 60s 窗摘要（窗内非陈旧桶求和）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct WindowView {
    pub reqs: u64,
    pub tokens: u64,
    pub bytes: u64,
}

/// [`Metrics::snapshot`] 输出：总量 + 窗摘要 + 60 个秒桶（环序，形状恒定）。
#[derive(Clone, Debug, Serialize)]
pub struct MetricsSnapshot {
    pub totals: TotalsView,
    pub window: WindowView,
    pub slots: Vec<SlotView>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// 生产构造：系统 epoch 秒时钟。
    pub fn new() -> Self {
        Self::with_clock(Arc::new(system_epoch_secs))
    }

    /// 注时钟构造（测试伪时钟面）。
    pub fn with_clock(clock: Clock) -> Self {
        Metrics {
            reqs: AtomicU64::new(0),
            prompt_tokens: AtomicU64::new(0),
            completion_tokens: AtomicU64::new(0),
            total_tokens: AtomicU64::new(0),
            in_bytes: AtomicU64::new(0),
            out_bytes: AtomicU64::new(0),
            estimated_count: AtomicU64::new(0),
            upscale_count: AtomicU64::new(0),
            failover_count: AtomicU64::new(0),
            fallback_count: AtomicU64::new(0),
            ring: array::from_fn(|_| Slot::new()),
            clock,
        }
    }

    /// 落账一笔：总量精确更新 + 环窗按当前秒懒旋转归桶。
    pub fn record(&self, r: &UsageRecord) {
        let comp = r.completion_tokens.unwrap_or(0);
        self.reqs.fetch_add(1, Ordering::Relaxed);
        self.prompt_tokens.fetch_add(r.prompt_tokens, Ordering::Relaxed);
        self.completion_tokens.fetch_add(comp, Ordering::Relaxed);
        self.total_tokens.fetch_add(r.total_tokens, Ordering::Relaxed);
        self.in_bytes.fetch_add(r.in_bytes, Ordering::Relaxed);
        self.out_bytes.fetch_add(r.out_bytes, Ordering::Relaxed);
        if r.estimated {
            self.estimated_count.fetch_add(1, Ordering::Relaxed);
        }
        self.rotate_and_add((self.clock)(), r.total_tokens, r.in_bytes + r.out_bytes);
    }

    /// 快照：读侧对 age ≥ 60s 的桶清零呈现；总量轴不受影响。
    pub fn snapshot(&self) -> MetricsSnapshot {
        let now = (self.clock)();
        let mut slots = Vec::with_capacity(RING_SECS);
        let (mut wreq, mut wtok, mut wbyte) = (0u64, 0u64, 0u64);
        for slot in &self.ring {
            let epoch = slot.epoch.load(Ordering::Acquire);
            let age = now.saturating_sub(epoch);
            let view = if epoch != 0 && age < RING_SECS as u64 {
                let (rq, tk, by) = (
                    slot.reqs.load(Ordering::Relaxed),
                    slot.tokens.load(Ordering::Relaxed),
                    slot.bytes.load(Ordering::Relaxed),
                );
                wreq += rq;
                wtok += tk;
                wbyte += by;
                SlotView { epoch, age_secs: age, reqs: rq, tokens: tk, bytes: by }
            } else {
                SlotView { epoch, age_secs: age, reqs: 0, tokens: 0, bytes: 0 }
            };
            slots.push(view);
        }
        MetricsSnapshot {
            totals: self.totals(),
            window: WindowView { reqs: wreq, tokens: wtok, bytes: wbyte },
            slots,
        }
    }

    /// 仅总量视图（装配面复用）。
    pub fn totals(&self) -> TotalsView {
        TotalsView {
            reqs: self.reqs.load(Ordering::Relaxed),
            prompt_tokens: self.prompt_tokens.load(Ordering::Relaxed),
            completion_tokens: self.completion_tokens.load(Ordering::Relaxed),
            total_tokens: self.total_tokens.load(Ordering::Relaxed),
            in_bytes: self.in_bytes.load(Ordering::Relaxed),
            out_bytes: self.out_bytes.load(Ordering::Relaxed),
            estimated_count: self.estimated_count.load(Ordering::Relaxed),
            upscale_count: self.upscale_count.load(Ordering::Relaxed),
            failover_count: self.failover_count.load(Ordering::Relaxed),
            fallback_count: self.fallback_count.load(Ordering::Relaxed),
        }
    }

    /// 事件计数 +1（三计数与 record 落账正交：一次服务至多一 record + 一类事件计数）。
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// 升档转发成功 +1（池执行器 ④.1：升档成员实际服务了请求）。
    pub fn count_upscale(&self) {
        Self::bump(&self.upscale_count);
    }

    /// failover 跳成功承接 +1（池执行器 ④.3：容灾链目标实际服务了请求）。
    pub fn count_failover(&self) {
        Self::bump(&self.failover_count);
    }

    /// 升档败退回基座 +1（池执行器 ④.1 探测阶段全部不可用/无空闲后转 ④.2）。
    pub fn count_fallback(&self) {
        Self::bump(&self.fallback_count);
    }

    /// 写侧懒旋转：`epoch % 60` 归桶；陈旧桶先清零计数再 CAS 换秒（双清零幂等无害）。
    /// 秒边界的旋转竞态至多丢一次记账的窗口桶贡献（速度计语义容忍），总量轴独立精确。
    fn rotate_and_add(&self, now: u64, tokens: u64, bytes: u64) {
        let slot = &self.ring[(now % RING_SECS as u64) as usize];
        let prev = slot.epoch.load(Ordering::Acquire);
        if prev != now {
            slot.reqs.store(0, Ordering::Relaxed);
            slot.tokens.store(0, Ordering::Relaxed);
            slot.bytes.store(0, Ordering::Relaxed);
            let _ = slot.epoch.compare_exchange(
                prev,
                now,
                Ordering::Release,
                Ordering::Relaxed,
            );
        }
        slot.reqs.fetch_add(1, Ordering::Relaxed);
        slot.tokens.fetch_add(tokens, Ordering::Relaxed);
        slot.bytes.fetch_add(bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn pseudo() -> (Arc<AtomicU64>, Clock) {
        let clk = Arc::new(AtomicU64::new(1_000));
        let c = Arc::clone(&clk);
        (clk, Arc::new(move || c.load(Ordering::SeqCst)))
    }

    fn rec(p: u64, c: u64, est: bool) -> UsageRecord {
        UsageRecord {
            prompt_tokens: p,
            completion_tokens: Some(c),
            total_tokens: p + c,
            in_bytes: 10,
            out_bytes: 20,
            estimated: est,
        }
    }

    #[test]
    fn 总量累计与estimated计数() {
        let (_c, clk) = pseudo();
        let m = Metrics::with_clock(clk);
        m.record(&rec(2, 3, false));
        m.record(&UsageRecord {
            prompt_tokens: 5,
            completion_tokens: None,
            total_tokens: 5,
            in_bytes: 7,
            out_bytes: 9,
            estimated: true,
        });
        let t = m.totals();
        assert_eq!(t.reqs, 2);
        assert_eq!(t.prompt_tokens, 7);
        assert_eq!(t.completion_tokens, 3, "None 按 0 计");
        assert_eq!(t.total_tokens, 10);
        assert_eq!(t.in_bytes, 17);
        assert_eq!(t.out_bytes, 29);
        assert_eq!(t.estimated_count, 1, "仅 estimated 记录计数");
    }

    #[test]
    fn 并发record_2线程千次总量精确() {
        let m = Arc::new(Metrics::new());
        let mut handles = Vec::new();
        for _ in 0..2 {
            let m = Arc::clone(&m);
            handles.push(std::thread::spawn(move || {
                for _ in 0..1000 {
                    m.record(&rec(2, 3, false));
                }
            }));
        }
        for h in handles {
            h.join().expect("工作线程不收尾异常");
        }
        let v = m.totals();
        assert_eq!(v.reqs, 2000);
        assert_eq!(v.prompt_tokens, 4000);
        assert_eq!(v.completion_tokens, 6000);
        assert_eq!(v.total_tokens, 10000);
        assert_eq!(v.in_bytes, 20000);
        assert_eq!(v.out_bytes, 40000);
        assert_eq!(v.estimated_count, 0);
    }

    #[test]
    fn 环窗懒旋转_秒桶分桶与同槽回绕清除() {
        let (clkraw, clk) = pseudo();
        let m = Metrics::with_clock(clk);
        m.record(&rec(1, 1, false)); // t=1000
        clkraw.store(1_001, Ordering::SeqCst);
        m.record(&rec(3, 3, false)); // t=1001（不同秒 → 不同桶）
        let s = m.snapshot();
        let b1000 = s.slots.iter().find(|v| v.epoch == 1_000).expect("1000 桶在");
        assert_eq!((b1000.reqs, b1000.tokens, b1000.bytes, b1000.age_secs), (1, 2, 30, 1));
        let b1001 = s.slots.iter().find(|v| v.epoch == 1_001).expect("1001 桶在");
        assert_eq!((b1001.reqs, b1001.tokens, b1001.bytes, b1001.age_secs), (1, 6, 30, 0));
        assert_eq!(s.window, WindowView { reqs: 2, tokens: 8, bytes: 60 });
        // 同槽回绕：t=1060 与 t=1000 同桶（60 秒整周期），写侧懒旋转须先清零。
        clkraw.store(1_060, Ordering::SeqCst);
        m.record(&rec(4, 4, false));
        let s = m.snapshot();
        assert!(s.slots.iter().all(|v| v.epoch != 1_000), "旧秒桶被旋转覆盖");
        let cur = s.slots.iter().find(|v| v.epoch == 1_060).expect("回绕新桶");
        assert_eq!((cur.reqs, cur.tokens), (1, 8), "同槽清零后只含本秒记账");
    }

    #[test]
    fn 读侧陈旧清零_总量不动() {
        let (clkraw, clk) = pseudo();
        let m = Metrics::with_clock(clk);
        m.record(&rec(2, 3, false)); // t=1000
        clkraw.store(1_000 + 61, Ordering::SeqCst);
        let s = m.snapshot();
        assert!(
            s.slots.iter().all(|v| v.reqs == 0 && v.tokens == 0 && v.bytes == 0),
            "age ≥ 60s 的桶全部报 0"
        );
        assert_eq!(s.window, WindowView { reqs: 0, tokens: 0, bytes: 0 });
        assert_eq!(s.totals.reqs, 1, "陈旧清零不动总量");
        // 边界：age 恰 60 → 窗外；age 59 → 窗内。
        clkraw.store(1_060, Ordering::SeqCst);
        assert_eq!(m.snapshot().window.tokens, 0, "age=60 出窗");
        clkraw.store(1_059, Ordering::SeqCst);
        assert_eq!(m.snapshot().window.tokens, 5, "age=59 仍在窗内");
    }

    #[test]
    fn snapshot为json就绪形() {
        let (_c, clk) = pseudo();
        let m = Metrics::with_clock(clk);
        m.record(&rec(2, 3, false));
        let v = serde_json::to_value(m.snapshot()).expect("快照可序列化");
        assert_eq!(v["totals"]["reqs"], 1);
        assert_eq!(v["totals"]["prompt_tokens"], 2);
        assert_eq!(v["totals"]["completion_tokens"], 3);
        assert_eq!(v["totals"]["estimated_count"], 0);
        assert_eq!(v["window"]["tokens"], 5);
        assert_eq!(v["slots"].as_array().expect("slots 为数组").len(), 60);
    }
}
