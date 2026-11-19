//! 用量提取域：非流 usage 解析 + SSE tee 直通包装器 + toktok 分词兜底 +
//! 计量优先级函数（计划 openai-proxy T2）。
//!
//! 语义：
//! - [`TeeParser`] 直通包装任意 `Stream<Item = Result<Bytes, E>>`：逐 chunk
//!   字节恒等直通（不缓冲、不合并 → TTFB 零损伤），旁路只做 marker 门控嗅探；
//! - marker 门控（零解析快路径）：含 `usage` 字节的流武装 8KB 尾缓冲；
//!   事件按 `\n\n` 定界组包后做**事件级** marker 判定（marker 跨块分裂免疫），
//!   含 `delta` 的事件才解析 `choices[0].delta.content` 累积 ≤1MB，
//!   超限熔断置 bytes_fallback；无定界的巨事件缓冲 64KB 后 lenient 丢弃；
//! - `[DONE]` 或流终时从尾缓冲 lenient 解析末块 usage（永不 panic）；
//! - 优先级 [`resolve`]：`usage > tokenizer(cl100k) > bytes/4(estimated)`，
//!   usage 在场即弃兜底，同源不双计。

// 波次接线：本域面由 T3（relay 提取/直通/落账）与 T4（装配）消费，接线前无生产调用方。
#![allow(dead_code, reason = "域面波次接线：T3 中继 / T4 装配消费")]

use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};

use futures_util::stream::Stream;
use ntex::util::Bytes;
use serde_json::Value;

use crate::openai_proxy::metrics::UsageRecord;

/// usage 尾缓冲上限（末块体量上界；只保最后 8KB）。
const TAIL_CAP: usize = 8 * 1024;
/// 单事件行缓冲上限（超限未遇 `\n\n` 定界 → lenient 丢弃该缓冲）。
const EVENT_BUF_CAP: usize = 64 * 1024;
/// delta 文本累积上限：超限熔断退 bytes/4。
const TEXT_CAP: usize = 1024 * 1024;
/// marker 跨块进位长度（`max(marker .len()) - 1`）。
const CARRY: usize = 4;

/// 上游自报用量（非流 body 或 SSE 末块 usage 字段）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsageExtract {
    pub prompt_tokens: u64,
    /// embeddings 上报无 completion_tokens → None。
    pub completion_tokens: Option<u64>,
    pub total_tokens: u64,
}

fn num(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(n) = v.as_i64()
        && n >= 0
    {
        return Some(n as u64);
    }
    if let Some(n) = v.as_f64()
        && (0.0..=1.8e19).contains(&n)
    {
        return Some(n as u64);
    }
    None
}

/// usage 对象 → 三值；须至少含一个已知计数字段（防 delta 文本恰含 "usage" 字样的误配）。
fn usage_from_obj(obj: &serde_json::Map<String, Value>) -> Option<UsageExtract> {
    let g = |k: &str| obj.get(k).and_then(num);
    let prompt = g("prompt_tokens");
    let completion = g("completion_tokens");
    let total = g("total_tokens");
    if prompt.is_none() && completion.is_none() && total.is_none() {
        return None;
    }
    let prompt = prompt.unwrap_or(0);
    // 上游可报 0..=u64::MAX 巨值（F2 OBS-1）：缺 total 时补算走饱和，不 panic 不回绕。
    let total = total.unwrap_or_else(|| prompt.saturating_add(completion.unwrap_or(0)));
    Some(UsageExtract { prompt_tokens: prompt, completion_tokens: completion, total_tokens: total })
}

/// 从任意缓冲的末端 lenient 定位 usage 对象（尾缓冲与非流兜底共用）。
/// 取最后一个 `usage` 字面量（引号可能被块界切掉）后的首个 `{` 做串感括号配对；
/// 解析失败即弃（永不 panic）。
fn find_usage_in_tail(buf: &[u8]) -> Option<UsageExtract> {
    let s = String::from_utf8_lossy(buf);
    let bytes = s.as_bytes();
    let idx = s.rfind("usage")?;
    let open = idx + bytes[idx..].iter().position(|&b| b == b'{')?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for i in open..bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let v: Value = serde_json::from_str(&s[open..=i]).ok()?;
                    return v.as_object().and_then(usage_from_obj);
                }
            }
            _ => {}
        }
    }
    None
}

/// 非流响应体 usage 提取：整body解析成功后只信顶层 `usage`；
/// 整体解析失败（截断/包裹）才走尾缓冲式 lenient 兜底。无 → None。
pub fn extract_usage(body: &[u8]) -> Option<UsageExtract> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return v.get("usage").and_then(Value::as_object).and_then(usage_from_obj);
    }
    find_usage_in_tail(body)
}

/// 兜底 prompt 侧文本：请求体 `messages[].content`（字符串或多模态 text 分片）
/// 串接 + 扁平 `prompt` 字段（字符串或字符串数组），片段间以 `\n` 分隔（保守上界口径）。
/// 非 JSON/缺字段 → 空串（由 bytes/4 兜底）。
pub fn prompt_side(body: &[u8]) -> String {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return String::new();
    };
    let mut out = String::new();
    let mut push = |s: &str| {
        out.push_str(s);
        out.push('\n');
    };
    if let Some(msgs) = v.get("messages").and_then(Value::as_array) {
        for m in msgs {
            match m.get("content") {
                Some(Value::String(s)) => push(s),
                Some(Value::Array(parts)) => {
                    for p in parts {
                        if let Some(t) = p.get("text").and_then(Value::as_str) {
                            push(t);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    match v.get("prompt") {
        Some(Value::String(s)) => push(s),
        Some(Value::Array(arr)) => {
            for p in arr {
                if let Some(s) = p.as_str() {
                    push(s);
                }
            }
        }
        _ => {}
    }
    out
}

/// cl100k_base 分词器：OnceLock 懒加载（仅首次兜底付词表成本；词表内嵌、永不联网）。
fn tokenizer() -> Option<&'static toktok::Tokenizer> {
    static TOK: OnceLock<Option<toktok::Tokenizer>> = OnceLock::new();
    TOK.get_or_init(|| toktok::Tokenizer::builtin("cl100k_base").ok()).as_ref()
}

/// 精确 token 计数；词表装载失败（理论面）→ None，由调用方退 bytes/4。
pub fn token_count(text: &str) -> Option<u64> {
    tokenizer().map(|t| t.count(text.as_bytes()) as u64)
}

/// 完成侧兜底输入：tee 累积文本（熔断时 None）+ 流出总字节。
#[derive(Clone, Copy, Debug)]
pub struct CompletionSide<'a> {
    /// None = delta 累积超 [`TEXT_CAP`] 熔断，改走 bytes/4。
    pub text: Option<&'a str>,
    pub bytes: u64,
}

/// 计量优先级：`usage > tokenizer > bytes/4(estimated=true)`。
/// usage 在场即弃全部兜底输入（同源不双计）；否则 prompt/completion 分别
/// tokenizer、按侧退化 bytes/4，任一侧退化即标 estimated。
pub fn resolve(
    usage: Option<UsageExtract>,
    prompt_text: &str,
    completion: CompletionSide<'_>,
    in_bytes: u64,
    out_bytes: u64,
) -> UsageRecord {
    if let Some(u) = usage {
        return UsageRecord {
            prompt_tokens: u.prompt_tokens,
            completion_tokens: u.completion_tokens,
            total_tokens: u.total_tokens,
            in_bytes,
            out_bytes,
            estimated: false,
        };
    }
    let mut estimated = false;
    let prompt_tokens = match token_count(prompt_text) {
        Some(n) => n,
        None => {
            estimated = true;
            (prompt_text.len() / 4) as u64
        }
    };
    let completion_tokens = match completion.text {
        Some(t) => match token_count(t) {
            Some(n) => n,
            None => {
                estimated = true;
                (t.len() / 4) as u64
            }
        },
        None => {
            estimated = true;
            completion.bytes / 4
        }
    };
    UsageRecord {
        prompt_tokens,
        completion_tokens: Some(completion_tokens),
        total_tokens: prompt_tokens.saturating_add(completion_tokens),
        in_bytes,
        out_bytes,
        estimated,
    }
}

/// SSE 直通嗅探包装器：chunk 原样转发（逐 chunk、直通路径不缓冲），旁路嗅探。
///
/// 快路径零解析：chunk 只过一次 marker 字节扫描 + 未完结事件字节驻留行缓冲（≤64KB）；
/// JSON 解析只发生在含 `delta` 的已定界事件与 `[DONE]`/流终的一次 usage 配对。
pub struct TeeParser<S> {
    inner: S,
    /// usage 尾缓冲（武装后滚动保最后 TAIL_CAP 字节）。
    tail: Vec<u8>,
    tail_armed: bool,
    /// delta 事件行缓冲（`\n\n` 定界）。
    line_buf: Vec<u8>,
    text: String,
    overflow: bool,
    finalized: bool,
    /// 已见 `data: [DONE]` 事件（流正常收尾判据；断流 = 未见到）。
    done: bool,
    usage: Option<UsageExtract>,
    bytes_out: u64,
    carry: [u8; CARRY],
    carry_len: usize,
}

impl<S> TeeParser<S> {
    /// 包装上游 payload 流（T3：`TeeParser::new(res.take_payload())`）。
    pub fn new(inner: S) -> Self {
        TeeParser {
            inner,
            tail: Vec::new(),
            tail_armed: false,
            line_buf: Vec::new(),
            text: String::new(),
            overflow: false,
            finalized: false,
            done: false,
            usage: None,
            bytes_out: 0,
            carry: [0; CARRY],
            carry_len: 0,
        }
    }

    /// 流终（或 `[DONE]`）后有效：上游末块 usage。
    pub fn usage(&self) -> Option<UsageExtract> {
        self.usage
    }

    /// delta 累积完成文本；熔断后 None（改走 bytes/4）。
    pub fn completion_text(&self) -> Option<&str> {
        if self.overflow { None } else { Some(&self.text) }
    }

    /// true = delta 累积超 1MB 熔断，完成侧以 bytes/4 估算。
    pub fn bytes_fallback(&self) -> bool {
        self.overflow
    }

    /// 流是否以 `data: [DONE]` 正常收尾。false + 无 usage = 上游断流/未收尾，
    /// 完成侧必然不完整（消费方 relay `SseBody::finalize` 据此强标 estimated）。
    pub fn saw_done(&self) -> bool {
        self.done
    }

    /// 直通累计字节数（响应轴计量与 bytes/4 兜底共用）。
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out
    }

    /// 直接产出 [`resolve`] 的完成侧输入。
    pub fn completion_side(&self) -> CompletionSide<'_> {
        CompletionSide { text: self.completion_text(), bytes: self.bytes_out }
    }

    fn feed(&mut self, chunk: &[u8]) {
        self.bytes_out += chunk.len() as u64;
        let (old_carry, old_len) = (self.carry, self.carry_len);
        let hit_usage = marker_hit(&old_carry, old_len, chunk, b"usage");
        update_carry(&mut self.carry, &mut self.carry_len, chunk);
        if hit_usage && !self.tail_armed {
            self.tail_armed = true;
            // marker 恰跨块界时，其前半字节只存在于上块进位里 → 种入尾缓冲保字面量完整。
            self.tail.extend_from_slice(&old_carry[..old_len]);
        }
        if self.tail_armed {
            self.tail.extend_from_slice(chunk);
            if self.tail.len() > TAIL_CAP {
                let cut = self.tail.len() - TAIL_CAP;
                self.tail.drain(..cut);
            }
        }
        if !self.overflow {
            // 事件定界缓冲跨块累积（marker 可恰跨块界，块级判定会丢事件头部）；
            // 解析仍按事件级 marker 门控（零解析快路径移到组包后的事件上，分裂免疫）。
            self.line_buf.extend_from_slice(chunk);
            self.drain_events();
            if !self.overflow && self.line_buf.len() > EVENT_BUF_CAP {
                // 迟迟不见 `\n\n` 定界的巨事件 → lenient 丢弃未完结缓冲，拒无界增长。
                self.line_buf.clear();
            }
        }
    }

    fn drain_events(&mut self) {
        if self.line_buf.len() < 2 {
            return;
        }
        let buf = std::mem::take(&mut self.line_buf);
        let mut rest = &buf[..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\n\n") {
            let (ev, tail) = rest.split_at(pos);
            self.handle_event(ev);
            rest = &tail[2..];
            if self.overflow {
                break;
            }
        }
        if self.overflow {
            self.line_buf.clear();
        } else {
            self.line_buf.extend_from_slice(rest);
        }
    }

    /// 事件级 marker 门控：组包后的事件字节自包含（跨块分裂免疫），
    /// 无 `delta` 行、也无 `data: [DONE]` 行的事件（keepalive、usage 事件等）零解析直弃。
    fn handle_event(&mut self, ev: &[u8]) {
        if event_done_line(ev) {
            // done 判据 = 存在整 payload 为 `[DONE]` 的 data: 行（[DONE]-line），
            // 非事件内任意子串——delta 内容回显 "[DONE]" 字样不得假终账
            // （finalized 闩会吞掉其后真正到达的 usage 末块）。
            // usage 事件恒先于 [DONE] 到达 → 此刻尾缓冲已含末块。
            self.done = true;
            self.finalize_usage();
        }
        if !contains_marker(ev, b"delta") {
            return;
        }
        for line in ev.split(|&b| b == b'\n') {
            let Some(rest) = <[u8]>::strip_prefix(trim_ascii(line), b"data:") else {
                continue;
            };
            let payload = trim_ascii(rest);
            if payload.is_empty() {
                continue;
            }
            if payload == b"[DONE]" {
                // usage 事件恒先于 [DONE] 到达 → 此刻尾缓冲已含末块。
                self.done = true;
                self.finalize_usage();
                continue;
            }
            if !payload.starts_with(b"{") {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<Value>(payload) else {
                continue;
            };
            let Some(content) = v
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("delta"))
                .and_then(|d| d.get("content"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if self.text.len() + content.len() > TEXT_CAP {
                self.overflow = true;
                self.text.clear();
                return;
            }
            self.text.push_str(content);
        }
    }

    fn finalize_usage(&mut self) {
        if !self.finalized {
            self.finalized = true;
            self.usage = find_usage_in_tail(&self.tail);
        }
    }
}

impl<S, E> Stream for TeeParser<S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    type Item = Result<Bytes, E>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();
        match Pin::new(&mut me.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                me.feed(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(other) => {
                if other.is_none() {
                    me.finalize_usage();
                }
                Poll::Ready(other)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

fn contains_marker(hay: &[u8], m: &[u8]) -> bool {
    m.len() <= hay.len() && hay.windows(m.len()).any(|w| w == m)
}

/// marker 扫描：本块直查 + 上块进位拼接块首（marker 恰跨块界不漏检）。
fn marker_hit(carry: &[u8; CARRY], carry_len: usize, chunk: &[u8], m: &[u8]) -> bool {
    if contains_marker(chunk, m) {
        return true;
    }
    let take = (m.len() - 1).min(chunk.len()).min(CARRY);
    let mut joined = [0u8; 2 * CARRY];
    joined[..carry_len].copy_from_slice(&carry[..carry_len]);
    joined[carry_len..carry_len + take].copy_from_slice(&chunk[..take]);
    contains_marker(&joined[..carry_len + take], m)
}

fn update_carry(carry: &mut [u8; CARRY], carry_len: &mut usize, chunk: &[u8]) {
    if chunk.len() >= CARRY {
        carry.copy_from_slice(&chunk[chunk.len() - CARRY..]);
        *carry_len = CARRY;
        return;
    }
    let mut tmp = [0u8; 2 * CARRY];
    tmp[..*carry_len].copy_from_slice(&carry[..*carry_len]);
    let n = *carry_len + chunk.len();
    tmp[*carry_len..n].copy_from_slice(chunk);
    let start = n.saturating_sub(CARRY);
    carry[..n - start].copy_from_slice(&tmp[start..n]);
    *carry_len = n - start;
}

/// 事件含 `[DONE]` data 行判据：某行（行首可带空白）以 `data:` 起头且其后整段
/// 载荷 trim 后恰为 `[DONE]`（`data:[DONE]` / `data: [DONE]` 均算）。整行整载荷比对
/// → delta JSON 内容里的 "[DONE]" 子串（嵌套在 `{...}` 载荷中部）天然不命中。
fn event_done_line(ev: &[u8]) -> bool {
    ev.split(|&b| b == b'\n').any(|line| {
        <[u8]>::strip_prefix(trim_ascii(line), b"data:")
            .is_some_and(|rest| trim_ascii(rest) == b"[DONE]")
    })
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let Some(start) = b.iter().position(|c| !c.is_ascii_whitespace()) else {
        return b;
    };
    // 非空白存在 ⇒ rposition 存在且 ≥ start（map_or 兜底仅为完备）。
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(start, |p| p + 1);
    &b[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use std::io::Error as IoError;

    /// 真形 SSE 夹具：两条 delta + 带 usage 末块 + [DONE]，含多字节 UTF-8。
    fn sse_fixture() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"hello \"},\"index\":0}]}\n\n",
        );
        v.extend_from_slice(b"data: {\"choices\":[{\"delta\":{\"content\":\"");
        v.extend_from_slice("世界🚀".as_bytes());
        v.extend_from_slice(b"\"},\"index\":0}]}\n\n");
        v.extend_from_slice(
            b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\n",
        );
        v.extend_from_slice(b"data: [DONE]\n\n");
        v
    }

    struct Drive {
        out: Vec<u8>,
        usage: Option<UsageExtract>,
        text: Option<String>,
        fallback: bool,
        bytes: u64,
        done: bool,
    }

    async fn drive(chunks: Vec<Vec<u8>>) -> Drive {
        let stream = futures_util::stream::iter(
            chunks.into_iter().map(|c| Ok::<_, IoError>(Bytes::from(c))),
        );
        let mut tee = TeeParser::new(stream);
        let mut out = Vec::new();
        while let Some(r) = tee.next().await {
            out.extend_from_slice(r.as_ref().expect("直通不带 Err"));
        }
        Drive {
            out,
            usage: tee.usage(),
            text: tee.completion_text().map(str::to_owned),
            fallback: tee.bytes_fallback(),
            bytes: tee.bytes_out(),
            done: tee.saw_done(),
        }
    }

    fn split_at(fx: &[u8], i: usize) -> Vec<Vec<u8>> {
        vec![fx[..i].to_vec(), fx[i..].to_vec()]
    }

    /// 确定性伪随机（xorshift64），随机分块无墙钟依赖。
    struct XoSh(u64);
    impl XoSh {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[tokio::test]
    async fn tee字节恒等_全分割点穷举含多字节界() {
        let fx = sse_fixture();
        for i in 0..=fx.len() {
            let d = drive(split_at(&fx, i)).await;
            assert_eq!(d.out, fx, "分割点 {i} 直通不恒等");
            assert_eq!(
                d.usage,
                Some(UsageExtract {
                    prompt_tokens: 11,
                    completion_tokens: Some(7),
                    total_tokens: 18
                }),
                "分割点 {i} usage 丢失"
            );
        }
    }

    #[tokio::test]
    async fn tee字节恒等_种子随机分块() {
        let fx = sse_fixture();
        for seed in [0x5EED_u64, 0xC0FF_EE01, 0xDEAD_BEEF_0BAD, 0x0123_4567_89AB] {
            let mut rng = XoSh(seed);
            for _ in 0..10 {
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                let mut pos = 0;
                while pos < fx.len() {
                    let n = (rng.next() % 37 + 1) as usize;
                    let end = (pos + n).min(fx.len());
                    chunks.push(fx[pos..end].to_vec());
                    pos = end;
                }
                let d = drive(chunks).await;
                assert_eq!(d.out, fx, "seed {seed:016x} 直通不恒等");
                assert!(d.usage.is_some(), "seed {seed:016x} usage 丢失");
            }
        }
    }

    #[tokio::test]
    async fn tee末块提取usage三值且done即账() {
        let fx = sse_fixture();
        // 单块整喂。
        let d = drive(vec![fx.clone()]).await;
        assert_eq!(
            d.usage,
            Some(UsageExtract { prompt_tokens: 11, completion_tokens: Some(7), total_tokens: 18 })
        );
        assert_eq!(d.text.as_deref(), Some("hello 世界🚀"));
        assert!(!d.fallback);
        assert_eq!(d.bytes, fx.len() as u64);
        // [DONE] 在块内即触发终账（不待流终）：手工推进流，消费完 [DONE] 块后断言。
        let cut = fx.len() - b"data: [DONE]\n\n".len();
        let stream = futures_util::stream::iter(
            split_at(&fx, cut).into_iter().map(|c| Ok::<_, IoError>(Bytes::from(c))),
        );
        let mut tee = TeeParser::new(stream);
        let mut n = 0;
        while tee.next().await.is_some() {
            n += 1;
            if n == 2 {
                assert!(tee.usage().is_some(), "[DONE] 块处理完即已终账");
            }
        }
    }

    #[tokio::test]
    async fn tee_delta回显DONE字样不假终账_后续真usage不丢() {
        // T4 收窄回归：delta 内容回显 "[DONE]" 子串不得触发 done/finalized 闩。
        // 分块钉死旧缺陷形：块1 = 回显事件（无 "usage" 字面量、无 data:[DONE] 行）——
        // 旧事件级 contains 判定会在此假终账（闩死 finalize_usage），块2 的真 usage
        // 事件便再也进不了账；收窄后 done 只由整载荷 data:[DONE] 行置起。
        let ev_echo = "data: {\"choices\":[{\"delta\":{\"content\":\"see [DONE] below\"},\"index\":0}]}\n\n";
        let rest = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4,\"total_tokens\":7}}\n\ndata: [DONE]\n\n";
        let d = drive(vec![ev_echo.as_bytes().to_vec(), rest.as_bytes().to_vec()]).await;
        assert_eq!(
            d.usage,
            Some(UsageExtract { prompt_tokens: 3, completion_tokens: Some(4), total_tokens: 7 }),
            "回显早闩不得吞后续真 usage"
        );
        assert!(d.done, "块2 尾部真 data: [DONE] 事件仍须置 done");
        assert_eq!(d.text.as_deref(), Some("see [DONE] below"), "回显 delta 直通累积无损");
        // 裸 [DONE]（无空格形）同判据命中：done 置位不依赖 data: 后空白。
        let bare = drive(vec![b"data:[DONE]\n\n".to_vec()]).await;
        assert!(bare.done, "裸 data:[DONE] 事件仍置 done");
    }

    #[tokio::test]
    async fn tee_delta回显DONE后截流_不置done消费侧按断流estimated() {
        // 回显事件后流直接截断（无真 [DONE]、无 usage）：done 必为 false——
        // relay SseBody::finalize 据 !saw_done 强标 estimated（消费侧语义，
        // relay 面由 SSE出头断流不回退… 用例钉死），此处钉住判据输入本身。
        let fx = "data: {\"choices\":[{\"delta\":{\"content\":\"marker [DONE] echoed\"},\"index\":0}]}\n\n";
        let d = drive(vec![fx.as_bytes().to_vec()]).await;
        assert!(!d.done, "delta 内容 [DONE] 子串不得假置 done");
        assert!(d.usage.is_none(), "无 usage 末块即 None");
        let rec = resolve(
            d.usage,
            "hi",
            CompletionSide { text: d.text.as_deref(), bytes: d.bytes },
            2,
            d.bytes,
        );
        assert!(!rec.estimated, "tokenizer 在场本函数不标（estimated 由消费侧按 !done 强标）");
        assert_eq!(rec.completion_tokens, token_count("marker [DONE] echoed"));
    }

    #[tokio::test]
    async fn tee无usage_delta累积与直接tokenize一致() {
        let mut fx = String::from(
            "data: {\"choices\":[{\"delta\":{\"content\":\"hello \"},\"index\":0}]}\n\n",
        );
        fx.push_str("data: {\"choices\":[{\"delta\":{\"content\":\"\u{4e16}\u{754c}\"},\"index\":0}]}\n\n");
        fx.push_str("data: [DONE]\n\n");
        let d = drive(split_at(fx.as_bytes(), 23)).await;
        assert_eq!(d.text.as_deref(), Some("hello 世界"), "delta 累积失真");
        // 完成侧走 tokenizer：与直接 toktok 计数逐位一致，且不标 estimated。
        let rec = resolve(
            None,
            "ctx",
            CompletionSide { text: d.text.as_deref(), bytes: d.bytes },
            9,
            d.bytes,
        );
        let direct = toktok::Tokenizer::builtin("cl100k_base")
            .expect("词表内嵌装载")
            .count(d.text.expect("未熔断").as_bytes()) as u64;
        assert_eq!(rec.completion_tokens, Some(direct));
        assert!(!rec.estimated, "tokenizer 在场不标 estimated");
        assert_eq!(rec.total_tokens, rec.prompt_tokens + direct);
    }

    #[tokio::test]
    async fn tee累积超1mb熔断_退bytes四且estimated() {
        let mut fx = String::new();
        let blob = "x".repeat(600);
        for _ in 0..1_800 {
            // 1,080,000 B > 1 MiB。
            fx.push_str("data: {\"choices\":[{\"delta\":{\"content\":\"");
            fx.push_str(&blob);
            fx.push_str("\"}}]}\n\n");
        }
        fx.push_str("data: [DONE]\n\n");
        let d = drive(vec![fx.into_bytes()]).await;
        assert!(d.fallback, "超 1MB 必熔断");
        assert_eq!(d.text, None, "熔断后累积文本弃置");
        let rec = resolve(None, "", CompletionSide { text: d.text.as_deref(), bytes: d.bytes }, 1, d.bytes);
        assert_eq!(rec.completion_tokens, Some(d.bytes / 4), "熔断侧 = 直通字节/4");
        assert!(rec.estimated);
    }

    #[tokio::test]
    async fn 畸形输入_lenient弃不panic() {
        // 垃圾尾缓冲：含 usage 字面量但无花括号可配对（字符域剔除 {}），混入非 UTF-8 字节。
        let mut g: Vec<u8> = Vec::new();
        let mut rng = XoSh(0xF0_0D_F0_0D_0001);
        for _ in 0..2_000 {
            let b = (rng.next() % 200) as u8;
            g.push(match b {
                b'{' | b'}' => b'_',
                _ => b,
            });
        }
        g.extend_from_slice(b"xx usage yy");
        g.extend_from_slice(&[0xFFu8, 0xFE, 0x80]);
        let d = drive(split_at(&g, 777)).await;
        assert_eq!(d.out, g, "垃圾直通不恒等");
        assert_eq!(d.usage, None, "无括号可配对的垃圾必弃");
        // 花括号垃圾：有括号但非法 JSON → 配对后解析失败，仍不 panic。
        let d2 = drive(vec![b"usage: {\"prompt_tokens\": zz}}".to_vec()]).await;
        assert_eq!(d2.usage, None);
    }

    #[tokio::test]
    async fn 哑流_无marker纯直通() {
        let body = b"not json at all, no markers here".to_vec();
        let d = drive(split_at(&body, 9)).await;
        assert_eq!(d.out, body);
        assert_eq!(d.usage, None);
        assert_eq!(d.text.as_deref(), Some(""), "无 delta 累积为空文本");
        assert!(!d.fallback);
        assert_eq!(d.bytes, body.len() as u64);
    }

    #[test]
    fn embeddings形_completion缺失() {
        let body = br#"{"object":"list","data":[{"object":"embedding","index":0,"embedding":[0.1]}],"model":"emb","usage":{"prompt_tokens":5,"total_tokens":5}}"#;
        assert_eq!(
            extract_usage(body),
            Some(UsageExtract { prompt_tokens: 5, completion_tokens: None, total_tokens: 5 })
        );
    }

    #[test]
    fn 非流整body提取与截断兜底() {
        let body = br#"{"id":"x","usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#;
        assert_eq!(
            extract_usage(body),
            Some(UsageExtract { prompt_tokens: 11, completion_tokens: Some(7), total_tokens: 18 })
        );
        // 截断 body（外层括号残缺 → 整体解析失败）→ 尾缓冲兜底仍能配对完整的 usage 对象。
        assert_eq!(
            extract_usage(&body[..body.len() - 1]),
            Some(UsageExtract { prompt_tokens: 11, completion_tokens: Some(7), total_tokens: 18 })
        );
        // 整body解析成功但无 usage 字段（哪怕内容里带 "usage" 字样）→ None，不误配。
        assert_eq!(
            extract_usage(br#"{"echo":"the word usage appears here"}"#),
            None,
            "顶层无 usage 字段即 None"
        );
    }

    #[test]
    fn 巨大usage_缺total补算饱和不panic() {
        // F2 OBS-1：上游可报 0..=u64::MAX 巨值，缺 total_tokens 时补算不得溢出
        // （debug 断言 panic / release 回绕）→ saturating_add 封顶 u64::MAX。
        let body = br#"{"usage":{"prompt_tokens":18446744073709551615,"completion_tokens":5}}"#;
        let u = extract_usage(body).expect("u64::MAX 整数值可提取");
        assert_eq!(u.prompt_tokens, u64::MAX);
        assert_eq!(u.completion_tokens, Some(5));
        assert_eq!(u.total_tokens, u64::MAX, "MAX+5 须饱和而非回绕/panic");
        // f64 上界（num() 收 0..=1.8e19）双侧同验。
        let body2 = br#"{"usage":{"prompt_tokens":1.8e19,"completion_tokens":1.8e19}}"#;
        let u2 = extract_usage(body2).expect("f64 巨值可提取");
        assert_eq!(u2.total_tokens, u64::MAX, "f64 双巨值补算须饱和");
    }

    #[test]
    fn 优先级_usage在场弃兜底不双计() {
        let u = UsageExtract { prompt_tokens: 11, completion_tokens: Some(7), total_tokens: 18 };
        let rec = resolve(
            Some(u),
            "一段兜底分词的长文本 prompt side",
            CompletionSide { text: Some("tee 累积的完成文本"), bytes: 4_000 },
            120,
            3_400,
        );
        assert_eq!(rec.prompt_tokens, 11);
        assert_eq!(rec.completion_tokens, Some(7));
        assert_eq!(rec.total_tokens, 18, "usage 在场：total 取上游，不叠 tokenizer");
        assert!(!rec.estimated);
        assert_eq!((rec.in_bytes, rec.out_bytes), (120, 3_400), "字节为独立轴");
    }

    #[test]
    fn 优先级_无usage走tokenizer与bytes四两侧() {
        assert_eq!(token_count("hello world"), Some(2), "词表内嵌可用（tiktoken 已知值）");
        let rec = resolve(None, "hello world", CompletionSide { text: Some("hi there"), bytes: 8 }, 5, 9);
        assert_eq!(rec.prompt_tokens, 2);
        assert_eq!(rec.completion_tokens, token_count("hi there"));
        assert!(!rec.estimated);
        // 完成侧熔断（text None）→ bytes/4 + estimated；prompt 侧仍 tokenizer。
        let rec2 = resolve(None, "hello world", CompletionSide { text: None, bytes: 4_000 }, 5, 9);
        assert_eq!(rec2.completion_tokens, Some(1_000));
        assert!(rec2.estimated);
        assert_eq!(rec2.total_tokens, rec2.prompt_tokens + 1_000);
    }

    #[test]
    fn prompt_side拼接_messages与扁平prompt() {
        let body = r#"{"model":"m","messages":[
            {"role":"user","content":"你好"},
            {"role":"user","content":[{"type":"text","text":"AB"},{"type":"image_url","image_url":{"url":"u"}},{"type":"text","text":"CD"}]},
            {"role":"user","content":42}
        ]}"#;
        assert_eq!(prompt_side(body.as_bytes()), "你好\nAB\nCD\n");
        assert_eq!(prompt_side(br#"{"prompt":"solo"}"#), "solo\n");
        assert_eq!(prompt_side(br#"{"prompt":["p1","p2"]}"#), "p1\np2\n");
        assert_eq!(prompt_side(b"garbage{"), "", "非 JSON → 空串由 bytes/4 兜底");
    }

    #[tokio::test]
    async fn manualqa_真形夹具打印usage记录json() {
        // 手写真形夹具（两条 usage 承载块恰在 `usage` 字面量中缝分裂 + [DONE]）
        // → resolve → 打印 UsageRecord JSON（输出入 evidence）。
        let fx = sse_fixture();
        let needle = fx.windows(5).position(|w| w == b"usage").expect("夹具含 usage");
        let mid = needle + 2; // "us|age" 中缝。
        let d = drive(split_at(&fx, mid)).await;
        let rec = resolve(
            d.usage,
            "你好\n",
            CompletionSide { text: d.text.as_deref(), bytes: d.bytes },
            42,
            d.bytes,
        );
        let json = serde_json::to_string(&rec).expect("序列化");
        println!("USAGE_RECORD_JSON={json}");
        assert_eq!(
            json,
            format!(
                r#"{{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18,"in_bytes":42,"out_bytes":{},"estimated":false}}"#,
                d.bytes
            )
        );
    }
}
