//! 端口转发规则 DSL 解析/展开：`ip,[outerports] => mode,[innerports]`。
//!
//! 纯函数、零 IO、零 async、仅 std。错误文本全中文（钉死文案，见计划
//! `.omo/plans/port-forwards.md` 语法形态表 / 错误文本表）。
//! 端口项三种写法可在 `[..]` 内或裸写混用：单端口 `p`、闭区段 `a-b`、
//! 左闭右开开区段 `a..b`；inner 单项且 outer 为 N>1 时目标端口自增
//! `inner[i] = base + i`（checked_add 防溢出），outer 永不自增。

// T3（Forwards 运行时）接线前，本模块在 bin 目标内尚无生产调用方，
// 允许接口先行编译零告警；T3 落地后可移除。
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// 单规则监听端口数上限。
pub const MAX_LISTEN_PER_RULE: usize = 64;

/// 监听绑定形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindMode {
    All,
    Loopback,
}

impl BindMode {
    /// 绑定地址：All → `0.0.0.0:{port}`，Loopback → `127.0.0.1:{port}`。
    pub fn bind_addr(self, port: u16) -> String {
        match self {
            BindMode::All => format!("0.0.0.0:{port}"),
            BindMode::Loopback => format!("127.0.0.1:{port}"),
        }
    }

    /// 稳定展示标签。
    pub fn label(self) -> &'static str {
        match self {
            BindMode::All => "0.0.0.0",
            BindMode::Loopback => "localhost",
        }
    }
}

/// 展开后的单条监听映射。
#[derive(Debug, Clone, PartialEq)]
pub struct Mapping {
    pub listen: u16,
    pub bind: BindMode,
    pub target: SocketAddr,
}

/// inner 列表项：可选覆盖 ip + 端口（裸端口项可为区段，展开为多条）。
type TargetEntry = (Option<IpAddr>, u16);

/// 解析并展开一条规则 `ip,[outerports] => mode,[innerports]`。
pub fn expand(spec: &str) -> Result<Vec<Mapping>, String> {
    let arrow = split_top(spec, "=>");
    if arrow.len() == 1 {
        return Err("规则需包含 '=>'".to_string());
    }
    if arrow.len() > 2 {
        return Err("只能有一个 '=>'".to_string());
    }
    let lhs = split_top(arrow[0].trim(), ",");
    if lhs.len() != 2 {
        return Err("左侧须为两段: ip,[outerports]".to_string());
    }
    let rhs = split_top(arrow[1].trim(), ",");
    if rhs.len() != 2 {
        return Err("右侧须为两段: mode,[innerports]".to_string());
    }
    let default_ip = parse_ip(lhs[0])?;
    let bind = match rhs[0].trim() {
        "0.0.0.0" => BindMode::All,
        "localhost" => BindMode::Loopback,
        other => return Err(format!("mode 仅支持 0.0.0.0 / localhost，收到: {other}")),
    };

    let listen = expand_outer(lhs[1])?;
    if let Some(p) = first_duplicate(&listen) {
        return Err(format!("监听端口重复: {p}"));
    }
    if listen.len() > MAX_LISTEN_PER_RULE {
        return Err(format!(
            "单规则最多 {MAX_LISTEN_PER_RULE} 个监听端口，收到 {}",
            listen.len()
        ));
    }

    let inner = expand_inner(rhs[1])?;
    if inner.len() == listen.len() {
        // 等长 ⇒ 按位一一对应。
        Ok(listen
            .iter()
            .zip(inner.iter())
            .map(|(l, (ip, p))| Mapping {
                listen: *l,
                bind,
                target: SocketAddr::new(ip.unwrap_or(default_ip), *p),
            })
            .collect())
    } else if inner.len() == 1 {
        // 单项 ⇒ 目标端口按 outer 数自增 inner[i] = base + i（outer 永不自增）。
        let (ip, base) = inner[0];
        let ip = ip.unwrap_or(default_ip);
        listen
            .iter()
            .enumerate()
            .map(|(i, l)| match base.checked_add(i as u16) {
                Some(p) => Ok(Mapping {
                    listen: *l,
                    bind,
                    target: SocketAddr::new(ip, p),
                }),
                None => Err(format!("inner 端口自增溢出: {base}+{i}")),
            })
            .collect()
    } else {
        Err(format!(
            "innerports 数量({})须等于 outerports 数量({}) 或为 1（单 IP 自增）",
            inner.len(),
            listen.len()
        ))
    }
}

/// 方括号深度感知的顶层切分：`[...]` 内部（如 `[fe80::1]:80`、`[80,81]`）
/// 对分隔符不透明。返回切分片段（未 trim）。
fn split_top<'a>(s: &'a str, sep: &str) -> Vec<&'a str> {
    let bytes = s.as_bytes();
    let sep0 = sep.as_bytes()[0];
    let mut parts = Vec::new();
    let mut depth: i32 = 0;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'[' {
            depth += 1;
        } else if c == b']' {
            depth -= 1;
        } else if depth == 0 && c == sep0 && s[i..].starts_with(sep) {
            parts.push(&s[start..i]);
            i += sep.len();
            start = i;
            continue;
        }
        i += 1;
    }
    parts.push(&s[start..]);
    parts
}

/// 若整段形如 `[...]`（首个 `[` 的配对 `]` 恰为末字符）则返回其内部。
fn bracketed_span(t: &str) -> Option<&str> {
    let bytes = t.as_bytes();
    if bytes.first() != Some(&b'[') {
        return None;
    }
    let mut depth: i32 = 0;
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return if i + 1 == bytes.len() {
                        Some(&t[1..i])
                    } else {
                        None
                    };
                }
            }
            _ => {}
        }
    }
    None
}

/// 端口列表段（可带 `[..]` 包裹）⇒ 顶层逗号切分的条目文本。
fn list_items(seg: &str) -> Result<Vec<&str>, String> {
    let t = seg.trim();
    let inner = match bracketed_span(t) {
        Some(core) => core,
        None => t,
    };
    if inner.trim().is_empty() {
        return Err("端口列表为空".to_string());
    }
    Ok(split_top(inner, ",").into_iter().map(str::trim).collect())
}

/// ip 段：v4 / 裸 v6 / `[v6]` / `localhost`→127.0.0.1。
fn parse_ip(seg: &str) -> Result<IpAddr, String> {
    let t = seg.trim();
    if t == "localhost" {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let core = if t.len() >= 2 && t.starts_with('[') && t.ends_with(']') {
        &t[1..t.len() - 1]
    } else {
        t
    };
    core
        .parse::<IpAddr>()
        .map_err(|_| format!("非法 ip（须 v4/v6/localhost）: {t}"))
}

/// 严格十进制（纯数字，拒绝 +/-/下划线/进制前缀）。
fn parse_num(t: &str) -> Option<u32> {
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<u32>().ok()
}

/// 单一端口号：非 0 且 ≤ 65535。
fn parse_port_num(t: &str) -> Result<u16, String> {
    let n = parse_num(t).ok_or_else(|| format!("非法端口: {t}"))?;
    if n == 0 {
        return Err("端口不能为 0".to_string());
    }
    u16::try_from(n).map_err(|_| format!("非法端口: {t}"))
}

/// 端口项：先 `a..b` 开区段（不含 b），再 `a-b` 闭区段，最后单端口。
fn parse_port_item(item: &str) -> Result<Vec<u16>, String> {
    if let Some((a, b)) = item.split_once("..") {
        let a = parse_port_num(a)?;
        let b = parse_port_num(b)?;
        if a >= b {
            return Err(format!("开区段起点须小于终点: {item}"));
        }
        return Ok((a..b).collect());
    }
    if let Some((a, b)) = item.split_once('-') {
        let a = parse_port_num(a)?;
        let b = parse_port_num(b)?;
        if a > b {
            return Err(format!("闭区段起点须不大于终点: {item}"));
        }
        return Ok((a..=b).collect());
    }
    Ok(vec![parse_port_num(item)?])
}

/// outerports 段 ⇒ 监听端口序列（区段展开后）。
fn expand_outer(seg: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for item in list_items(seg)? {
        out.extend(parse_port_item(item)?);
    }
    Ok(out)
}

/// innerports 段 ⇒ 目标条目序列。条目形态：`[v6]:p` / `[v4]:p` /
/// `v4:p`（覆盖 ip，v6 必须加括号）/ 裸端口项（区段可展开为多条，ip 用左侧默认值）。
fn expand_inner(seg: &str) -> Result<Vec<TargetEntry>, String> {
    let mut out = Vec::new();
    for item in list_items(seg)? {
        if item.starts_with('[') {
            out.push(parse_bracketed_target(item)?);
        } else if item.contains(':') {
            out.push(parse_plain_target_with_ip(item)?);
        } else {
            for p in parse_port_item(item)? {
                out.push((None, p));
            }
        }
    }
    Ok(out)
}

/// `[ip]:p` 形态：`]` 必须与前置 `[` 成对，端口为单一十进制。
fn parse_bracketed_target(item: &str) -> Result<TargetEntry, String> {
    let Some(close) = item.find(']') else {
        return Err(bad_ip(item));
    };
    let Ok(ip) = item[1..close].parse::<IpAddr>() else {
        return Err(bad_ip(item));
    };
    let Some(port_str) = item[close + 1..].strip_prefix(':') else {
        return Err(bad_ip(item));
    };
    let port = parse_port_num(port_str)?;
    Ok((Some(ip), port))
}

/// `v4:p` 形态：对最后一个 `:` 切一次；ip 段不得再含 `:`
/// （裸 v6 在 inner 必须写成 `[v6]:p`），`]` 须与前置 `[` 成对（此处拒绝）。
fn parse_plain_target_with_ip(item: &str) -> Result<TargetEntry, String> {
    let Some((ip_s, port_s)) = item.rsplit_once(':') else {
        return Err(bad_ip(item));
    };
    if ip_s.contains(':') {
        return Err(bad_ip(item));
    }
    let Ok(ip) = ip_s.parse::<IpAddr>() else {
        return Err(bad_ip(item));
    };
    let port = parse_port_num(port_s)?;
    Ok((Some(ip), port))
}

/// 统一的非法 ip 文案。
fn bad_ip(item: &str) -> String {
    format!("非法 ip（须 v4/v6/localhost）: {item}")
}

/// 首个重复的监听端口。
fn first_duplicate(ports: &[u16]) -> Option<u16> {
    let mut seen: Vec<u16> = Vec::new();
    for p in ports {
        if seen.contains(p) {
            return Some(*p);
        }
        seen.push(*p);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str, port: u16) -> SocketAddr {
        SocketAddr::new(s.parse::<IpAddr>().unwrap(), port)
    }

    fn m(listen: u16, bind: BindMode, target: SocketAddr) -> Mapping {
        Mapping {
            listen,
            bind,
            target,
        }
    }

    // ── 语法形态表（逐行） ──────────────────────────────────────────

    #[test]
    fn row1_等长_一一对应() {
        let got = expand("192.168.1.9,[8080,8081] => localhost,[9080,9081]").unwrap();
        assert_eq!(
            got,
            vec![
                m(8080, BindMode::Loopback, addr("192.168.1.9", 9080)),
                m(8081, BindMode::Loopback, addr("192.168.1.9", 9081)),
            ]
        );
    }

    #[test]
    fn row2_闭区段_单项自增() {
        let got = expand("192.168.1.9,[8080-8082] => 0.0.0.0,[90]").unwrap();
        assert_eq!(
            got,
            vec![
                m(8080, BindMode::All, addr("192.168.1.9", 90)),
                m(8081, BindMode::All, addr("192.168.1.9", 91)),
                m(8082, BindMode::All, addr("192.168.1.9", 92)),
            ]
        );
    }

    #[test]
    fn row3_裸单端口_自增() {
        let got = expand("192.168.1.9,[8080,8081] => 0.0.0.0,9080").unwrap();
        assert_eq!(
            got,
            vec![
                m(8080, BindMode::All, addr("192.168.1.9", 9080)),
                m(8081, BindMode::All, addr("192.168.1.9", 9081)),
            ]
        );
    }

    #[test]
    fn row4_单_ip_port_覆盖自增() {
        let got = expand("192.168.1.9,[80,81] => localhost,10.0.0.2:9080").unwrap();
        assert_eq!(
            got,
            vec![
                m(80, BindMode::Loopback, addr("10.0.0.2", 9080)),
                m(81, BindMode::Loopback, addr("10.0.0.2", 9081)),
            ]
        );
    }

    #[test]
    fn row5a_v6_带括号左侧() {
        let got = expand("[fe80::1],[443] => localhost,[8443]").unwrap();
        assert_eq!(
            got,
            vec![m(443, BindMode::Loopback, addr("fe80::1", 8443))]
        );
    }

    #[test]
    fn row5b_v6_裸写_开区段不含终点() {
        let got = expand("fe80::1,[90..93] => 0.0.0.0,[8080-8082]").unwrap();
        assert_eq!(
            got,
            vec![
                m(90, BindMode::All, addr("fe80::1", 8080)),
                m(91, BindMode::All, addr("fe80::1", 8081)),
                m(92, BindMode::All, addr("fe80::1", 8082)),
            ]
        );
    }

    #[test]
    fn row6_逐项覆盖与裸端口混写按位对应() {
        let got = expand("192.168.1.9,[81,80] => 0.0.0.0,[10.0.0.3:1,82]").unwrap();
        assert_eq!(
            got,
            vec![
                m(81, BindMode::All, addr("10.0.0.3", 1)),
                m(80, BindMode::All, addr("192.168.1.9", 82)),
            ]
        );
    }

    #[test]
    fn v6_目标覆盖必须方括号形态() {
        let got = expand("1.2.3.4,[80] => localhost,[[fe80::9]:8443]").unwrap();
        assert_eq!(
            got,
            vec![m(80, BindMode::Loopback, addr("fe80::9", 8443))]
        );
        // 裸 v6 在 inner 的 ip:p 形态不允许（v6 必须 [v6]:p）。
        assert_eq!(
            expand("1.2.3.4,[80] => localhost,[fe80::1:8080]"),
            Err("非法 ip（须 v4/v6/localhost）: fe80::1:8080".to_string())
        );
        // 左侧裸 v6 与 [v6] 两形态均可，且 localhost 别名落 127.0.0.1。
        assert_eq!(
            expand("localhost,[80] => localhost,[8080]").unwrap(),
            vec![m(80, BindMode::Loopback, addr("127.0.0.1", 8080))]
        );
    }

    #[test]
    fn bind_mode_地址与标签() {
        assert_eq!(BindMode::All.bind_addr(8080), "0.0.0.0:8080");
        assert_eq!(BindMode::Loopback.bind_addr(9080), "127.0.0.1:9080");
        assert_eq!(BindMode::All.label(), "0.0.0.0");
        assert_eq!(BindMode::Loopback.label(), "localhost");
    }

    // ── 错误文本表（逐条） ──────────────────────────────────────────

    #[test]
    fn err_箭头缺失与重复() {
        assert_eq!(
            expand("192.168.1.9,[80] localhost,[8080]"),
            Err("规则需包含 '=>'".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => localhost,[80] => x,[1]"),
            Err("只能有一个 '=>'".to_string())
        );
        // 方括号内部对 '=>' 切分不透明：只算 1 个箭头，随后端口项报非法。
        assert_eq!(
            expand("1.2.3.4,[80=>90] => localhost,[80]"),
            Err("非法端口: 80=>90".to_string())
        );
    }

    #[test]
    fn err_左右段数() {
        assert_eq!(
            expand("1.2.3.4 => localhost,[80]"),
            Err("左侧须为两段: ip,[outerports]".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80],x => localhost,[80]"),
            Err("左侧须为两段: ip,[outerports]".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => localhost"),
            Err("右侧须为两段: mode,[innerports]".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => localhost,[80],x"),
            Err("右侧须为两段: mode,[innerports]".to_string())
        );
    }

    #[test]
    fn err_非法_ip_与非法_mode() {
        assert_eq!(
            expand("hello,[80] => localhost,[80]"),
            Err("非法 ip（须 v4/v6/localhost）: hello".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => 127.0.0.1,[80]"),
            Err("mode 仅支持 0.0.0.0 / localhost，收到: 127.0.0.1".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => LOCALHOST,[80]"),
            Err("mode 仅支持 0.0.0.0 / localhost，收到: LOCALHOST".to_string())
        );
    }

    #[test]
    fn err_端口项形态() {
        assert_eq!(
            expand("1.2.3.4,[abc] => localhost,[80]"),
            Err("非法端口: abc".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[65536] => localhost,[80]"),
            Err("非法端口: 65536".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[0] => localhost,[80]"),
            Err("端口不能为 0".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[80] => localhost,[0]"),
            Err("端口不能为 0".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[8082-8080] => localhost,[80]"),
            Err("闭区段起点须不大于终点: 8082-8080".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[90..90] => localhost,[80]"),
            Err("开区段起点须小于终点: 90..90".to_string())
        );
    }

    #[test]
    fn err_列表为空_监听重复_数量上限() {
        assert_eq!(
            expand("1.2.3.4,[] => localhost,[80]"),
            Err("端口列表为空".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[8080,8080] => localhost,[9080,9081]"),
            Err("监听端口重复: 8080".to_string())
        );
        assert_eq!(
            expand("1.2.3.4,[1-65] => localhost,[90]"),
            Err("单规则最多 64 个监听端口，收到 65".to_string())
        );
        // 边界：恰好 64 个合法，末项自增到 90+63。
        let got = expand("1.2.3.4,[1-64] => localhost,[90]").unwrap();
        assert_eq!(got.len(), 64);
        assert_eq!(got[63], m(64, BindMode::Loopback, addr("1.2.3.4", 153)));
    }

    #[test]
    fn err_inner_数量错配() {
        assert_eq!(
            expand("1.2.3.4,[80,81,82] => localhost,[90,91]"),
            Err(
                "innerports 数量(2)须等于 outerports 数量(3) 或为 1（单 IP 自增）"
                    .to_string()
            )
        );
        assert_eq!(
            expand("1.2.3.4,[80] => localhost,[90,91]"),
            Err(
                "innerports 数量(2)须等于 outerports 数量(1) 或为 1（单 IP 自增）"
                    .to_string()
            )
        );
    }

    #[test]
    fn err_自增溢出() {
        assert_eq!(
            expand("1.2.3.4,[80,81,82] => localhost,65535"),
            Err("inner 端口自增溢出: 65535+1".to_string())
        );
    }
}
