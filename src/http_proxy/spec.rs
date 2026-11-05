//! HTTP 反代规则 DSL 展开：`ip:内部端口:外部端口`（委托 shim，语法零自研）。
//!
//! 纯函数、零 IO、零 async、不引 prelude。三段以**最后两个**冒号切分：
//! `ip:inner:outer`（如 `192.168.1.9:80:8443` = 后端 `192.168.1.9:80` 以本机
//! HTTPS `8443` 暴露），故段名可裸写 v6（`fe80::1`、`::1`）、带括号（`[::1]`）、
//! 带前缀记法（`fe80::1/64`，原样保留）或 `*`（注入默认 IPv4 段 `0.0.0.0`，
//! 恒解析为 IPv4）。
//!
//! 校验纪律（计划 `.omo/plans/http-proxy.md` T1「禁本地复制校验逻辑」）：
//! ip 与端口合法性**全部委托** [`crate::port_forwards::spec::expand`]——段名原样
//! 嵌入其 DSL `ip,[outer] => 0.0.0.0,[inner]` 的对应槽位（反代无 mode 槽位 ⇒
//! 恒注入默认 IPv4 mode 段 `0.0.0.0`），委托失败错误原样透出（中文逐字）。
//! 本模块仅做三段切分、空/格式判定与 <1024 监听守卫（IS-9：无 root Termux
//! 拒绝 <1024，前置中文拒绝优于 bind EACCES；文案带推荐8443）。
//!
//! 返回 `(src_addr, inner_port, domain, outer_port)`：`domain` 无域名段时以
//! 监听端口字符串占位（pinned 表逐字；T3 域名面接管），`src_addr` 为规则内
//! 段名原样（`*` 按注入结果 `0.0.0.0` 返回）。

use crate::port_forwards::spec as fwd_spec;

/// 非特权监听下限：`outer` 低于该值添加即拒（IS-9）。
const MIN_UNPRIVILEGED_PORT: u16 = 1024;

/// 三段结构不成立（缺冒号/段数不足/段名为空）的统一中文文案。
fn fmt_err(rule: &str) -> String {
    format!("规则须为三段 ip:内部端口:外部端口，收到: {rule}")
}

/// 解析并展开一条反代规则；端口与 ip 校验结果全部来自委托。
pub fn expand(rule: &str) -> Result<(String, u16, String, u16), String> {
    // 最后两个冒号切分：段名内的裸 v6 冒号不受扰。
    let mut it = rule.rsplitn(3, ':');
    let (Some(outer_s), Some(inner_s), Some(src_raw)) = (it.next(), it.next(), it.next())
    else {
        return Err(fmt_err(rule));
    };
    let src = src_raw.trim();
    if src.is_empty() {
        return Err(fmt_err(rule));
    }
    // `*` ⇒ 注入默认 IPv4 段，恒解析为 IPv4；`/前缀` 校验取地址部分，段名原样返回。
    let src_norm = if src == "*" { "0.0.0.0" } else { src };
    let ip_seg = match src_norm.split_once('/') {
        Some((head, _)) => head,
        None => src_norm,
    };
    let mappings = fwd_spec::expand(&format!("{ip_seg},[{outer_s}] => 0.0.0.0,[{inner_s}]"))?;
    let mapping = match mappings.as_slice() {
        [m] => m,
        _ => return Err(format!("外部端口须为单一端口，收到 {} 项", mappings.len())),
    };
    if mapping.listen < MIN_UNPRIVILEGED_PORT {
        return Err(format!(
            "监听端口 {} 小于 {MIN_UNPRIVILEGED_PORT}（无 root 无法绑定），推荐8443",
            mapping.listen
        ));
    }
    Ok((
        src_norm.to_string(),
        mapping.target.port(),
        mapping.listen.to_string(),
        mapping.listen,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quad(src: &str, inner: u16, outer: u16) -> (String, u16, String, u16) {
        (src.to_string(), inner, outer.to_string(), outer)
    }

    // ── 语法形态表（计划 T1 pinned 11 例逐字；首行「a..z pass」= 通用形态全通过的
    //    元注记，以基础 IPv4 规则代表）──

    #[test]
    fn 形态_基础通过() {
        assert!(expand("1.2.3.4:80:8443").is_ok());
        assert!(expand("192.168.1.9:3180:8443").is_ok());
    }

    #[test]
    fn 形态_ipv4_逐字段() {
        assert_eq!(expand("1.2.3.4:443:8443").unwrap(), quad("1.2.3.4", 443, 8443));
    }

    #[test]
    fn 形态_星号注入默认IPv4() {
        assert_eq!(expand("*:443:8443").unwrap(), quad("0.0.0.0", 443, 8443));
    }

    #[test]
    fn 形态_v6族五写法逐字段() {
        assert_eq!(expand("fe80::1:443:8443").unwrap(), quad("fe80::1", 443, 8443));
        assert_eq!(
            expand("fe80::1/64:443:8443").unwrap(),
            quad("fe80::1/64", 443, 8443)
        );
        assert_eq!(expand("::1:443:8443").unwrap(), quad("::1", 443, 8443));
        assert_eq!(
            expand("::1/128:443:8443").unwrap(),
            quad("::1/128", 443, 8443)
        );
        assert_eq!(expand("[::1]:443:8443").unwrap(), quad("[::1]", 443, 8443));
    }

    #[test]
    fn 形态_段名含点走完全委托() {
        // IPv4 映射 v6 含 '.'：与 IPv4 段名同径，原样进 DSL ip 槽由委托校验。
        assert_eq!(
            expand("::ffff:1.2.3.4:80:8443").unwrap(),
            quad("::ffff:1.2.3.4", 80, 8443)
        );
    }

    // ── 错误文本表（委托结果原样透出，禁本地复制）──

    #[test]
    fn 拒绝_空段名与段数不足中文格式错误() {
        for bad in [":443:8443", "1.2.3.4:8443", "8443"] {
            let err = expand(bad).expect_err("须拒绝");
            assert!(err.starts_with("规则须为三段"), "{bad} → {err}");
        }
    }

    #[test]
    fn 拒绝_非法v6由委托判() {
        assert_eq!(
            expand("a::b::c:443:8443"),
            Err("非法 ip（须 v4/v6/localhost）: a::b::c".to_string())
        );
    }

    #[test]
    fn 拒绝_零端口由委托判() {
        assert_eq!(
            expand("1.2.3.4:0:8443"),
            Err("端口不能为 0".to_string())
        );
        assert_eq!(
            expand("1.2.3.4:443:0"),
            Err("端口不能为 0".to_string())
        );
    }

    #[test]
    fn 拒绝_同端口与低监听端口含推荐8443() {
        for bad in ["1.2.3.4:80:80", "1.2.3.4:80:443"] {
            let err = expand(bad).expect_err("须拒绝");
            assert!(err.contains("1024") && err.contains("推荐8443"), "{bad} → {err}");
        }
    }

    #[test]
    fn 拒绝_委托错误原样透出() {
        assert_eq!(
            expand("hello:80:8443"),
            Err("非法 ip（须 v4/v6/localhost）: hello".to_string())
        );
    }
}
