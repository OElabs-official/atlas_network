use std::{net::IpAddr, process::Command};
use ntex::web;
use local_ip_address::list_afinet_netifas;
use serde::Serialize;

// --- Data Models ---

#[derive(Serialize)]
pub struct IpReport {
    pub ipv4: IpGroup,
    pub ipv6: IpGroup,
}

#[derive(Serialize, Default)]
pub struct IpGroup {
    pub public: Vec<String>,
    pub private: Vec<String>,
}

// --- Logic Functions ---

/// 获取并分类本机 IP 地址
pub fn get_classified_ips() -> IpReport {
    let mut report = IpReport { ipv4: IpGroup::default(), ipv6: IpGroup::default() };

    if let Ok(network_interfaces) = list_afinet_netifas() {
        for (_, ip) in network_interfaces {
            if ip.is_loopback() { continue; }

            match ip {
                IpAddr::V4(v4) => {
                    if v4.is_private() { report.ipv4.private.push(v4.to_string()); }
                    else { report.ipv4.public.push(v4.to_string()); }
                }
                IpAddr::V6(v6) => {
                    // 简单的全局单播地址判断 (2000::/3)
                    if (v6.segments()[0] & 0xe000) == 0x2000 { report.ipv6.public.push(v6.to_string()); }
                    else { report.ipv6.private.push(v6.to_string()); }
                }
            }
        }
    }
    report
}

/// 使用 nmap 快速扫描存活主机 (-sn: 不扫描端口，仅探测存活)
pub fn scan_network(target: &str) -> Vec<String> {
    let output = Command::new("nmap")
        .args(["-sn", target])
        .output();

    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout.lines()
            .filter(|line| line.contains("Nmap scan report for"))
            .map(|line| line.replace("Nmap scan report for ", ""))
            .collect()
    } else {
        vec!["Error: nmap not found or execution failed".to_string()]
    }
}

pub fn trace_route_ips(target: &str) -> Vec<String> {
    // 使用 -I (ICMP), -n (不解析域名), -q 1 (每跳发一个包减少等待时间)
    let output = Command::new("traceroute")
        .args(["-I", "-n", "-q", "1", target])
        .output();

    let mut ips = Vec::new();

    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines().skip(1) { // 跳过第一行标题
            // 尝试从每一行匹配第一个看起来像 IP 的字符串
            let parts: Vec<&str> = line.split_whitespace().collect();
            for part in parts {
                // 去除括号并验证是否为合法 IP
                let clean_ip = part.trim_matches(|c| c == '(' || c == ')');
                if clean_ip.parse::<IpAddr>().is_ok() {
                    ips.push(clean_ip.to_string());
                    break; // 每一跳只取第一个 IP
                }
            }
        }
    }
    
    // 如果没有获取到任何 IP（例如命令不存在），返回错误提示
    if ips.is_empty() { vec!["*".to_string()] } else { ips }
}


// --- Web Handlers ---

/// 获取路径追踪的 IP 列表
/// GET /tools/trace/{target}
async fn handle_trace(path: web::types::Path<String>) -> impl web::Responder {
    let target = path.into_inner();
    web::HttpResponse::Ok().json(&trace_route_ips(&target))
}

async fn handle_ips() -> impl web::Responder {
    web::HttpResponse::Ok().json(&get_classified_ips())
}

async fn handle_scan(path: web::types::Path<String>) -> impl web::Responder {
    let target = path.into_inner();
    web::HttpResponse::Ok().json(&scan_network(&target))
}

/// 路由注册
pub fn config_router(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/tools")
            .route("/ips", web::get().to(handle_ips))
            .route("/scan/{target}", web::get().to(handle_scan))
            .route("/trace/{target}", web::get().to(handle_trace))
    );
}

/*
`tools.rs` 模块为 `Atlas-Network` 提供了网络环境感知能力，允许通过 Web 接口直接调用底层系统工具。

以下是该模块的功能大纲总结：

### Web API 工具接口清单

| 路由路径 | 方法 | 输入参数 | 响应类型 | 作用描述 |
| :--- | :--- | :--- | :--- | :--- |
| `/tools/ips` | `GET` | 无 | `JSON (IpReport)` | **本地 IP 普查**：获取本机所有网卡的 IP，并自动归类为 IPv4/v6 以及公网/私网。 |
| `/tools/scan/{target}` | `GET` | `target`: 网段/IP (如 `192.168.1.0/24`) | `JSON (Vec<String>)` | **局域网扫描**：调用 `nmap -sn` 快速发现指定范围内的在线设备。 |
| `/tools/trace/{target}` | `GET` | `target`: 目标域名或 IP | `JSON (Vec<String>)` | **路径追踪**：调用 `traceroute -I` 获取到达目标所经过的所有路由层级 IP。 |

---

### 核心功能逻辑概括

#### 1. 智能 IP 分类
* **多维度过滤**：自动过滤 `127.0.0.1` 等回环地址，确保返回的都是有效的网络接口。
* **IPv6 识别**：针对 IPv6，通过位运算 `(v6 & 0xe000) == 0x2000` 识别全球单播地址（Global Unicast），将其与链路本地地址（Link-local）区分开。

#### 2. 系统工具集成
* **解耦解析**：该模块不依赖复杂的协议库，而是通过 `std::process::Command` 直接调用系统级工具（`nmap`, `traceroute`），通过解析其标准输出来获取结果，这种方式在 **Termux** 和 **ArchLinux ARM** 环境下非常高效。
* **健壮性处理**：
    * `scan_network`：利用 `filter` 和 `map` 提取 `Nmap` 报告中的有效 IP 字符串。
    * `trace_route_ips`：针对每一跳（Hop）进行正则化解析，并利用 `IpAddr::parse` 验证合法性，防止将非 IP 字符（如 `ms` 或域名）混入结果。

#### 3. 插件式路由设计
* **Scope 隔离**：使用 `web::scope("/tools")` 将所有工具类接口聚合在一起，避免与主业务 API（如 `/api/forward`）产生冲突。
* **异步兼容**：尽管底层调用的是同步阻塞命令，但在 `ntex` 的异步处理器中运行，适合低频次的网络诊断需求。

### 环境依赖提醒
为了确保该模块正常工作，请确保你的系统环境已安装以下组件：
* **nmap**: 用于设备扫描。
* **traceroute**: 用于路径追踪（建议确保 `traceroute` 支持 `-I` 参数）。
*/  