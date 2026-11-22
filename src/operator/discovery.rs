//! 局域网探测：UDP 组播信标互认同构 atlas_network 对端。
//!
//! 为什么用组播而非广播：路由器广播代理会改写报文源地址为路由器自身，导致邻居表地址错误且无法自愈；
//! 组播被 AP 桥接转发、源地址保真；已知对端单播续约兜底。
//! 实测 2026-11-05：s25u(.123)↔xperia(.202) 双向组播源地址保真。
//!
//! 组播双路径（部分路由器同时代理组播，同一信标会收到两份副本）：
//! AP 桥接直通副本源地址保真（真实对端 IP）；路由器 L3 转发代理副本源地址被改写为路由器自身（如 .1）。
//! 两份并存时若"谁最后到算谁"，邻居表地址随副本到达顺序非确定抖动。故信标自报出口地址
//! （[`Announce::address`]），接收方与观测源地址交叉校验：不相等即路由器代理副本，确定性丢弃。
//!
//! 机制（roadmap §局域网探测）：
//! - 每 [`BEACON_INTERVAL_SECS`] 向 `239.255.255.250:{http口}`（UDP，与 HTTP 服务同号，
//!   运行时值随 `--http` 覆盖）发送 [`Announce`] 组播信标；
//! - 收到 `reply=true` 的信标后立即单播回包（`reply=false`），实现零等待互认且不产生回环风暴；
//! - 对端以 payload 中的 `identity` 为主键写入 [`PeerTable`]，地址取 UDP 观测源地址；
//!   自报地址非空时先交叉校验，不一致的代理副本整体忽略（旧版对端字段为空 → 维持观测语义）；
//! - `GET /devices` 只输出 [`PEER_TIMEOUT_SECS`] 内见过的活跃对端。

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

use crate::prelude::{self, AppState};

/// UDP 发现端口（与 HTTP 服务共用端口号，不同协议不冲突）；运行时值随
/// `--http` 覆盖走 [`prelude::base_ports`]，声明期常量已不足以钉真。
fn discovery_port() -> u16 {
    prelude::base_ports().http
}
/// 组播组地址：替代受限广播，规避路由器广播代理改写源地址
pub const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
/// 信标周期（秒）
pub const BEACON_INTERVAL_SECS: u64 = 5;
/// 对端过期阈值（秒）
pub const PEER_TIMEOUT_SECS: u64 = 30;

/// 广播载荷：自报家门
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Announce {
    pub program: String,
    pub version: String,
    pub identity: String,
    /// 对方 HTTP 服务端口
    pub port: u16,
    /// 对方 HTTPS 控制面端口（双监听装配引入）。旧版发送方省略此字段 →
    /// 反序列化为 0（0 = 对端未上报），与 `address` 的旧版兼容先例同法。
    #[serde(default)]
    pub https_port: u16,
    /// true = 广播信标（收方可单播应答）；false = 应答包（不得再应答，防风暴）
    pub reply: bool,
    /// 自报发送源地址，接收方用于甄别路由器代理副本。
    /// 旧版发送方省略此字段 → 反序列化为空串 → 走观测源地址的旧语义。
    #[serde(default)]
    pub address: String,
}

/// 已发现的邻居（内部记录，含单调时钟）
#[derive(Debug, Clone)]
pub struct Peer {
    pub program: String,
    pub version: String,
    pub identity: String,
    pub address: String,
    pub port: u16,
    /// 对端 HTTPS 控制面端口（0 = 旧版对端未上报）
    pub https_port: u16,
    pub last_seen: Instant,
}

/// `/devices` 输出视图（跨平台可序列化，不含 Instant）
#[derive(Debug, Serialize)]
pub struct PeerView {
    pub identity: String,
    pub program: String,
    pub version: String,
    pub address: String,
    pub port: u16,
    /// 对端 HTTPS 控制面端口（0 = 对端未上报）
    pub https_port: u16,
    pub seen_seconds_ago: u64,
}

/// 邻居表：identity -> Peer
pub type PeerTable = Arc<RwLock<HashMap<String, Peer>>>;

/// 本机的自报载荷。自报地址留空：出口 IP 随接口/DHCP 变动，
/// 组播信标由发送方按当期发送套接字的实际源地址回填（见 [`spawn_discovery`] 信标循环）。
pub fn my_announce(state: &AppState, reply: bool) -> Announce {
    let base = prelude::base_ports();
    Announce {
        program: prelude::PROGRAM.to_string(),
        version: prelude::VERSION.to_string(),
        identity: state.identity.identity.clone(),
        port: base.http,
        https_port: base.https,
        reply,
        address: String::new(),
    }
}

/// 处理一条入站 Announce。
///
/// 校验同构程序、排除自身、甄别路由器代理副本后写入/刷新邻居表；
/// 返回 `true` 表示该包是广播信标，调用方应向 `from` 单播应答。
pub async fn handle_announce(
    table: &PeerTable,
    announce: &Announce,
    from: SocketAddr,
    my_identity: &str,
) -> bool {
    if announce.program != prelude::PROGRAM
        || announce.port == 0
        || announce.identity == my_identity
        || announce.identity.trim().is_empty()
    {
        return false;
    }

    // 路由器代理副本甄别：自报地址与观测源地址不符 = L3 转发时被改写源地址的副本，
    // 整体忽略（不入表、不刷新、不应答），消除与桥接直通副本的 last-writer-wins 抖动；
    // 自报为空是旧版对端，回退观测源地址语义。自报一致则照常记录观测源地址。
    if !announce.address.is_empty() && announce.address != from.ip().to_string() {
        return false;
    }

    table.write().await.insert(
        announce.identity.clone(),
        Peer {
            program: announce.program.clone(),
            version: announce.version.clone(),
            identity: announce.identity.clone(),
            address: from.ip().to_string(),
            port: announce.port,
            https_port: announce.https_port,
            last_seen: Instant::now(),
        },
    );

    announce.reply
}

/// 列出未过期的对端（按 identity 排序，输出稳定）
pub async fn list_live_peers(table: &PeerTable) -> Vec<PeerView> {
    let now = Instant::now();
    let peers = table.read().await;
    let mut views: Vec<PeerView> = peers
        .values()
        .filter(|p| now.duration_since(p.last_seen).as_secs() < PEER_TIMEOUT_SECS)
        .map(|p| PeerView {
            identity: p.identity.clone(),
            program: p.program.clone(),
            version: p.version.clone(),
            address: p.address.clone(),
            port: p.port,
            https_port: p.https_port,
            seen_seconds_ago: now.duration_since(p.last_seen).as_secs(),
        })
        .collect();
    views.sort_by(|a, b| a.identity.cmp(&b.identity));
    views
}

/// 启动信标 + 收包两个后台任务（共享当前 runtime）。
///
/// UDP 绑定失败视为致命启动错误（探测是核心功能而非可选装饰）；
/// 组播组加入失败仅告警降级——路由器广播代理会改写报文源地址为路由器自身，
/// 导致邻居表地址错误且无法自愈，故走组播，加入失败时已知对端单播续约兜底。
/// 组播存在双路径：AP 桥接直通副本源地址保真；路由器 L3 代理副本源地址被改写为路由器自身。
/// 信标每周期用独立连通发送套接字自报出口地址，接收方交叉校验后确定性丢弃代理副本，
/// 消除双副本并存的 last-writer-wins 抖动。发现口（= http 基础口）套接字仅承担收包与单播续约。
/// 实测 2026-11-05：s25u(.123)↔xperia(.202) 双向组播源地址保真。
pub async fn spawn_discovery(state: Arc<AppState>) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(("0.0.0.0", discovery_port())).await?);
    // 加入组播组失败不致命：降级为仅已知对端单播续约
    if let Err(e) = sock.join_multicast_v4(MULTICAST_GROUP, Ipv4Addr::UNSPECIFIED) {
        log::warn!("组播组加入失败：{e}（降级：仅单播续约可用）");
    }

    // 信标循环：:1026 套接字只负责收包与单播续约；组播信标走每周期新建的连通发送套接字
    {
        let sock = Arc::clone(&sock);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(BEACON_INTERVAL_SECS));
            let mut warned = false;
            loop {
                tick.tick().await;
                // 每周期重建发送套接字：连通组播组后 local_addr() 即内核本周期实际选用的
                // 源地址（多网卡 + DHCP 漂移自动跟随），作为信标的自报地址。
                let sender: std::io::Result<UdpSocket> = async {
                    let s = UdpSocket::bind(("0.0.0.0", 0)).await?;
                    s.connect((MULTICAST_GROUP, discovery_port())).await?;
                    Ok(s)
                }
                .await;
                let sender = match sender {
                    Ok(s) => Some(s),
                    Err(e) => {
                        if !warned {
                            log::warn!("信标发送套接字初始化失败：{e}（后续失败静默）");
                            warned = true;
                        }
                        None
                    }
                };
                let mut announce = my_announce(&st, true);
                if let Some(s) = &sender
                    && let Ok(local) = s.local_addr()
                {
                    announce.address = local.ip().to_string();
                }
                let Ok(pkt) = serde_json::to_vec(&announce) else {
                    continue;
                };
                // 初始化失败时自报为空串降级为旧语义，单播续约仍照常发出
                if let Some(s) = &sender
                    && let Err(e) = s.send(&pkt).await
                    && !warned
                {
                    log::warn!("组播信标发送失败：{e}（后续失败静默）");
                    warned = true;
                }
                // 已知对端额外单播续约：广播被网络策略限制时的兜底
                let unicast: Vec<SocketAddr> = st
                    .peers
                    .read()
                    .await
                    .values()
                    .filter_map(|p| format!("{}:{}", p.address, p.port).parse().ok())
                    .collect();
                for addr in unicast {
                    let _ = sock.send_to(&pkt, addr).await;
                }
            }
        });
    }

    // 收包循环
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break; // socket 失效则退出
            };
            let Ok(announce) = serde_json::from_slice::<Announce>(&buf[..n]) else {
                continue; // 非本程序报文，忽略
            };
            let need_reply =
                handle_announce(&state.peers, &announce, from, &state.identity.identity).await;
            if need_reply {
                // 应答为单播直通、不经组播代理，自报留空（对端按观测源地址记录即可）
                if let Ok(pkt) = serde_json::to_vec(&my_announce(&state, false)) {
                    let _ = sock.send_to(&pkt, from).await;
                }
            }
        }
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn fresh_table() -> PeerTable {
        Arc::new(RwLock::new(HashMap::new()))
    }

    /// 构造信标；`address` 为自报地址，须与各用例的 `from` IP 一致才走正常记录路径
    fn sample(identity: &str, reply: bool, address: &str) -> Announce {
        Announce {
            program: prelude::PROGRAM.to_string(),
            version: "0.1.0".to_string(),
            identity: identity.to_string(),
            port: 1026,
            https_port: 0,
            reply,
            address: address.to_string(),
        }
    }

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 111, 0, 195)), 41234)
    }

    #[test]
    fn test_announce_json_roundtrip() {
        let a = sample("xperia", true, "10.111.0.195");
        let text = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Announce>(&text).unwrap(), a);
    }

    #[tokio::test]
    async fn test_beacon_inserts_peer_and_requests_reply() {
        let table = fresh_table();
        assert!(
            handle_announce(
                &table,
                &sample("xperia", true, "10.111.0.195"),
                addr(),
                "s25u"
            )
            .await
        );
        let peers = table.read().await;
        let p = peers.get("xperia").expect("peer inserted");
        assert_eq!(p.address, "10.111.0.195");
        assert_eq!(p.port, 1026);
    }

    #[tokio::test]
    async fn test_reply_packet_updates_without_re_answer() {
        let table = fresh_table();
        assert!(
            !handle_announce(
                &table,
                &sample("xperia", false, "10.111.0.195"),
                addr(),
                "s25u"
            )
            .await,
            "应答包不得触发再应答"
        );
        assert_eq!(table.read().await.len(), 1, "应答包也应入表");
    }

    #[tokio::test]
    async fn test_self_and_foreign_are_ignored() {
        let table = fresh_table();
        assert!(
            !handle_announce(
                &table,
                &sample("s25u", true, "10.111.0.195"),
                addr(),
                "s25u"
            )
            .await,
            "自身信标（含广播回环）应忽略"
        );

        let mut foreign = sample("other", true, "10.111.0.195");
        foreign.program = "com.other.app".into();
        assert!(!handle_announce(&table, &foreign, addr(), "s25u").await);

        assert!(table.read().await.is_empty());
    }

    #[tokio::test]
    async fn test_identity_is_dedup_key() {
        let table = fresh_table();
        handle_announce(
            &table,
            &sample("xperia", false, "10.111.0.195"),
            addr(),
            "s25u",
        )
        .await;
        let other: SocketAddr = "10.111.0.5:1".parse().unwrap();
        handle_announce(
            &table,
            &sample("xperia", false, "10.111.0.5"),
            other,
            "s25u",
        )
        .await;
        let peers = table.read().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(
            peers.get("xperia").unwrap().address,
            "10.111.0.5",
            "源地址应刷新"
        );
    }

    #[tokio::test]
    async fn test_proxy_copy_rejected() {
        // 路由器 L3 代理副本：自报为发送者真实地址，观测源已被改写 → 整体忽略（不入表、不应答）
        let table = fresh_table();
        let proxy_from: SocketAddr = "10.111.0.5:1".parse().unwrap();
        assert!(
            !handle_announce(
                &table,
                &sample("xperia", true, "10.111.0.9"),
                proxy_from,
                "s25u"
            )
            .await,
            "代理副本不得触发应答"
        );
        assert!(table.read().await.is_empty(), "代理副本不得入表");
    }

    #[tokio::test]
    async fn test_legacy_announce_without_address() {
        // 旧版对端省略自报字段 → 空串回退观测源地址语义，应答语义不变
        let table = fresh_table();
        let legacy = sample("xperia", true, "");
        assert!(
            handle_announce(&table, &legacy, addr(), "s25u").await,
            "旧版信标仍应请求单播应答"
        );
        let peers = table.read().await;
        assert_eq!(
            peers.get("xperia").expect("旧版信标应入表").address,
            "10.111.0.195",
            "自报为空时按观测源地址记录"
        );
    }

    #[tokio::test]
    async fn test_self_report_match_records_true_addr() {
        // 自报与观测源一致（桥接直通副本）→ 照常记录真实地址
        let table = fresh_table();
        let direct: SocketAddr = "10.111.0.9:5".parse().unwrap();
        assert!(
            handle_announce(
                &table,
                &sample("xperia", true, "10.111.0.9"),
                direct,
                "s25u"
            )
            .await
        );
        let peers = table.read().await;
        assert_eq!(
            peers.get("xperia").expect("直通信标应入表").address,
            "10.111.0.9",
            "自报一致时记录观测源地址（即真实地址）"
        );
    }

    #[test]
    fn test_multicast_join_ok() {
        // 只验证组播组加入/退出的系统调用；不发组播包（避免泄漏到局域网）
        let sock = std::net::UdpSocket::bind(("0.0.0.0", 0)).expect("绑定临时端口");
        assert!(
            sock.join_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
                .is_ok(),
            "加入组播组应成功"
        );
        assert!(
            sock.leave_multicast_v4(&MULTICAST_GROUP, &Ipv4Addr::UNSPECIFIED)
                .is_ok(),
            "退出组播组应成功"
        );
    }

    /// 轻量 AppState（仅 my_announce 读 identity；其余字段占位不落盘）。
    fn test_state() -> AppState {
        let dir = prelude::project_dir();
        AppState {
            identity: prelude::Identity { identity: "s25u".to_string() },
            peers: fresh_table(),
            forwards: Arc::new(tokio::sync::Mutex::new(
                crate::port_forwards::Forwards::new_with_path(dir.join("disc_selftest.json")),
            )),
            proxies: None,
            domains: Arc::new(crate::http_proxy::domain::DomainStore::new(
                dir.join("selftest_certs"),
                dir.join("selftest_ssldomain.json"),
                dir.join("selftest_selfsign.sh"),
            )),
            proxy_spawner: None,
            openai: None,
            openai_metrics: Arc::new(crate::openai_proxy::metrics::Metrics::default()),
            openai_loads: crate::openai_proxy::pool::LoadGauge::new(),
        }
    }

    #[test]
    fn my_announce_双口齐报() {
        let a = my_announce(&test_state(), true);
        let base = prelude::base_ports();
        assert_eq!(a.port, base.http, "http 口照常自报");
        assert_eq!(a.https_port, base.https, "https 口须随双监听装配上报");
    }

    #[test]
    fn 旧版信标缺https_port字段反序列化为0() {
        // 旧版载荷无 https_port 键 → serde 缺省 0（对端未上报），其余字段照旧
        let legacy = r#"{"program":"org.oelabs.atlas_network","version":"0.1.0","identity":"x","port":1026,"reply":true,"address":""}"#;
        let a: Announce = serde_json::from_str(legacy).expect("旧版信标须可反序列化");
        assert_eq!(a.https_port, 0);
        assert_eq!(a.port, 1026);
    }
}
