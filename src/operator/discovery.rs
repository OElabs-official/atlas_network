//! 局域网探测：UDP 广播信标互认同构 atlas_network 对端。
//!
//! 机制（roadmap §局域网探测）：
//! - 每 [`BEACON_INTERVAL_SECS`] 向 `255.255.255.255:1026`（UDP，与 TCP 服务同号）广播 [`Announce`]；
//! - 收到 `reply=true` 的信标后立即单播回包（`reply=false`），实现零等待互认且不产生回环风暴；
//! - 对端以 payload 中的 `identity` 为主键、UDP 源地址为观测地址写入 [`PeerTable`]；
//! - `GET /devices` 只输出 [`PEER_TIMEOUT_SECS`] 内见过的活跃对端。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

use crate::prelude::{self, AppState};

/// UDP 发现端口（与 HTTP 服务共用端口号，不同协议不冲突）
pub const DISCOVERY_PORT: u16 = prelude::PORT;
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
    /// true = 广播信标（收方可单播应答）；false = 应答包（不得再应答，防风暴）
    pub reply: bool,
}

/// 已发现的邻居（内部记录，含单调时钟）
#[derive(Debug, Clone)]
pub struct Peer {
    pub program: String,
    pub version: String,
    pub identity: String,
    pub address: String,
    pub port: u16,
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
    pub seen_seconds_ago: u64,
}

/// 邻居表：identity -> Peer
pub type PeerTable = Arc<RwLock<HashMap<String, Peer>>>;

/// 本机的自报载荷
pub fn my_announce(state: &AppState, reply: bool) -> Announce {
    Announce {
        program: prelude::PROGRAM.to_string(),
        version: prelude::VERSION.to_string(),
        identity: state.identity.identity.clone(),
        port: prelude::PORT,
        reply,
    }
}

/// 处理一条入站 Announce。
///
/// 校验同构程序、排除自身、写入/刷新邻居表；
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

    table.write().await.insert(
        announce.identity.clone(),
        Peer {
            program: announce.program.clone(),
            version: announce.version.clone(),
            identity: announce.identity.clone(),
            address: from.ip().to_string(),
            port: announce.port,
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
            seen_seconds_ago: now.duration_since(p.last_seen).as_secs(),
        })
        .collect();
    views.sort_by(|a, b| a.identity.cmp(&b.identity));
    views
}

/// 启动信标 + 收包两个后台任务（共享当前 runtime）。
///
/// UDP 绑定失败视为致命启动错误（探测是核心功能而非可选装饰）。
pub async fn spawn_discovery(state: Arc<AppState>) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await?);
    sock.set_broadcast(true)?;

    // 信标循环
    {
        let sock = Arc::clone(&sock);
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(BEACON_INTERVAL_SECS));
            let mut warned = false;
            loop {
                tick.tick().await;
                let Ok(pkt) = serde_json::to_vec(&my_announce(&st, true)) else {
                    continue;
                };
                if let Err(e) = sock
                    .send_to(&pkt, ("255.255.255.255", DISCOVERY_PORT))
                    .await
                    && !warned
                {
                    log::warn!("broadcast beacon failed: {e} (后续失败静默)");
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

    fn sample(identity: &str, reply: bool) -> Announce {
        Announce {
            program: prelude::PROGRAM.to_string(),
            version: "0.1.0".to_string(),
            identity: identity.to_string(),
            port: 1026,
            reply,
        }
    }

    fn addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 111, 0, 195)), 41234)
    }

    #[test]
    fn test_announce_json_roundtrip() {
        let a = sample("xperia", true);
        let text = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Announce>(&text).unwrap(), a);
    }

    #[tokio::test]
    async fn test_beacon_inserts_peer_and_requests_reply() {
        let table = fresh_table();
        assert!(handle_announce(&table, &sample("xperia", true), addr(), "s25u").await);
        let peers = table.read().await;
        let p = peers.get("xperia").expect("peer inserted");
        assert_eq!(p.address, "10.111.0.195");
        assert_eq!(p.port, 1026);
    }

    #[tokio::test]
    async fn test_reply_packet_updates_without_re_answer() {
        let table = fresh_table();
        assert!(
            !handle_announce(&table, &sample("xperia", false), addr(), "s25u").await,
            "应答包不得触发再应答"
        );
        assert_eq!(table.read().await.len(), 1, "应答包也应入表");
    }

    #[tokio::test]
    async fn test_self_and_foreign_are_ignored() {
        let table = fresh_table();
        assert!(
            !handle_announce(&table, &sample("s25u", true), addr(), "s25u").await,
            "自身信标（含广播回环）应忽略"
        );

        let mut foreign = sample("other", true);
        foreign.program = "com.other.app".into();
        assert!(!handle_announce(&table, &foreign, addr(), "s25u").await);

        assert!(table.read().await.is_empty());
    }

    #[tokio::test]
    async fn test_identity_is_dedup_key() {
        let table = fresh_table();
        handle_announce(&table, &sample("xperia", false), addr(), "s25u").await;
        let other: SocketAddr = "10.111.0.5:1".parse().unwrap();
        handle_announce(&table, &sample("xperia", false), other, "s25u").await;
        let peers = table.read().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers.get("xperia").unwrap().address, "10.111.0.5", "源地址应刷新");
    }
}
