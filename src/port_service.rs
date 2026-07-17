use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::{oneshot, Mutex, RwLock},
    time::timeout,
};
use serde::Serialize;
use crate::data;

// --- 数据结构 ---

#[derive(Clone, Serialize)]
pub struct ForwardRule {
    pub port: u16,
    pub target: String,
}

/// 运行时的全景视图快照 (专注于网络拓扑)
#[derive(Serialize)]
pub struct RulesSnapshot {
    pub active_forwards: Vec<ForwardRule>,
    pub hijacking_cache: Vec<data::DynForwardRule>,
}

pub struct AppState {
    /// 运行中的任务句柄 (监听端口 -> (取消信号, 规则描述))
    pub managed_tasks: Arc<Mutex<HashMap<u16, (oneshot::Sender<()>, ForwardRule)>>>,
    /// 域名劫持映射表 (虚拟域名 -> 实时物理 IP)
    pub device_map: Arc<RwLock<HashMap<String, String>>>, 
}

// --- 核心逻辑：透明劫持转发循环 ---

async fn start_proxy_loop(
    port: u16,
    target: String,
    state: Arc<AppState>,
    mut shutdown_rx: oneshot::Receiver<()>,
    result_tx: oneshot::Sender<Result<(), std::io::Error>>,
) {
    let addr = format!("0.0.0.0:{}", port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => { let _ = result_tx.send(Ok(())); l }
        Err(e) => { let _ = result_tx.send(Err(e)); return; }
    };

    loop {
        tokio::select! {
            Ok((mut client, _)) = listener.accept() => {
                let target_str = target.clone();
                let d_map = state.device_map.clone();
                
                tokio::spawn(async move {
                    // 透明劫持解析逻辑：只在建立连接时进行转换
                    let final_target = if !target_str.contains(':') {
                        target_str.clone()
                    } else {
                        let parts: Vec<&str> = target_str.split(':').collect();
                        let host = parts[0];
                        let port_part = parts[1];

                        let map = d_map.read().await;
                        // 如果在劫持表中找到对应域名的最新 IP，则动态替换
                        if let Some(ip) = map.get(host) {
                            format!("{}:{}", ip, port_part)
                        } else {
                            target_str.clone()
                        }
                    };

                    // 执行带超时的 TCP 转发
                    if let Ok(Ok(mut remote)) = timeout(Duration::from_secs(3), TcpStream::connect(final_target)).await {
                        let _ = copy_bidirectional(&mut client, &mut remote).await;
                    }
                });
            }
            _ = &mut shutdown_rx => break,
        }
    }
}

// --- 公共 API ---

/// 添加转发服务：统一处理静态 IP 和 动态域名
pub async fn add_port_service(port: u16, target: String, state: Arc<AppState>) -> String {
    stop_existing_task(port, &state).await;
    
    let (tx, rx) = oneshot::channel();
    let (res_tx, res_rx) = oneshot::channel();

    tokio::spawn(start_proxy_loop(port, target.clone(), state.clone(), rx, res_tx));

    match res_rx.await {
        Ok(Ok(())) => {
            state.managed_tasks.lock().await.insert(port, (tx, ForwardRule { port, target: target.clone() }));
            format!("Success: Port :{} is forwarding to {}\n", port, target)
        }
        _ => format!("Error: Port {} is already in use or bind failed\n", port),
    }
}

async fn stop_existing_task(port: u16, state: &Arc<AppState>) {
    let mut tasks = state.managed_tasks.lock().await;
    if let Some((cancel_tx, _)) = tasks.remove(&port) {
        let _ = cancel_tx.send(());
    }
}

pub async fn delete_port_service(port: u16, state: Arc<AppState>) -> String {
    let mut tasks = state.managed_tasks.lock().await;
    if let Some((tx, _)) = tasks.remove(&port) {
        let _ = tx.send(());
        format!("Forwarding on port {} stopped\n", port)
    } else {
        format!("Port {} is not active\n", port)
    }
}

/// 获取当前所有转发规则及劫持缓存（不包含 SystemInfo 服务详情）
pub async fn view_rules(state: Arc<AppState>) -> String {
    let tasks = state.managed_tasks.lock().await;
    let active_forwards: Vec<ForwardRule> = tasks.values().map(|(_, r)| r.clone()).collect();

    let map = state.device_map.read().await;
    let hijacking_cache: Vec<data::DynForwardRule> = map.iter()
        .map(|(k, v)| data::DynForwardRule {
            target_domain: k.clone(),
            cached_ip: Some(v.clone()),
        })
        .collect();

    let snapshot = RulesSnapshot {
        active_forwards,
        hijacking_cache,
    };

    serde_json::to_string_pretty(&snapshot).unwrap_or_else(|_| "{}".to_string())
}

/// 配置或更新域名劫持映射 (手动或通过上报调用)
pub async fn set_dyn_forward_rule(rule: data::DynForwardRule, state: Arc<AppState>) -> String {
    let domain = rule.target_domain.clone();
    let ip = match rule.cached_ip {
        Some(ref ip_str) => ip_str.clone(),
        None => return "Error: cached_ip missing\n".to_string(),
    };

    let mut map = state.device_map.write().await;
    map.insert(domain.clone(), ip.clone());

    format!("Hijack Update: {} -> {}\n", domain, ip)
}

/*
### `port_service.rs` 核心设计说明

1. **Lazy Binding (延迟绑定)**：
   `target` 依然保持字符串形式（如 "node-b.atlas:80"）。只有当真实的 TCP 连接请求进来时，程序才会去 `device_map` 里寻找 `node-b.atlas` 对应的 IP。这意味着你可以在不重启转发任务的情况下，动态更新域名的指向。

2. **单一数据源**：
   移除了 `SystemInfo` 的展示。现在 `device_map` 变成了一个极其纯粹的 DNS 劫持表（String -> String）。

3. **并发安全**：
   使用 `RwLock` 处理域名映射表，允许多个连接并发读取解析结果，而只在 IP 变更时进行写锁定。
*/