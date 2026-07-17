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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn make_state() -> Arc<AppState> {
        Arc::new(AppState {
            managed_tasks: Arc::new(Mutex::new(HashMap::new())),
            device_map: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    #[tokio::test]
    async fn test_add_and_view_rule() {
        let state = make_state();

        let result = add_port_service(19_999, "127.0.0.1:12345".to_string(), state.clone()).await;
        assert!(result.contains("Success"), "Add should succeed: {result}");

        let snapshot = view_rules(state.clone()).await;
        assert!(snapshot.contains("19999"), "view_rules should contain port: {snapshot}");
        assert!(snapshot.contains("active_forwards"), "view_rules should have active_forwards key: {snapshot}");
    }

    #[tokio::test]
    async fn test_delete_nonexistent_port() {
        let state = make_state();

        let result = delete_port_service(19_998, state.clone()).await;
        assert!(result.contains("not active"), "Delete nonexistent should say not active: {result}");
    }

    #[tokio::test]
    async fn test_add_delete_roundtrip() {
        let state = make_state();

        let r1 = add_port_service(19_997, "127.0.0.1:11111".to_string(), state.clone()).await;
        assert!(r1.contains("Success"), "First add should succeed: {r1}");

        let r2 = delete_port_service(19_997, state.clone()).await;
        assert!(r2.contains("stopped"), "Delete should stop: {r2}");

        tokio::time::sleep(Duration::from_millis(200)).await;
        let snapshot = view_rules(state.clone()).await;
        assert!(!snapshot.contains("19997"), "Port should be gone after delete: {snapshot}");
    }

    #[tokio::test]
    async fn test_view_rules_json_format() {
        let state = make_state();

        let snapshot = view_rules(state.clone()).await;
        assert!(snapshot.contains("active_forwards"), "Must have active_forwards: {snapshot}");
        assert!(snapshot.contains("hijacking_cache"), "Must have hijacking_cache: {snapshot}");

        let rules: serde_json::Value = serde_json::from_str(&snapshot).expect("valid JSON");
        assert!(rules.get("active_forwards").is_some());
        assert!(rules.get("hijacking_cache").is_some());
    }

    #[tokio::test]
    async fn test_set_dyn_forward_rule() {
        let state = make_state();

        let rule = data::DynForwardRule {
            target_domain: "test.atlas".to_string(),
            cached_ip: Some("192.168.1.1".to_string()),
        };
        let result = set_dyn_forward_rule(rule, state.clone()).await;
        assert!(result.contains("Hijack Update"), "Should update: {result}");

        let map = state.device_map.read().await;
        assert_eq!(map.get("test.atlas"), Some(&"192.168.1.1".to_string()));
    }
}