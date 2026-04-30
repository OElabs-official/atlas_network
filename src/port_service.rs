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

pub struct AppState {
    pub managed_tasks: Arc<Mutex<HashMap<u16, (oneshot::Sender<()>, ForwardRule)>>>,
    pub device_map: Arc<RwLock<HashMap<String, data::DeviceInfo>>>,
}

// --- 核心逻辑：静态转发 (Static Proxy) ---

async fn start_proxy_loop(
    port: u16,
    target: String,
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
                let target = target.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(mut remote)) = timeout(Duration::from_secs(3), TcpStream::connect(target)).await {
                        let _ = copy_bidirectional(&mut client, &mut remote).await;
                    }
                });
            }
            _ = &mut shutdown_rx => break,
        }
    }
}

pub async fn add_port_service(port: u16, target: String, state: Arc<AppState>) -> String {
    stop_existing_task(port, &state).await;
    let (tx, rx) = oneshot::channel();
    let (res_tx, res_rx) = oneshot::channel();

    tokio::spawn(start_proxy_loop(port, target.clone(), rx, res_tx));

    match res_rx.await {
        Ok(Ok(())) => {
            state.managed_tasks.lock().await.insert(port, (tx, ForwardRule { port, target: target.clone() }));
            format!("Success: :{} -> {}\n", port, target)
        }
        _ => format!("Error: Failed to bind port {}\n", port),
    }
}

// --- 核心逻辑：动态转发 (Dynamic Proxy) ---

async fn start_dyn_proxy_loop(
    rule: data::DynForwardRule,
    device_map: Arc<RwLock<HashMap<String, data::DeviceInfo>>>,
    mut shutdown_rx: oneshot::Receiver<()>,
    result_tx: oneshot::Sender<Result<(), std::io::Error>>,
) {
    let addr = format!("0.0.0.0:{}", rule.listen_port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => { let _ = result_tx.send(Ok(())); l }
        Err(e) => { let _ = result_tx.send(Err(e)); return; }
    };

    loop {
        tokio::select! {
            Ok((mut client, _)) = listener.accept() => {
                let d_map = device_map.clone();
                let r = rule.clone();
                tokio::spawn(async move {
                    // 1. 快速读取配置并立即释放锁，防止阻塞 API 更新
                    let target = {
                        let map = d_map.read().await;
                        map.get(&r.device_name).and_then(|dev| {
                            dev.services.iter()
                                .find(|s| s.info == r.service_info)
                                .map(|s| format!("{}:{}", dev.ip, s.port))
                        })
                    };

                    // 2. 执行耗时连接操作
                    if let Some(addr) = target {
                        if let Ok(Ok(mut remote)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                            let _ = copy_bidirectional(&mut client, &mut remote).await;
                        }
                    }
                });
            }
            _ = &mut shutdown_rx => break,
        }
    }
}

pub async fn add_dyn_port_service(rule: data::DynForwardRule, state: Arc<AppState>) -> String {
    let port = rule.listen_port;
    stop_existing_task(port, &state).await;
    
    let (tx, rx) = oneshot::channel();
    let (res_tx, res_rx) = oneshot::channel();
    let target_display = format!("Dynamic({})", rule.device_name);

    tokio::spawn(start_dyn_proxy_loop(rule, state.device_map.clone(), rx, res_tx));

    match res_rx.await {
        Ok(Ok(())) => {
            state.managed_tasks.lock().await.insert(port, (tx, ForwardRule { port, target: target_display.clone() }));
            format!("Success: :{} -> {}\n", port, target_display)
        }
        _ => format!("Error: Dyn port {} bind failed\n", port),
    }
}

// --- 辅助功能 ---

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
        format!("Stopped forwarding on port {}\n", port)
    } else {
        format!("Port {} is not active\n", port)
    }
}

pub async fn view_rules(state: Arc<AppState>) -> String {
    let tasks = state.managed_tasks.lock().await;
    let rules: Vec<&ForwardRule> = tasks.values().map(|(_, r)| r).collect();
    serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "[]".to_string())
}

/*
以下是 `port_service.rs` 的核心代码大纲。该大纲涵盖了所有公共（`pub`）导出的成员，以便你在维护 `Atlas-Network` 时快速参考。

### `port_service.rs` 公开接口大纲

| 名称 | 类型 | 核心签名 / 字段 | 功能概括 |
| :--- | :--- | :--- | :--- |
| **`ForwardRule`** | `struct` | `port: u16, target: String` | 描述一个活动中的转发规则（用于 JSON 序列化）。 |
| **`AppState`** | `struct` | `managed_tasks: Mutex, device_map: RwLock` | 全局状态，包含正在运行的任务句柄和设备 IP/服务映射。 |
| **`add_port_service`** | `fn` (async) | `(u16, String, Arc<AppState>) -> String` | **静态转发**：绑定本地端口并直接转发到固定的 `IP:Port`。 |
| **`add_dyn_port_service`** | `fn` (async) | `(DynForwardRule, Arc<AppState>) -> String` | **动态转发**：绑定本地端口，目标地址由设备名和服务描述实时决定。 |
| **`delete_port_service`** | `fn` (async) | `(u16, Arc<AppState>) -> String` | 根据本地端口号停止对应的转发任务并释放资源。 |
| **`view_rules`** | `fn` (async) | `(Arc<AppState>) -> String` | 汇总当前所有活动的转发任务，并返回格式化后的 JSON 字符串。 |

---

### 核心设计逻辑要点

* **原子性绑定**：`add_` 系列函数通过 `oneshot` 握手机制确保只有在端口监听成功后才会返回 `Success` 并记入状态。
* **非阻塞锁 (Lock Sharding)**：在动态转发中，读锁仅在查表的瞬间开启，确保了 API 更新（写锁）不会因为长连接而产生竞争饥饿。
* **超时保护**：所有外部连接均受 3 秒 `timeout` 限制，防止因目标设备离线导致的僵尸线程堆积。

这些接口构成了你管理 API 的底层支撑，使得 `main.rs` 能够通过简单的路由分发来实现复杂的网络编排。
*/