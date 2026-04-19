use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio::io::copy_bidirectional;

/// 转发规则元数据
#[derive(Clone)]
pub struct ForwardRule {
    pub port: u16,
    pub target: String,
}

/// 全局状态：管理转发任务的取消信号
pub struct AppState {
    // Key: 监听端口, Value: (取消信号发送端, 规则信息)
    pub managed_tasks: Arc<Mutex<HashMap<u16, (oneshot::Sender<()>, ForwardRule)>>>,
}

/// 核心逻辑：直接使用 Tokio 原生双向拷贝
async fn start_proxy_loop(listen_port: u16, target: String, mut shutdown_rx: oneshot::Receiver<()>) {
    let addr = format!("0.0.0.0:{}", listen_port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Failed to bind {}: {}", addr, e);
            return; 
        }
    };

    println!("Proxy loop started: :{} -> {}", listen_port, target);

    loop {
        tokio::select! {
            // 监听新连接
            accept_res = listener.accept() => {
                if let Ok((mut client_stream, _)) = accept_res {
                    let target_addr = target.clone();
                    tokio::spawn(async move {
                        if let Ok(mut target_stream) = TcpStream::connect(target_addr).await {
                            // 直接流式转发，零拷贝级性能
                            let _ = copy_bidirectional(&mut client_stream, &mut target_stream).await;
                        }
                    });
                }
            }
            // 监听停止信号
            _ = &mut shutdown_rx => {
                println!("Stopping proxy loop on port {}", listen_port);
                break;
            }
        }
    }
}

/// 1. 增加/覆盖转发规则
pub async fn add_port_service(
    port: u16,
    target: String,
    state: Arc<AppState>,
) -> String {
    let mut tasks = state.managed_tasks.lock().await;

    // 覆盖逻辑：如果端口已存在，发送信号结束旧任务
    if let Some((cancel_tx, _)) = tasks.remove(&port) {
        let _ = cancel_tx.send(());
    }

    // 创建取消信号通道
    let (tx, rx) = oneshot::channel();
    let rule = ForwardRule { port, target: target.clone() };

    // 启动原生 Tokio 任务
    tokio::spawn(start_proxy_loop(port, target.clone(), rx));

    tasks.insert(port, (tx, rule));
    format!("Success: Forwarding :{} -> {}\n", port, target)
}

/// 2. 删除转发规则
pub async fn delete_port_service(port: u16, state: Arc<AppState>) -> String {
    let mut tasks = state.managed_tasks.lock().await;
    if let Some((cancel_tx, _)) = tasks.remove(&port) {
        // 发送信号，start_proxy_loop 里的 tokio::select! 会接收到并 break
        let _ = cancel_tx.send(());
        format!("Stopped forwarding on port {}\n", port)
    } else {
        format!("Port {} is not active\n", port)
    }
}

/// 3. 查看所有规则
pub async fn view_rules(state: Arc<AppState>) -> String {
    let tasks = state.managed_tasks.lock().await;
    if tasks.is_empty() {
        return "No active rules.\n".to_string();
    }

    let mut list = String::from("Active Atlas-Network Rules:\n");
    for (port, (_, rule)) in tasks.iter() {
        list.push_str(&format!("  [:] {} -> {}\n", port, rule.target));
    }
    list
}