use ntex::web;
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;

// 引入我们重写后的模块
mod port_service;

// 路由处理：添加转发规则
// 格式: /add/{port}/{target_ip}/{target_port}
async fn handle_add(
    path: web::types::Path<(u16, String, u16)>,
    state: web::types::State<Arc<port_service::AppState>>,
) -> impl web::Responder {
    let (listen_port, target_ip, target_port) = path.into_inner();
    let target_addr = format!("{}:{}", target_ip, target_port);
    
    let result = port_service::add_port_service(listen_port, target_addr, state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(result)
}

// 路由处理：删除转发规则
async fn handle_delete(
    path: web::types::Path<u16>,
    state: web::types::State<Arc<port_service::AppState>>,
) -> impl web::Responder {
    let port = path.into_inner();
    let result = port_service::delete_port_service(port, state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(result)
}

// 路由处理：查看规则
async fn handle_view(
    state: web::types::State<Arc<port_service::AppState>>,
) -> impl web::Responder {
    let result = port_service::view_rules(state.get_ref().clone()).await;
    web::HttpResponse::Ok().body(result)
}

#[ntex::main]
async fn main() -> std::io::Result<()> {
    // 初始化新的 AppState
    let state = Arc::new(port_service::AppState {
        managed_tasks: Arc::new(Mutex::new(HashMap::new())),
    });

    println!("---------------------------------------");
    println!("Atlas-Network Controller Running");
    println!("Admin Port: 1025");
    println!("---------------------------------------");

    // 启动 Ntex 管理服务
    web::HttpServer::new(move || {
        let state = state.clone();
        async move {
            web::App::new()
                .state(state)
                // 动态增加：/add/8080/192.168.1.100/80
                .route("/add/{port}/{ip}/{t_port}", web::get().to(handle_add))
                // 动态删除：/delete/8080
                .route("/delete/{port}", web::get().to(handle_delete))
                // 查看所有：/list
                .route("/list", web::get().to(handle_view))
        }
    })
    .bind(("0.0.0.0", 1025))?
    .run()
    .await
}