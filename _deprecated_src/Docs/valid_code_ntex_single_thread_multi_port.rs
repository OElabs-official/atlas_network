use ntex::web;
use ntex::server::Server;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

struct AppState {
    managed_ports: Arc<Mutex<HashMap<u16, Server>>>,
}

// 增加端口逻辑
async fn add_port_service(
    path: web::types::Path<u16>,
    data: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let port = path.into_inner();
    let mut ports = data.managed_ports.lock().await;

    if ports.contains_key(&port) {
        return web::HttpResponse::BadRequest().body(format!("Port {} exists\n", port));
    }

    // 重点：使用 async 闭包，解决 "is not a future" 问题
    let srv_builder = web::HttpServer::new(|| async {
        web::App::new().route("/", web::get().to(|| async { 
            web::HttpResponse::Ok().body("helloworld\n") 
        }))
    });

    match srv_builder.bind(("0.0.0.0", port)) {
        Ok(srv) => {
            let srv_handle = srv.run();
            ports.insert(port, srv_handle);
            web::HttpResponse::Ok().body(format!("Started port {}\n", port))
        }
        Err(e) => web::HttpResponse::InternalServerError().body(format!("Bind error: {}\n", e)),
    }
}

// 删除端口逻辑
async fn delete_port_service(
    path: web::types::Path<u16>,
    data: web::types::State<Arc<AppState>>,
) -> impl web::Responder {
    let port = path.into_inner();
    let mut ports = data.managed_ports.lock().await;

    if let Some(srv_handle) = ports.remove(&port) {
        srv_handle.stop(true).await;
        web::HttpResponse::Ok().body(format!("Stopped port {}\n", port))
    } else {
        web::HttpResponse::NotFound().body(format!("Port {} not found\n", port))
    }
}

#[ntex::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(AppState {
        managed_ports: Arc::new(Mutex::new(HashMap::new())),
    });
    
    println!("Atlas-Network Controller (Thread 1) on port 1025");

    // 重点：主服务的闭包也使用 async
    web::HttpServer::new(move || {
        let state = state.clone();
        async move {
            web::App::new()
                .state(state)
                .route("/add/{port}", web::get().to(add_port_service))
                .route("/delete/{port}", web::get().to(delete_port_service))
        }
    })
    .bind(("0.0.0.0", 1025))?
    .run()
    .await
}