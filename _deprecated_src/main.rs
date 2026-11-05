use std::{collections::HashMap, io::IsTerminal, sync::Arc};
use ntex_cors::Cors;
use tokio::sync::{Mutex, RwLock, oneshot};

use ntex::web;

mod data;
mod html_fetch;
mod port_service;
mod tools;
mod tui;
mod web_api;

/// Admin server bind address
const ADMIN_BIND: (&str, u16) = ("0.0.0.0", 1025);

/// Build the ntex HTTP server (called inside server thread)
fn build_server(state: Arc<port_service::AppState>) -> ntex::server::Server {
    web::HttpServer::new(move || {
        let st = state.clone();
        async move {
            web::App::new()
                .state(st)
                .middleware(web::middleware::Logger::new("%r | %s | %Dms"))
                .middleware(
                    Cors::new()
                        .allowed_methods(vec!["GET", "POST", "DELETE", "OPTIONS"])
                        .allowed_headers(vec![
                            ntex::http::header::AUTHORIZATION,
                            ntex::http::header::ACCEPT,
                            ntex::http::header::CONTENT_TYPE,
                        ])
                        .max_age(3600)
                        .finish()
                )
                .configure(web_api::config_router)
                .configure(tools::config_router)
                .service(
                    ntex_files::Files::new("/", "./dist")
                        .index_file("index.html")
                        .show_files_listing()
                )
        }
    })
    .bind(ADMIN_BIND)
    .expect("Failed to bind to admin port")
    .disable_signals()
    .run()
}

#[ntex::main]
async fn main() {
    unsafe { std::env::set_var("RUST_LOG", "ntex=info,atlas_network=debug"); }
    env_logger::Builder::from_default_env()
        .format_timestamp(Some(env_logger::fmt::TimestampPrecision::Millis))
        .init();

    // 1. Initialize shared state
    let state = Arc::new(port_service::AppState {
        managed_tasks: Arc::new(Mutex::new(HashMap::new())),
        device_map: Arc::new(RwLock::new(HashMap::new())),
    });

    println!("=======================================");
    println!("   Atlas-Network Controller v2.0");
    println!("   Admin API: http://{}:{}", ADMIN_BIND.0, ADMIN_BIND.1);
    println!("=======================================");

    // 2. Load static forward rules
    if let Ok(conf) = data::ForwardConfig::load_default() {
        println!("🚀 Loading permanent forward rules...");
        for r in conf.forwards.into_iter() {
            if r.mode == data::ForwardMode::Direct {
                let res = port_service::add_port_service(r.listen_port, r.target, state.clone()).await;
                println!("   {}", res.trim());
            }
        }
    }

    // 3. Launch ntex server in its own std::thread (two-thread architecture)
    //    This is CRITICAL: ntex's runtime is single-threaded (current_thread),
    //    so we MUST separate it from the TUI to avoid blocking HTTP workers.
    let server_state = state.clone();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = std::thread::spawn(move || {
        ntex::rt::System::new("ntex-server", ntex::rt::DefaultRuntime).block_on(async {
            let server = build_server(server_state);
            println!("🌐 HTTP server started on {}:{}", ADMIN_BIND.0, ADMIN_BIND.1);

            // Wait until TUI signals shutdown
            if shutdown_rx.await.is_ok() {
                let _ = server.stop(true).await;
                log::info!("Server shutting down gracefully");
            }
        });
    });

    // 4. Run TUI in the main thread (or headless if no TTY)
    if IsTerminal::is_terminal(&std::io::stdout()) {
        log::info!("TTY detected, launching TUI...");
        let _ = tui::run(state.clone()).await;
    } else {
        log::info!("No TTY detected, running in headless mode (Ctrl+C to exit)");
        tokio::signal::ctrl_c().await.ok();
    }

    // 5. Signal server thread to shut down, then wait
    let _ = shutdown_tx.send(());
    let _ = server_handle.join();
    log::info!("Shutdown complete");
}
