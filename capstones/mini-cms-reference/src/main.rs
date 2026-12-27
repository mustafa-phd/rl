#![forbid(unsafe_code)]

//! Runnable server binary for Mini-CMS.
//!
//! Configuration environment variables:
//! - `CMS_BIND_ADDR` (default: `127.0.0.1:3000`)
//! - `CMS_DB_PATH` (default: `:memory:`)
//! - `CMS_MEDIA_DIR` (default: `./data/media`)

use std::sync::Arc;

use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::{CmsAppState, build_service};
use tokio::net::TcpListener;
use tower::make::Shared;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let bind_addr = std::env::var("CMS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let db_path = std::env::var("CMS_DB_PATH").unwrap_or_else(|_| ":memory:".to_string());
    let media_dir = std::env::var("CMS_MEDIA_DIR").unwrap_or_else(|_| "./data/media".to_string());

    let store = if db_path == ":memory:" {
        CmsStore::open_in_memory().await?
    } else {
        CmsStore::open_file(&db_path).await?
    };

    let state = CmsAppState::try_new(Arc::new(store), media_dir, HookRegistry::new())?;
    let app = Shared::new(build_service(state));

    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!("mini-cms listening on http://{bind_addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install SIGINT handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT, starting graceful shutdown"),
        () = terminate => tracing::info!("received SIGTERM, starting graceful shutdown"),
    }
}
