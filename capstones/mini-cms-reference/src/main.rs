#![forbid(unsafe_code)]

//! Runnable server binary for Mini-CMS.
//!
//! Configuration environment variables:
//! - `CMS_BIND_ADDR` (default: `127.0.0.1:3000`)
//! - `CMS_DB_PATH` (default: `:memory:`)
//! - `CMS_MEDIA_DIR` (default: `./data/media`)

use std::net::SocketAddr;
use std::sync::Arc;

use axum::ServiceExt;
use axum::extract::Request;
use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::{CmsAppState, build_service};
use tokio::net::TcpListener;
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
    let app = ServiceExt::<Request>::into_make_service_with_connect_info::<SocketAddr>(
        build_service(state),
    );

    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!("mini-cms listening on http://{bind_addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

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

    shutdown_signal_with(ctrl_c, terminate).await;
}

async fn shutdown_signal_with<F1, F2>(ctrl_c_fut: F1, terminate: F2)
where
    F1: std::future::Future<Output = std::io::Result<()>>,
    F2: std::future::Future<Output = ()>,
{
    let ctrl_c = async {
        if let Err(err) = ctrl_c_fut.await {
            tracing::error!(error = %err, "failed to install SIGINT handler");
            std::future::pending::<()>().await;
        }
    };

    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT, starting graceful shutdown"),
        () = terminate => tracing::info!("received SIGTERM, starting graceful shutdown"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::shutdown_signal_with;

    #[tokio::test]
    async fn ctrl_c_registration_error_stays_alive_until_terminate() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut shutdown = Box::pin(shutdown_signal_with(
            async { Err(std::io::Error::other("SIGINT unsupported")) },
            async move {
                let _ = rx.await;
            },
        ));

        let early = tokio::time::timeout(Duration::from_millis(50), &mut shutdown).await;
        assert!(
            early.is_err(),
            "ctrl_c registration failure must not trigger immediate server shutdown"
        );

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_millis(200), shutdown)
            .await
            .expect("shutdown must still complete when SIGTERM fires");
    }
}
