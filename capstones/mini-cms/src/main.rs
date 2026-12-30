#![forbid(unsafe_code)]

//! Runnable server binary for Mini-CMS (Stage 5 starter).
//!
//! Server bootstrap configuration and listener wiring come from [`mini_cms_core::server`];
//! complete [`shutdown_signal_with`] here in Stage 5.

use std::sync::Arc;

use mini_cms::db::CmsStore;
use mini_cms::hooks::HookRegistry;
use mini_cms::{CmsAppState, build_service};
use mini_cms_core::server::{ServerConfig, init_tracing, serve_cms, unix_terminate_signal};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();
    let cfg = ServerConfig::from_env();

    let store = if cfg.db_path() == ":memory:" {
        CmsStore::open_in_memory().await?
    } else {
        CmsStore::open_file(cfg.db_path()).await?
    };

    let state = CmsAppState::try_new(Arc::new(store), cfg.media_dir(), HookRegistry::new())?;
    serve_cms(cfg.bind_addr(), build_service(state), shutdown_signal()).await
}

async fn shutdown_signal() {
    shutdown_signal_with(tokio::signal::ctrl_c(), unix_terminate_signal()).await;
}

async fn shutdown_signal_with<F1, F2>(ctrl_c_fut: F1, terminate: F2)
where
    F1: std::future::Future<Output = std::io::Result<()>>,
    F2: std::future::Future<Output = ()>,
{
    let _ = (ctrl_c_fut, terminate);
    todo!("Stage 5: wait for SIGINT or SIGTERM without exiting if SIGINT registration fails")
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
