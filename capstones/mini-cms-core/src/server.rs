//! Shared server bootstrap configuration and Axum listener helpers.

use std::future::Future;
use std::net::SocketAddr;
#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;

use axum::Router;
use axum::ServiceExt;
use axum::extract::Request;
use tokio::net::TcpListener;
use tower::limit::ConcurrencyLimit;
use tracing_subscriber::EnvFilter;

/// Environment-driven runtime configuration for the Mini-CMS server binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    bind_addr: String,
    db_path: String,
    media_dir: String,
}

impl ServerConfig {
    /// Reads `CMS_BIND_ADDR`, `CMS_DB_PATH`, and `CMS_MEDIA_DIR` with safe local defaults.
    pub fn from_env() -> Self {
        Self {
            bind_addr: std::env::var("CMS_BIND_ADDR")
                .unwrap_or_else(|_| "127.0.0.1:3000".to_string()),
            db_path: std::env::var("CMS_DB_PATH").unwrap_or_else(|_| ":memory:".to_string()),
            media_dir: std::env::var("CMS_MEDIA_DIR")
                .unwrap_or_else(|_| "./data/media".to_string()),
        }
    }

    pub fn bind_addr(&self) -> &str {
        &self.bind_addr
    }

    pub fn db_path(&self) -> &str {
        &self.db_path
    }

    pub fn media_dir(&self) -> &str {
        &self.media_dir
    }
}

/// Initializes structured tracing using `RUST_LOG` / `EnvFilter`.
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
}

/// Awaits `SIGTERM` on Unix systems (or pends indefinitely on non-Unix platforms).
pub async fn unix_terminate_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await;
    }
}

/// Binds a TCP listener on `bind_addr` and serves `service` with `ConnectInfo<SocketAddr>`
/// and the caller-supplied graceful shutdown future.
pub async fn serve_cms<F>(
    bind_addr: &str,
    service: ConcurrencyLimit<Router>,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = ServiceExt::<Request>::into_make_service_with_connect_info::<SocketAddr>(service);
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!("mini-cms listening on http://{bind_addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

/// Shared end-to-end bootstrap for Mini-CMS server binaries: initializes tracing, loads
/// [`ServerConfig`], builds the application service via `build_service`, and serves with
/// `shutdown`.
pub async fn run_cms_server<BuildFut, BuildFn, ShutdownFut>(
    build_service: BuildFn,
    shutdown: ShutdownFut,
) -> Result<(), Box<dyn std::error::Error>>
where
    BuildFn: FnOnce(ServerConfig) -> BuildFut,
    BuildFut: Future<Output = Result<ConcurrencyLimit<Router>, Box<dyn std::error::Error>>>,
    ShutdownFut: Future<Output = ()> + Send + 'static,
{
    init_tracing();
    let cfg = ServerConfig::from_env();
    let bind_addr = cfg.bind_addr().to_string();
    let service = build_service(cfg).await?;
    serve_cms(&bind_addr, service, shutdown).await
}

/// Shared regression test helper verifying that a `SIGINT` (`ctrl_c`) registration error does
/// not trigger immediate shutdown while `SIGTERM` (`terminate`) still completes gracefully.
#[cfg(any(test, feature = "test-support"))]
pub async fn assert_ctrl_c_error_waits_for_terminate<F, Fut>(shutdown_with: F)
where
    F: FnOnce(std::future::Ready<std::io::Result<()>>, tokio::sync::oneshot::Receiver<()>) -> Fut,
    Fut: Future<Output = ()>,
{
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let mut shutdown = Box::pin(shutdown_with(
        std::future::ready(Err(std::io::Error::other("SIGINT unsupported"))),
        rx,
    ));

    let early = tokio::time::timeout(Duration::from_millis(50), &mut shutdown).await;
    assert!(
        early.is_err(),
        "ctrl_c registration failure must not trigger immediate server shutdown"
    );

    let _ = tx.send(());
    let completed = tokio::time::timeout(Duration::from_millis(200), shutdown).await;
    assert!(
        completed.is_ok(),
        "shutdown must still complete when SIGTERM fires"
    );
}
