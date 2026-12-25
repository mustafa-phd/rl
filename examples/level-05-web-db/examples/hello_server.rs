#![forbid(unsafe_code)]

//! مثال قابل للتشغيل لخادم `Axum` كامل على `127.0.0.1:0` (أو منفذ `PORT`)
//! يطبّق `PrefixLayer` ويرسل طلب HTTP حقيقيًا ويطبع الاستجابة ثم يغلق الخادم بنعومة.

use axum::{Router, routing::get};
use level_05_web_db::web::PrefixLayer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceBuilder;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let bind_addr = format!("127.0.0.1:{port}");
    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let router = Router::new().route(
        "/api/v1/hello",
        get(|| async { "Hello from level-05-web-db Axum server!" }),
    );
    let app = Router::new().fallback_service(
        ServiceBuilder::new()
            .layer(PrefixLayer::try_new("/api/v1")?)
            .service(router),
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    println!("Listening on http://{local_addr}");

    let mut stream = TcpStream::connect(local_addr).await?;
    let raw_request =
        format!("GET /hello HTTP/1.1\r\nHost: {local_addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(raw_request.as_bytes()).await?;

    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    println!("--- Real HTTP Response ---\n{response}");

    let _ = shutdown_tx.send(());
    server_task.await?;
    Ok(())
}
