use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::ServiceExt as AxumServiceExt;
use mini_cms::build_service;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

use super::*;

async fn get_status_over_tcp(
    server_addr: SocketAddr,
    client_ip: Ipv4Addr,
    path: &str,
    spoofed_xff: Option<&str>,
) -> u16 {
    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(SocketAddr::new(IpAddr::V4(client_ip), 0))
        .unwrap();
    let mut stream = socket.connect(server_addr).await.unwrap();
    let xff = spoofed_xff.map_or_else(String::new, |v| format!("X-Forwarded-For: {v}\r\n"));
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {server_addr}\r\n{xff}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let line = std::str::from_utf8(response.split(|&b| b == b'\n').next().unwrap()).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn tcp_connect_info_isolates_public_media_rate_limits_across_client_ips() {
    let dir = tempdir().unwrap();
    let store = Arc::new(CmsStore::open_in_memory().await.unwrap());
    let hash = hash_password(TEST_PW).unwrap();
    store
        .insert_user("alice", &hash, Role::Author.as_str())
        .await
        .unwrap();

    let limiter = Arc::new(RateLimiter::try_new(2, 60, 32).unwrap());
    let state = CmsAppState::try_new(store, dir.path(), HookRegistry::new())
        .unwrap()
        .with_rate_limiter(limiter);
    let router = build_router(state.clone());
    let (cookie, login_resp) = login(&router, "alice", TEST_PW).await;

    let upload = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/api/v1/media")
                .header(COOKIE, &cookie)
                .header(CSRF_HEADER_NAME, &login_resp.csrf_token)
                .header("x-filename", "iso.png")
                .header(CONTENT_TYPE, "image/png")
                .body(Body::from(minimal_png()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload.status(), StatusCode::CREATED);
    let media: Value = serde_json::from_str(&read_body_string(upload.into_body()).await).unwrap();
    let media_path = format!("/media/{}", media["id"].as_str().unwrap());

    let app = AxumServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<
        SocketAddr,
    >(build_service(state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    let (ip_a, ip_b) = (Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2));
    assert_eq!(
        get_status_over_tcp(addr, ip_a, &media_path, None).await,
        200
    );
    assert_eq!(
        get_status_over_tcp(addr, ip_a, &media_path, None).await,
        200
    );
    assert_eq!(
        get_status_over_tcp(addr, ip_a, &media_path, Some("203.0.113.77")).await,
        429
    );
    assert_eq!(
        get_status_over_tcp(addr, ip_b, &media_path, None).await,
        200
    );
    assert_eq!(
        get_status_over_tcp(addr, ip_b, &media_path, None).await,
        200
    );
    assert_eq!(
        get_status_over_tcp(addr, ip_b, &media_path, None).await,
        429
    );

    let _ = shutdown_tx.send(());
    server.await.unwrap();
}
