//! Observability endpoint tests: `/healthz` and `/metrics`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tower::ServiceExt;

use crate::config::{AuthConfig, Config};
use crate::forward::Forwarder;
use crate::http::{self, AppState, MailEvent};
use crate::metrics::Metrics;
use crate::smtp;
use crate::store::Store;
use crate::tests::test_config_with_auth;

fn token_config(dir: &TempDir, token: &str) -> Arc<Config> {
    let mut cfg = (*test_config_with_auth(dir, AuthConfig::default())).clone();
    cfg.internal_auth_token = Some(token.to_string());
    Arc::new(cfg)
}

#[tokio::test]
async fn healthz_reports_healthy_and_smtp_down() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config_with_auth(&dir, AuthConfig::default());
    let store = Store::open(cfg.clone()).unwrap();
    store.health_check().unwrap();

    let alive = Arc::new(AtomicBool::new(true));
    let app = http::router(AppState::new(
        cfg.clone(),
        store.clone(),
        Forwarder::new(cfg.clone()),
        broadcast::channel::<MailEvent>(16).0,
        alive.clone(),
    ));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"ok");

    alive.store(false, Ordering::Relaxed);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"smtp down");
}

#[tokio::test]
async fn metrics_requires_auth_and_reflects_smtp_and_storage() {
    let dir = TempDir::new().unwrap();
    let cfg = token_config(&dir, "metrics-secret");
    let store = Store::open(cfg.clone()).unwrap();
    let metrics = Metrics::new();
    let forwarder = Forwarder::with_metrics(cfg.clone(), metrics.clone());
    let (events_tx, _) = broadcast::channel::<MailEvent>(32);
    let smtp_alive = Arc::new(AtomicBool::new(true));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg = cfg.clone();
    let srv_store = store.clone();
    let srv_fwd = forwarder.clone();
    let srv_metrics = metrics.clone();
    let srv_events = events_tx.clone();
    tokio::spawn(async move {
        let _ = smtp::serve_with_metrics(
            listener,
            srv_cfg,
            srv_store,
            Arc::new(std::sync::RwLock::new(None)),
            srv_events,
            srv_fwd,
            srv_metrics,
        )
        .await;
    });

    // Deliver one real message through SMTP.
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    reader
        .get_mut()
        .write_all(b"EHLO sender.example\r\n")
        .await
        .unwrap();
    loop {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        if line.starts_with("250 ") {
            break;
        }
    }
    reader
        .get_mut()
        .write_all(b"MAIL FROM:<bot@sender.example>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    reader
        .get_mut()
        .write_all(b"RCPT TO:<metrics@example.org>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    reader.get_mut().write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));
    reader
        .get_mut()
        .write_all(
            b"From: Bot <bot@sender.example>\r\nTo: metrics@example.org\r\nSubject: Metrics\r\n\r\nhello metrics\r\n.\r\n",
        )
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "), "unexpected reply: {line}");

    let app = http::router(AppState::with_metrics(
        cfg.clone(),
        store.clone(),
        forwarder,
        events_tx,
        smtp_alive,
        metrics.clone(),
    ));

    // Missing and invalid credentials are rejected.
    for request in [
        Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/metrics")
            .header("x-internal-auth", "wrong")
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("x-internal-auth", "metrics-secret")
                .header("x-auth-user", "111111")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );

    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();

    assert!(text.contains("email_proxy_smtp_up 1\n"), "{text}");
    assert!(
        text.contains("email_proxy_smtp_messages_ingested_total 1\n"),
        "{text}"
    );
    assert!(
        text.contains("email_proxy_storage_messages_total 1\n"),
        "{text}"
    );
    assert!(text.contains("email_proxy_storage_bytes_total "), "{text}");
    assert!(
        text.contains("# TYPE email_proxy_smtp_up gauge\n"),
        "{text}"
    );

    // Every non-comment exposition line is a valid, prefixed sample.
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        assert!(
            line.starts_with("email_proxy_") && line.contains(' '),
            "invalid Prometheus sample line: {line}"
        );
    }
}
