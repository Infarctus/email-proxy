mod config;
mod config_file;
mod forward;
mod http;
mod metrics;
mod mime;
mod smtp;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_http_config;
#[cfg(test)]
mod tests_observability;
#[cfg(test)]
mod tests_security_review;

use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{broadcast, watch};
use tracing_subscriber::EnvFilter;

use crate::config::{AuthMode, Config};
use crate::forward::Forwarder;
use crate::http::{AppState, MailEvent};
use crate::metrics::Metrics;
use crate::smtp::{SharedTls, load_tls_acceptor};
use crate::store::Store;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        std::process::exit(run_healthcheck());
    }

    let _ = rustls::crypto::ring::default_provider().install_default();

    // Configuration is resolved before the logger starts so that `server.log`
    // in the config file can stand in for `RUST_LOG`.
    let config = match Config::load_from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("configuration error: {error}");
            std::process::exit(1);
        }
    };

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| {
            EnvFilter::try_new(&config.log_level).map_err(|error| {
                eprintln!(
                    "configuration warning: invalid log filter '{}': {error}; using 'info'",
                    config.log_level
                );
                error
            })
        })
        .unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    match &config.config_file {
        Some(path) => {
            tracing::info!(path = %path.display(), "Loaded configuration file");
            if let Some(warning) = &config.config_permissions_warning {
                tracing::warn!("{warning}");
            }
        }
        None => tracing::debug!(
            "No configuration file found; using environment variables and built-in defaults"
        ),
    }

    let config = Arc::new(config);
    match config.auth.mode {
        AuthMode::None if config.internal_auth_token.is_some() => tracing::warn!(
            user_id = %config.auth.anonymous_user_id,
            bind = %config.http_bind,
            header = %config.auth.internal_header,
            "AUTH_MODE=none: HTTP requests share one identity (guarded by INTERNAL_AUTH_TOKEN)"
        ),
        AuthMode::None => tracing::warn!(
            user_id = %config.auth.anonymous_user_id,
            bind = %config.http_bind,
            "AUTH_MODE=none: HTTP endpoints are NOT authenticated; every request shares one identity. Only safe on a trusted network"
        ),
        AuthMode::Header if config.internal_auth_token.is_none() => tracing::warn!(
            "INTERNAL_AUTH_TOKEN is not set; HTTP server trusts {} headers without a shared gateway secret",
            config.auth.user_header
        ),
        AuthMode::Header => {}
    }
    let store = Store::open(config.clone()).expect("failed to initialize inbox store");
    let metrics = Metrics::new();
    let forwarder = Forwarder::with_metrics(config.clone(), metrics.clone());

    let tls: SharedTls = Arc::new(RwLock::new(load_configured_tls(&config)));

    // SIGHUP handler to reload Let's Encrypt wildcard TLS certificate without downtime
    {
        let cfg = config.clone();
        let tls_ref = tls.clone();
        tokio::spawn(async move {
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            while hup.recv().await.is_some() {
                if let (Some(cert), Some(key)) =
                    (cfg.tls_cert_path.clone(), cfg.tls_key_path.clone())
                {
                    let res =
                        tokio::task::spawn_blocking(move || load_tls_acceptor(&cert, &key)).await;
                    match res {
                        Ok(Ok(acceptor)) => {
                            *tls_ref.write().unwrap_or_else(|e| e.into_inner()) = Some(acceptor);
                            tracing::info!("Reloaded SMTP STARTTLS certificate on SIGHUP");
                        }
                        Ok(Err(e)) => {
                            tracing::error!(error = %e, "Failed to reload SMTP TLS certificate; keeping previous");
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "TLS reload worker failed");
                        }
                    }
                }
            }
        });
    }

    // Periodic janitor loop every 60 seconds (offloaded to blocking worker; disk orphan scan every 15m)
    {
        let sweeper_store = store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut tick_count: u64 = 0;
            loop {
                ticker.tick().await;
                tick_count = tick_count.wrapping_add(1);
                let sweep_orphans = tick_count.is_multiple_of(15);
                let now = Store::now_secs();
                let st = sweeper_store.clone();
                match tokio::task::spawn_blocking(move || st.sweep(now, 120, sweep_orphans)).await {
                    Ok(Ok(stats)) => {
                        if stats.expired_locks > 0
                            || stats.expired_messages > 0
                            || stats.idle_addresses > 0
                            || stats.expired_tombstones > 0
                            || stats.orphan_blobs > 0
                        {
                            tracing::info!(
                                expired_locks = stats.expired_locks,
                                expired_messages = stats.expired_messages,
                                idle_addresses = stats.idle_addresses,
                                expired_tombstones = stats.expired_tombstones,
                                unlinked_blobs = stats.unlinked_blobs,
                                orphan_blobs = stats.orphan_blobs,
                                "Sweep completed"
                            );
                        }
                    }
                    Ok(Err(e)) => tracing::error!(error = %e, "Janitor sweep failed"),
                    Err(e) => tracing::error!(error = %e, "Janitor worker failed"),
                }
            }
        });
    }

    let smtp_listener = TcpListener::bind(&config.smtp_bind)
        .await
        .unwrap_or_else(|e| panic!("failed to bind SMTP on {}: {e}", config.smtp_bind));
    tracing::info!(
        bind = %config.smtp_bind,
        domain = %config.mail_domain,
        hostname = %config.smtp_hostname,
        starttls = tls.read().unwrap_or_else(|e| e.into_inner()).is_some(),
        email_forwarding = config.enable_email_forwarding,
        discord_forwarding = config.enable_discord_forwarding,
        relay = forwarder.is_relay_configured(),
        "SMTP server listening"
    );

    let http_listener = TcpListener::bind(&config.http_bind)
        .await
        .unwrap_or_else(|e| panic!("failed to bind HTTP on {}: {e}", config.http_bind));
    tracing::info!(bind = %config.http_bind, "HTTP server listening");

    let (events_tx, _) = broadcast::channel::<MailEvent>(128);
    let smtp_alive = Arc::new(AtomicBool::new(true));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let smtp_alive_task = smtp_alive.clone();
    let smtp_shutdown_rx = shutdown_rx.clone();
    let smtp_task = tokio::spawn({
        let cfg = config.clone();
        let st = store.clone();
        let tls_ref = tls.clone();
        let ev = events_tx.clone();
        let fwd = forwarder.clone();
        let m = metrics.clone();
        async move {
            let res = smtp::serve_with_shutdown(
                smtp_listener,
                cfg,
                st,
                tls_ref,
                ev,
                fwd,
                m,
                smtp_shutdown_rx,
            )
            .await;
            smtp_alive_task.store(false, Ordering::Relaxed);
            res
        }
    });

    let app = http::router(AppState::with_metrics(
        config.clone(),
        store,
        forwarder,
        events_tx,
        smtp_alive,
        metrics,
    ));

    let mut http_shutdown_rx = shutdown_rx.clone();
    let http_server = axum::serve(http_listener, app).with_graceful_shutdown(async move {
        let _ = http_shutdown_rx.wait_for(|v| *v).await;
    });
    let mut http_task = tokio::spawn(async move { http_server.await });

    tokio::pin!(smtp_task);
    tokio::select! {
        _ = shutdown_signal() => {
            tracing::info!("Shutdown signal received; draining HTTP and SMTP servers");
            let _ = shutdown_tx.send(true);
            let (http_res, smtp_res) = tokio::join!(&mut http_task, &mut smtp_task);
            if let Ok(Err(e)) = http_res {
                tracing::error!(error = %e, "HTTP server exited with error during shutdown");
            }
            if let Ok(Err(e)) = smtp_res {
                tracing::error!(error = %e, "SMTP server exited with error during shutdown");
            }
        }
        res = &mut http_task => {
            let _ = shutdown_tx.send(true);
            match res {
                Ok(Err(e)) => tracing::error!(error = %e, "HTTP server exited with error"),
                Err(e) => tracing::error!(error = %e, "HTTP server task failed"),
                Ok(Ok(())) => {}
            }
            let _ = smtp_task.await;
        }
        res = &mut smtp_task => {
            tracing::error!(result = ?res, "SMTP server task exited unexpectedly");
            let _ = shutdown_tx.send(true);
            let _ = http_task.await;
        }
    }

    tracing::info!("Shutdown complete");
}

/// Built-in zero-dependency health probe for container `HEALTHCHECK` (`email-proxy --healthcheck`).
fn run_healthcheck() -> i32 {
    let config = match Config::load_from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("healthcheck config error: {e}");
            return 1;
        }
    };
    let target = healthcheck_target(&config.http_bind);
    let timeout = Duration::from_secs(3);
    let mut stream = match StdTcpStream::connect(&target) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("healthcheck connect to {target} failed: {e}");
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if let Err(e) =
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    {
        eprintln!("healthcheck write failed: {e}");
        return 1;
    }
    let mut buf = [0u8; 256];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("healthcheck read failed: {e}");
            return 1;
        }
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        eprintln!(
            "healthcheck unhealthy: {}",
            head.lines().next().unwrap_or("(empty response)")
        );
        1
    }
}

fn healthcheck_target(http_bind: &str) -> String {
    if let Some(port) = http_bind.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = http_bind.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        http_bind.to_string()
    }
}

fn load_configured_tls(config: &Config) -> Option<tokio_rustls::TlsAcceptor> {
    let (Some(cert), Some(key)) = (&config.tls_cert_path, &config.tls_key_path) else {
        tracing::warn!("TLS_CERT_PATH / TLS_KEY_PATH not set; STARTTLS disabled");
        return None;
    };
    match load_tls_acceptor(cert, key) {
        Ok(acc) => {
            tracing::info!(cert = %cert.display(), "Loaded SMTP STARTTLS certificate");
            Some(acc)
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to load SMTP TLS certificate; STARTTLS disabled");
            None
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let term = async {
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
}
