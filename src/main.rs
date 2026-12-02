mod config;
mod config_file;
mod forward;
mod http;
mod mime;
mod smtp;
mod store;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::broadcast;
use tracing_subscriber::EnvFilter;

use crate::config::{AuthMode, Config};
use crate::forward::Forwarder;
use crate::http::{AppState, MailEvent};
use crate::smtp::{SharedTls, load_tls_acceptor};
use crate::store::Store;

#[tokio::main(flavor = "current_thread")]
async fn main() {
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
            // Re-read only to see whether the file itself holds a secret: the
            // permission advice is about this file, not about values that an
            // environment override supplied or replaced.
            if let Ok(file) = config_file::load(path)
                && let Some(warning) = config_file::secret_permissions_warning(path, &file)
            {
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
    let forwarder = Forwarder::new(config.clone());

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
                            *tls_ref.write().unwrap() = Some(acceptor);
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
        starttls = tls.read().unwrap().is_some(),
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

    let smtp_alive_task = smtp_alive.clone();
    let smtp_task = tokio::spawn({
        let cfg = config.clone();
        let st = store.clone();
        let tls_ref = tls.clone();
        let ev = events_tx.clone();
        let fwd = forwarder.clone();
        async move {
            let res = smtp::serve(smtp_listener, cfg, st, tls_ref, ev, fwd).await;
            smtp_alive_task.store(false, Ordering::Relaxed);
            res
        }
    });

    let app = http::router(AppState::new(
        config.clone(),
        store,
        forwarder,
        events_tx,
        smtp_alive,
    ));

    let http_server = axum::serve(http_listener, app).with_graceful_shutdown(shutdown_signal());

    tokio::select! {
        res = http_server => {
            if let Err(e) = res {
                tracing::error!(error = %e, "HTTP server exited with error");
            }
        }
        res = smtp_task => {
            tracing::error!(result = ?res, "SMTP server task exited unexpectedly");
        }
    }

    tracing::info!("Shutdown complete");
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
