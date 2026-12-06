use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lettre::message::header::{ContentType, Header, HeaderName, HeaderValue};
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::redirect::Policy;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::config::{Config, SmtpRelayConfig};
use crate::metrics::Metrics;
use crate::mime::{self, ForwardParts};
use crate::store::{QuotaGuard, Store};

const MAX_FORWARDS_PER_USER_PER_MIN: usize = 20;
const MAX_CONCURRENT_VERIFY_EMAILS: usize = 16;
const SINGLE_FORWARD_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
struct XEmailProxyForwarded;

impl Header for XEmailProxyForwarded {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("X-Email-Proxy-Forwarded")
    }
    fn parse(_s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self)
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), "1".to_string())
    }
}

#[derive(Clone)]
struct XOriginalTo(String);

impl Header for XOriginalTo {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("X-Original-To")
    }
    fn parse(s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self(s.to_string()))
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.0.clone())
    }
}

#[derive(Clone)]
struct XOriginalFrom(String);

impl Header for XOriginalFrom {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("X-Original-From")
    }
    fn parse(s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self(s.to_string()))
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.0.clone())
    }
}

#[derive(Clone)]
struct AutoSubmitted(&'static str);

impl Header for AutoSubmitted {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("Auto-Submitted")
    }
    fn parse(_s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self("auto-forwarded"))
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.0.to_string())
    }
}

#[derive(Clone)]
struct RawContentDisposition(String);

impl RawContentDisposition {
    fn attachment(filename: &str) -> Self {
        let safe_name = mime::sanitize_filename(filename);
        let mut ascii_fallback: String = safe_name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if ascii_fallback.trim().is_empty()
            || ascii_fallback.bytes().all(|b| b == b'_' || b == b' ')
        {
            ascii_fallback = "attachment.bin".to_string();
        }
        let encoded = utf8_percent_encode(&safe_name, NON_ALPHANUMERIC);
        Self(format!(
            "attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"
        ))
    }
}

impl Header for RawContentDisposition {
    fn name() -> HeaderName {
        HeaderName::new_from_ascii_str("Content-Disposition")
    }
    fn parse(s: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self(s.to_string()))
    }
    fn display(&self) -> HeaderValue {
        HeaderValue::new(Self::name(), self.0.clone())
    }
}

#[derive(Debug, Clone)]
pub struct ForwardOutcome {
    pub all_succeeded: bool,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct Forwarder {
    config: Arc<Config>,
    http_client: reqwest::Client,
    smtp_transport: Option<(AsyncSmtpTransport<Tokio1Executor>, String)>,
    /// Byte-budgeted semaphore: 1 permit = 1 KiB of in-flight forwarding payload
    byte_budget: Arc<Semaphore>,
    /// Bounds queued background forwards: each queued task pins one full
    /// message (up to MAX_FORWARD_BYTES), so the queue is sized to never pin
    /// more than the in-flight byte budget.
    bg_slots: Arc<Semaphore>,
    /// Bounds concurrent background verification emails.
    verify_slots: Arc<Semaphore>,
    user_rate: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    metrics: Metrics,
}

impl Forwarder {
    #[cfg(test)]
    pub fn new(config: Arc<Config>) -> Self {
        Self::with_metrics(config, Metrics::new())
    }

    pub fn with_metrics(config: Arc<Config>, metrics: Metrics) -> Self {
        let http_client = reqwest::Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(SINGLE_FORWARD_TIMEOUT)
            .user_agent("email-proxy/0.1")
            .build()
            .expect("failed to build reqwest client");

        let smtp_transport = if config.enable_email_forwarding {
            config
                .smtp_relay
                .as_ref()
                .and_then(|relay| match build_smtp_transport(relay) {
                    Ok(t) => {
                        tracing::info!(
                            host = %relay.host,
                            port = relay.port,
                            tls = %relay.tls_mode,
                            from = %relay.from,
                            "Configured outbound SMTP relay for email forwarding"
                        );
                        Some((t, relay.from.clone()))
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "Failed to initialize SMTP relay transport");
                        None
                    }
                })
        } else {
            None
        };

        let kib_permits = (config.max_forward_inflight_bytes / 1024).max(1024);
        let bg_slots = (config.max_forward_inflight_bytes / config.max_forward_bytes).max(8);

        Self {
            config,
            http_client,
            smtp_transport,
            byte_budget: Arc::new(Semaphore::new(kib_permits)),
            bg_slots: Arc::new(Semaphore::new(bg_slots)),
            verify_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFY_EMAILS)),
            user_rate: Arc::new(Mutex::new(HashMap::new())),
            metrics,
        }
    }

    /// Try to reserve a slot for a queued background forward. `None` means
    /// the queue is busy; the caller should skip the forward (the message
    /// itself is already saved to the inbox).
    pub fn try_reserve_bg_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.bg_slots.clone().try_acquire_owned().ok()
    }

    pub fn try_reserve_verify_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.verify_slots.clone().try_acquire_owned().ok()
    }

    pub fn is_relay_configured(&self) -> bool {
        self.config.enable_email_forwarding && self.smtp_transport.is_some()
    }

    /// Count an attempted-but-failed forward on every enabled channel.
    fn record_forward_failure(&self, email_enabled: bool, discord_enabled: bool) {
        if email_enabled {
            self.metrics.forward_attempted(true);
            self.metrics.forward_failed(true);
        }
        if discord_enabled {
            self.metrics.forward_attempted(false);
            self.metrics.forward_failed(false);
        }
    }

    fn check_user_rate(&self, user_id: &str) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let mut map = self.user_rate.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 64 {
            map.retain(|_, v| {
                while v.front().is_some_and(|t| *t < cutoff) {
                    v.pop_front();
                }
                !v.is_empty()
            });
        }
        let q = map.entry(user_id.to_string()).or_default();
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        if q.len() >= MAX_FORWARDS_PER_USER_PER_MIN {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Execute all enabled forwarding targets (Email and/or Discord webhook) for one recipient.
    #[allow(clippy::too_many_arguments)]
    pub async fn deliver(
        &self,
        store: &Store,
        now: i64,
        owner_id: &str,
        envelope_to: &str,
        envelope_from: &str,
        is_permanent: bool,
        no_store: bool,
        forward_email_enabled: bool,
        forward_email_target: Option<&str>,
        forward_webhook_enabled: bool,
        forward_webhook_target: Option<&str>,
        raw: Arc<Vec<u8>>,
    ) -> ForwardOutcome {
        let forward_email_enabled = forward_email_enabled && self.config.enable_email_forwarding;
        let forward_webhook_enabled =
            forward_webhook_enabled && self.config.enable_discord_forwarding;
        if !forward_email_enabled && !forward_webhook_enabled {
            return ForwardOutcome {
                all_succeeded: true,
                error: None,
            };
        }

        if mime::has_forwarded_loop_header(&raw) {
            self.record_forward_failure(forward_email_enabled, forward_webhook_enabled);
            return ForwardOutcome {
                all_succeeded: false,
                error: Some(
                    "Forwarding loop prevented (X-Email-Proxy-Forwarded present)".to_string(),
                ),
            };
        }

        if raw.len() > self.config.max_forward_bytes {
            self.record_forward_failure(forward_email_enabled, forward_webhook_enabled);
            return ForwardOutcome {
                all_succeeded: false,
                error: Some(format!(
                    "Message ({:.1} MiB) exceeds {:.1} MiB forwarding cap",
                    raw.len() as f64 / (1024.0 * 1024.0),
                    self.config.max_forward_bytes as f64 / (1024.0 * 1024.0)
                )),
            };
        }

        if !self.check_user_rate(owner_id) {
            self.record_forward_failure(forward_email_enabled, forward_webhook_enabled);
            return ForwardOutcome {
                all_succeeded: false,
                error: Some("Per-minute forwarding rate limit exceeded".to_string()),
            };
        }

        // Acquire byte-budgeted permits so concurrent forwards cannot spike memory
        let needed_kib = raw.len().div_ceil(1024).max(1) as u32;
        let _permit = match tokio::time::timeout(
            Duration::from_secs(5),
            self.byte_budget.clone().acquire_many_owned(needed_kib),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => {
                self.record_forward_failure(forward_email_enabled, forward_webhook_enabled);
                return ForwardOutcome {
                    all_succeeded: false,
                    error: Some("Forwarding memory budget busy; retry later".to_string()),
                };
            }
        };

        // The raw message is shared as an Arc: no multi-MB copy on this path;
        // the Arc is moved into the blocking parse, and attachment payloads
        // are only extracted when email forwarding actually needs them.
        let env_from_owned = envelope_from.to_string();
        let parts = match tokio::task::spawn_blocking(move || {
            mime::extract_forward_parts(&raw, &env_from_owned, forward_email_enabled)
        })
        .await
        {
            Ok(p) => p,
            Err(_) => {
                self.record_forward_failure(forward_email_enabled, forward_webhook_enabled);
                return ForwardOutcome {
                    all_succeeded: false,
                    error: Some("Failed to parse message for forwarding".to_string()),
                };
            }
        };

        if forward_email_enabled {
            self.metrics.forward_attempted(true);
        }
        if forward_webhook_enabled {
            self.metrics.forward_attempted(false);
        }

        let mut errors: Vec<String> = Vec::new();
        let mut email_failed = false;
        let mut discord_failed = false;

        // 1. Email forwarding (atomic quota reservation before network I/O + refund on error)
        if forward_email_enabled {
            match forward_email_target {
                None => {
                    email_failed = true;
                    errors.push("Email forward enabled but no destination email set".to_string())
                }
                Some(_) if self.smtp_transport.is_none() => {
                    email_failed = true;
                    errors.push(
                        "Email: SMTP relay is not configured (set SMTP_RELAY_HOST)".to_string(),
                    );
                }
                Some(dest) => {
                    // Defense-in-depth: re-check per-account verification & refusal right before send.
                    let st_ver = store.clone();
                    let uid_ver = owner_id.to_string();
                    let dest_ver = dest.to_string();
                    let is_verified = tokio::task::spawn_blocking(move || {
                        st_ver.is_email_verified_for_user(&uid_ver, &dest_ver)
                    })
                    .await;
                    match is_verified {
                        Ok(Ok(true)) => {
                            let st_res = store.clone();
                            let uid_res = owner_id.to_string();
                            let reserved = tokio::task::spawn_blocking(move || {
                                st_res.reserve_relay_quota(&uid_res, now)
                            })
                            .await;
                            match reserved {
                                Ok(Ok(Some(day_key))) => {
                                    let guard = QuotaGuard::new(
                                        store.clone(),
                                        owner_id.to_string(),
                                        day_key,
                                    );
                                    match self.send_relay_email(dest, envelope_to, &parts).await {
                                        Ok(()) => guard.disarm(),
                                        Err(e) => {
                                            guard.refund_now().await;
                                            email_failed = true;
                                            errors.push(format!("Email: {e}"));
                                        }
                                    }
                                }
                                Ok(Ok(None)) => {
                                    email_failed = true;
                                    errors.push(
                                        "Daily outbound email relay quota reached".to_string(),
                                    );
                                }
                                _ => {
                                    email_failed = true;
                                    errors.push(
                                        "Email: failed to verify daily relay quota".to_string(),
                                    );
                                }
                            }
                        }
                        Ok(Ok(false)) => {
                            email_failed = true;
                            errors.push("Email: destination email is not confirmed".to_string());
                        }
                        _ => {
                            email_failed = true;
                            errors.push("Email: failed to check confirmation status".to_string());
                        }
                    }
                }
            }
        }

        // 2. Discord webhook forwarding
        if forward_webhook_enabled {
            match forward_webhook_target {
                None => {
                    discord_failed = true;
                    errors.push("Discord forward enabled but no webhook set".to_string());
                }
                Some(url) => {
                    if let Err(e) = self
                        .send_discord_webhook(url, envelope_to, is_permanent, no_store, &parts)
                        .await
                    {
                        discord_failed = true;
                        errors.push(format!("Discord: {e}"));
                    }
                }
            }
        }

        if forward_email_enabled {
            if email_failed {
                self.metrics.forward_failed(true);
            } else {
                self.metrics.forward_succeeded(true);
            }
        }
        if forward_webhook_enabled {
            if discord_failed {
                self.metrics.forward_failed(false);
            } else {
                self.metrics.forward_succeeded(false);
            }
        }

        if errors.is_empty() {
            ForwardOutcome {
                all_succeeded: true,
                error: None,
            }
        } else {
            ForwardOutcome {
                all_succeeded: false,
                error: Some(errors.join(" | ")),
            }
        }
    }

    pub async fn send_test_webhook(
        &self,
        webhook_url: &str,
        user_name: &str,
    ) -> Result<(), String> {
        let valid = Store::validate_discord_webhook(webhook_url).map_err(|e| e.to_string())?;
        let payload = json!({
            "allowed_mentions": { "parse": [] },
            "embeds": [{
                "title": "Email Proxy — Test Webhook",
                "description": format!("Discord webhook forwarding is configured and working for **{}**.", mime::sanitize_header_text(user_name, 80)),
                "color": 0x7784e5,
                "footer": { "text": "Email Proxy" }
            }]
        });
        self.post_discord_json(&valid, &payload).await
    }

    pub async fn send_test_email(&self, dest_email: &str, user_name: &str) -> Result<(), String> {
        let valid = Store::validate_forward_email(dest_email, &self.config.mail_domain)
            .map_err(|e| e.to_string())?;
        let parts = ForwardParts {
            header_from: format!("Email Proxy ({})", mime::sanitize_header_text(user_name, 60)),
            reply_to: None,
            subject: "Email Proxy — Test Email Forwarding".to_string(),
            text_body: Some(
                "This is a test message confirming outbound email forwarding works for your Email Proxy account.\n"
                    .to_string(),
            ),
            html_body: None,
            attachments: Vec::new(),
        };
        self.send_relay_email(&valid, &format!("test@{}", self.config.mail_domain), &parts)
            .await
    }

    pub async fn send_verification_email(
        &self,
        dest_email: &str,
        token: &str,
    ) -> Result<(), String> {
        let Some((transport, relay_from)) = &self.smtp_transport else {
            return Err("SMTP relay is not configured (set SMTP_RELAY_HOST)".to_string());
        };
        let valid_dest = Store::validate_forward_email(dest_email, &self.config.mail_domain)
            .map_err(|e| e.to_string())?;
        let to_mailbox: Mailbox = valid_dest
            .parse()
            .map_err(|_| "Invalid destination email".to_string())?;
        let from_addr: lettre::Address = relay_from
            .parse()
            .map_err(|_| "Invalid SMTP_RELAY_FROM address".to_string())?;
        let from_mailbox = Mailbox::new(Some("Email Proxy".to_string()), from_addr);

        let origin = self.config.public_origin.trim().trim_end_matches('/');
        let confirm_url = format!("{origin}/forward/verify?token={token}");
        let refuse_url = format!("{origin}/forward/verify?token={token}&action=refuse");
        let domain = &self.config.mail_domain;
        let ttl_label = format_verify_ttl(self.config.verify_token_ttl_secs);

        let text_body = format!(
            "An account on {domain} requested to forward incoming emails to {valid_dest}.\n\n\
             To accept and allow email forwarding to this address, open the link below:\n\
             {confirm_url}\n\n\
             If you did not request this, you can ignore this message (the link expires in {ttl_label}),\n\
             or permanently refuse all forwarding and confirmation emails from {domain}:\n\
             {refuse_url}\n"
        );

        let esc_domain = html_escape(domain);
        let esc_dest = html_escape(&valid_dest);
        let esc_confirm = html_escape(&confirm_url);
        let esc_refuse = html_escape(&refuse_url);
        let esc_ttl = html_escape(&ttl_label);

        let html_body = format!(
            "<!doctype html><html><body style=\"font-family:system-ui,-apple-system,sans-serif;line-height:1.5;color:#111827;max-width:560px;margin:24px auto;padding:0 16px\">\
             <h2 style=\"margin:0 0 12px\">Confirm email forwarding</h2>\
             <p>An account on <strong>{esc_domain}</strong> requested to forward incoming emails to <code>{esc_dest}</code>.</p>\
             <p style=\"margin:20px 0\"><a href=\"{esc_confirm}\" style=\"display:inline-block;padding:10px 18px;background:#4f46e5;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600\">Review &amp; confirm forwarding</a></p>\
             <p style=\"color:#4b5563;font-size:13px\">This link expires in {esc_ttl}. If you did not expect this email, you can safely ignore it, or <a href=\"{esc_refuse}\" style=\"color:#dc2626\">permanently refuse all emails from {esc_domain}</a>.</p>\
             </body></html>"
        );

        let email = Message::builder()
            .from(from_mailbox)
            .to(to_mailbox)
            .subject(format!("Confirm email forwarding for {domain}"))
            .header(XEmailProxyForwarded)
            .header(AutoSubmitted("auto-generated"))
            .multipart(MultiPart::alternative_plain_html(text_body, html_body))
            .map_err(|e| format!("Failed to build verification email: {e}"))?;

        tokio::time::timeout(SINGLE_FORWARD_TIMEOUT, transport.send(email))
            .await
            .map_err(|_| "SMTP relay timed out".to_string())?
            .map_err(|e| {
                tracing::warn!(error = %e, "Outbound SMTP relay verification email send failed");
                "SMTP relay error".to_string()
            })?;

        Ok(())
    }

    async fn send_discord_webhook(
        &self,
        webhook_url: &str,
        envelope_to: &str,
        is_permanent: bool,
        no_store: bool,
        parts: &ForwardParts,
    ) -> Result<(), String> {
        let valid = Store::validate_discord_webhook(webhook_url).map_err(|e| e.to_string())?;
        let raw_title = mime::sanitize_header_text(&parts.subject, 250);
        let title = if raw_title.is_empty() {
            "(no subject)".to_string()
        } else {
            raw_title
        };
        let desc = mime::plain_preview_from_parts(parts, 3400);

        let to_val = mime::sanitize_header_text(envelope_to, 180);
        let from_val = mime::sanitize_header_text(&parts.header_from, 180);
        let mut fields = vec![
            json!({ "name": "To", "value": if to_val.is_empty() { "(unknown)" } else { &to_val }, "inline": true }),
            json!({ "name": "From", "value": if from_val.is_empty() { "(unknown)" } else { &from_val }, "inline": true }),
        ];
        if !parts.attachments.is_empty() {
            let names: Vec<String> = parts
                .attachments
                .iter()
                .take(5)
                .map(|a| a.filename.clone())
                .collect();
            let suffix = if parts.attachments.len() > 5 {
                format!(" (+{} more)", parts.attachments.len() - 5)
            } else {
                String::new()
            };
            fields.push(json!({
                "name": format!("Attachments ({})", parts.attachments.len()),
                "value": format!("{}{}", names.join(", "), suffix),
                "inline": false
            }));
        }

        let footer_text = discord_footer_text(
            is_permanent,
            no_store,
            self.config.permanent_unread_ttl_secs,
            self.config.permanent_read_ttl_secs,
            self.config.unread_ttl_secs,
            self.config.read_ttl_secs,
        );

        let payload = json!({
            "allowed_mentions": { "parse": [] },
            "embeds": [{
                "title": if title.is_empty() { "(no subject)".to_string() } else { title },
                "description": desc,
                "color": 0x7784e5,
                "fields": fields,
                "footer": { "text": footer_text }
            }]
        });

        self.post_discord_json(&valid, &payload).await
    }

    async fn post_discord_json(
        &self,
        valid_url: &str,
        payload: &serde_json::Value,
    ) -> Result<(), String> {
        let resp = tokio::time::timeout(
            SINGLE_FORWARD_TIMEOUT,
            self.http_client.post(valid_url).json(payload).send(),
        )
        .await
        .map_err(|_| "Webhook request timed out".to_string())?
        .map_err(|e| {
            // Never leak the webhook URL or token in error strings or logs
            if e.is_timeout() {
                "Webhook connection timed out".to_string()
            } else if e.is_connect() {
                "Could not connect to Discord webhook".to_string()
            } else {
                "Discord webhook request failed".to_string()
            }
        })?;

        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else if status.as_u16() == 429 {
            Err("Discord webhook rate-limited (HTTP 429)".to_string())
        } else if status.as_u16() == 404 || status.as_u16() == 401 {
            Err(format!(
                "Discord webhook rejected (HTTP {} — check webhook URL)",
                status.as_u16()
            ))
        } else {
            Err(format!("Discord webhook returned HTTP {}", status.as_u16()))
        }
    }

    async fn send_relay_email(
        &self,
        dest_email: &str,
        envelope_to: &str,
        parts: &ForwardParts,
    ) -> Result<(), String> {
        let Some((transport, relay_from)) = &self.smtp_transport else {
            return Err("SMTP relay is not configured (set SMTP_RELAY_HOST)".to_string());
        };

        let relay_from = relay_from.clone();
        let dest_owned = dest_email.to_string();
        let env_to_owned = envelope_to.to_string();
        let parts_owned = parts.clone();
        let mail_domain = self.config.mail_domain.clone();
        let email = tokio::task::spawn_blocking(move || {
            build_forwarded_email(
                &relay_from,
                &dest_owned,
                &env_to_owned,
                &parts_owned,
                &mail_domain,
            )
        })
        .await
        .map_err(|_| "Failed to build forwarded email".to_string())??;

        tokio::time::timeout(SINGLE_FORWARD_TIMEOUT, transport.send(email))
            .await
            .map_err(|_| "SMTP relay timed out".to_string())?
            .map_err(|e| {
                tracing::warn!(error = %e, "Outbound SMTP relay send failed");
                "SMTP relay error".to_string()
            })?;

        Ok(())
    }
}

pub(crate) fn build_forwarded_email(
    relay_from: &str,
    dest_email: &str,
    envelope_to: &str,
    parts: &ForwardParts,
    mail_domain: &str,
) -> Result<Message, String> {
    let valid_dest =
        Store::validate_forward_email(dest_email, mail_domain).map_err(|e| e.to_string())?;
    let to_mailbox: Mailbox = valid_dest
        .parse()
        .map_err(|_| "Invalid destination email".to_string())?;

    let from_addr: lettre::Address = relay_from
        .parse()
        .map_err(|_| "Invalid SMTP_RELAY_FROM address".to_string())?;
    let orig_from = mime::sanitize_header_text(&parts.header_from, 254);
    let display_from = {
        let short = mime::sanitize_header_text(&parts.header_from, 60);
        if short.is_empty() {
            "Email Proxy".to_string()
        } else {
            format!("Email Proxy - {short}")
        }
    };
    let from_mailbox = Mailbox::new(Some(display_from), from_addr);

    let subject = mime::sanitize_header_text(&parts.subject, 900);
    let orig_to = mime::sanitize_header_text(envelope_to, 254);

    let mut builder = Message::builder()
        .from(from_mailbox)
        .to(to_mailbox)
        .subject(subject)
        .header(XEmailProxyForwarded)
        .header(XOriginalTo(orig_to))
        .header(AutoSubmitted("auto-forwarded"));

    if !orig_from.is_empty() {
        builder = builder.header(XOriginalFrom(orig_from));
    }

    if let Some(ref rt) = parts.reply_to
        && let Ok(mb) = rt.parse::<Mailbox>()
    {
        builder = builder.reply_to(mb);
    }

    let body_part = match (&parts.text_body, &parts.html_body) {
        (Some(txt), Some(html)) => MultiPart::alternative_plain_html(txt.clone(), html.clone()),
        (Some(txt), None) => MultiPart::mixed().singlepart(SinglePart::plain(txt.clone())),
        (None, Some(html)) => MultiPart::mixed().singlepart(SinglePart::html(html.clone())),
        (None, None) => {
            MultiPart::mixed().singlepart(SinglePart::plain("(empty message)".to_string()))
        }
    };

    if parts.attachments.is_empty() {
        builder
            .multipart(body_part)
            .map_err(|e| format!("Failed to build forwarded email: {e}"))
    } else {
        let mut mixed = MultiPart::mixed().multipart(body_part);
        for att in &parts.attachments {
            let ct = att
                .content_type
                .parse::<ContentType>()
                .unwrap_or_else(|_| ContentType::parse("application/octet-stream").unwrap());
            let part = SinglePart::builder()
                .header(ct)
                .header(RawContentDisposition::attachment(&att.filename))
                .body(att.bytes.clone());
            mixed = mixed.singlepart(part);
        }
        builder
            .multipart(mixed)
            .map_err(|e| format!("Failed to build forwarded email with attachments: {e}"))
    }
}

fn build_smtp_transport(
    relay: &SmtpRelayConfig,
) -> Result<AsyncSmtpTransport<Tokio1Executor>, String> {
    #[cfg(test)]
    let tls = if relay.tls_mode == "none" {
        Tls::None
    } else {
        let tls_params = TlsParameters::new(relay.host.clone())
            .map_err(|e| format!("invalid relay TLS host: {e}"))?;
        if relay.tls_mode == "smtps" {
            Tls::Wrapper(tls_params)
        } else {
            Tls::Required(tls_params)
        }
    };

    #[cfg(not(test))]
    let tls = {
        let tls_params = TlsParameters::new(relay.host.clone())
            .map_err(|e| format!("invalid relay TLS host: {e}"))?;
        if relay.tls_mode == "smtps" {
            Tls::Wrapper(tls_params)
        } else {
            Tls::Required(tls_params)
        }
    };

    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&relay.host)
        .port(relay.port)
        .tls(tls)
        .timeout(Some(SINGLE_FORWARD_TIMEOUT));

    if !relay.username.is_empty() {
        builder = builder.credentials(Credentials::new(
            relay.username.clone(),
            relay.password.clone(),
        ));
    }

    Ok(builder.build())
}

pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn format_verify_ttl(secs: i64) -> String {
    if secs >= 3600 && secs % 3600 == 0 {
        let h = secs / 3600;
        if h == 1 {
            "1 hour".to_string()
        } else {
            format!("{h} hours")
        }
    } else if secs >= 60 && secs % 60 == 0 {
        let m = secs / 60;
        if m == 1 {
            "1 minute".to_string()
        } else {
            format!("{m} minutes")
        }
    } else if secs == 1 {
        "1 second".to_string()
    } else {
        format!("{secs} seconds")
    }
}

/// Footer shown on forwarded Discord messages. The copy-retention durations
/// come from the live configuration so custom TTLs are described accurately.
pub(crate) fn discord_footer_text(
    is_permanent: bool,
    no_store: bool,
    permanent_unread_ttl_secs: i64,
    permanent_read_ttl_secs: i64,
    unread_ttl_secs: i64,
    read_ttl_secs: i64,
) -> String {
    match (is_permanent, no_store) {
        (true, true) => "Email Proxy · Permanent (forwarded & deleted, no copy)".to_string(),
        (true, false) => format!(
            "Email Proxy · Permanent (copy kept: {} unread / {} read)",
            format_retention_ttl(permanent_unread_ttl_secs),
            format_retention_ttl(permanent_read_ttl_secs)
        ),
        (false, true) => {
            "Email Proxy · Temporary locked (forwarded & deleted, no copy)".to_string()
        }
        (false, false) => format!(
            "Email Proxy · Temporary locked (copy kept: {} unread / {} read)",
            format_retention_ttl(unread_ttl_secs),
            format_retention_ttl(read_ttl_secs)
        ),
    }
}

/// Compact duration used by the Discord footer. Two days and up render as
/// days; shorter values stay in hours so the default `24h` remains `24h`
/// rather than becoming `1d`.
fn format_retention_ttl(secs: i64) -> String {
    if secs >= 2 * 86_400 && secs % 86_400 == 0 {
        format!("{}d", secs / 86_400)
    } else if secs >= 3_600 && secs % 3_600 == 0 {
        format!("{}h", secs / 3_600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}
