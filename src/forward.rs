use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lettre::message::header::{ContentType, Header, HeaderName, HeaderValue};
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::multipart::{Form, Part};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::config::{Config, SmtpRelayConfig};
use crate::metrics::Metrics;
use crate::mime::{self, ForwardParts};
use crate::store::{QuotaGuard, Store};

const MAX_FORWARDS_PER_USER_PER_MIN: usize = 20;
const MAX_CONCURRENT_VERIFY_EMAILS: usize = 16;
const SINGLE_FORWARD_TIMEOUT: Duration = Duration::from_secs(15);

// Discord's documented webhook limits. Per-file limits depend on the guild's
// boost tier, so these are conservative preflight caps; an HTTP 413 remains
// possible and is surfaced explicitly.
const DISCORD_JSON_TIMEOUT: Duration = Duration::from_secs(15);
const DISCORD_UPLOAD_TIMEOUT: Duration = Duration::from_secs(8);
const DISCORD_ERROR_BODY_TIMEOUT: Duration = Duration::from_secs(2);
const DISCORD_MAX_FILES_PER_MESSAGE: usize = 10;
const DISCORD_MAX_FILE_BYTES: usize = 19 * 1024 * 1024;
const DISCORD_MAX_MESSAGE_FILE_BYTES: usize = 24 * 1024 * 1024;
const DISCORD_MAX_BATCHES: usize = 2;
const DISCORD_EMBED_TOTAL_CHARS: usize = 6000;
const DISCORD_EMBED_TITLE_CHARS: usize = 256;
const DISCORD_EMBED_DESCRIPTION_CHARS: usize = 4096;
const DISCORD_EMBED_FIELD_NAME_CHARS: usize = 256;
const DISCORD_EMBED_FIELD_VALUE_CHARS: usize = 1024;
const DISCORD_EMBED_MAX_FIELDS: usize = 25;
const DISCORD_ATTACHMENT_PREVIEW_CHARS: usize = 800;
const DISCORD_PREVIEW_SCAN_BYTES: usize = 8 * 1024;
const DISCORD_EMBED_SAFETY_CHARS: usize = 32;
const DISCORD_ERROR_BODY_BYTES: usize = 64 * 1024;
const DISCORD_RETRY_AFTER_MAX_SECS: f64 = 2.0;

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

#[derive(Debug, Clone)]
struct DiscordFile {
    source_index: usize,
    filename: String,
    content_type: String,
    size: usize,
}

impl DiscordFile {
    fn bytes<'a>(&self, attachments: &'a [mime::AttachmentData]) -> &'a [u8] {
        attachments
            .get(self.source_index)
            .map(|attachment| attachment.bytes.as_slice())
            .unwrap_or(&[])
    }
}

#[derive(Debug)]
struct DiscordBatch {
    payload: Value,
    file_indices: Vec<usize>,
}

#[derive(Debug)]
struct DiscordForwardPlan {
    batches: Vec<DiscordBatch>,
    files: Vec<DiscordFile>,
}

#[derive(Debug)]
enum DiscordResponse {
    Success,
    RateLimited(Option<f64>),
    Failure(String),
}

#[derive(Debug, Clone)]
struct DiscordField {
    name: String,
    value: String,
    inline: bool,
}

#[derive(Debug, Clone)]
struct DiscordEmbed {
    title: String,
    description: String,
    fields: Vec<DiscordField>,
    footer: String,
    color: u32,
}

impl DiscordEmbed {
    fn new(title: String, footer: String) -> Self {
        Self {
            title,
            description: String::new(),
            fields: Vec::new(),
            footer,
            color: 0x7784e5,
        }
    }

    fn push_field(&mut self, name: &str, value: &str, inline: bool) -> usize {
        if self.fields.len() >= DISCORD_EMBED_MAX_FIELDS {
            return 0;
        }
        let name = bounded_chars(name, DISCORD_EMBED_FIELD_NAME_CHARS);
        let value = bounded_chars(value, DISCORD_EMBED_FIELD_VALUE_CHARS);
        if name.is_empty() || value.is_empty() {
            return 0;
        }
        let cost = name.chars().count() + value.chars().count();
        self.fields.push(DiscordField {
            name,
            value,
            inline,
        });
        cost
    }

    fn char_count(&self) -> usize {
        self.title.chars().count()
            + self.description.chars().count()
            + self.footer.chars().count()
            + self
                .fields
                .iter()
                .map(|field| field.name.chars().count() + field.value.chars().count())
                .sum::<usize>()
    }

    fn trim_to_limit(&mut self) {
        // The builder budgets up front; this is a final invariant guard for
        // adversarial text and future edits.
        for _ in 0..128 {
            let total = self.char_count();
            if total <= DISCORD_EMBED_TOTAL_CHARS {
                return;
            }
            let over = total - DISCORD_EMBED_TOTAL_CHARS;
            if !self.description.is_empty() {
                let keep = self.description.chars().count().saturating_sub(over.max(1));
                self.description = bounded_chars(&self.description, keep);
            } else if self.fields.pop().is_some() {
                continue;
            } else if !self.title.is_empty() {
                let keep = self.title.chars().count().saturating_sub(over.max(1));
                self.title = bounded_chars(&self.title, keep);
            } else if !self.footer.is_empty() {
                let keep = self.footer.chars().count().saturating_sub(over.max(1));
                self.footer = bounded_chars(&self.footer, keep);
            } else {
                return;
            }
        }
    }

    fn to_json(&self) -> Value {
        let fields: Vec<Value> = self
            .fields
            .iter()
            .map(|field| {
                json!({
                    "name": field.name,
                    "value": field.value,
                    "inline": field.inline,
                })
            })
            .collect();
        let mut embed = json!({
            "title": self.title,
            "color": self.color,
            "footer": { "text": self.footer },
        });
        if !self.description.is_empty() {
            embed["description"] = json!(self.description);
        }
        if !fields.is_empty() {
            embed["fields"] = Value::Array(fields);
        }
        embed
    }
}

#[derive(Clone)]
pub struct Forwarder {
    config: Arc<Config>,
    http_client: reqwest::Client,
    smtp_transport: Option<(AsyncSmtpTransport<Tokio1Executor>, String)>,
    /// Byte-budgeted semaphore: 1 permit = 1 KiB of in-flight forwarding payload
    byte_budget: Arc<Semaphore>,
    /// Total permits in `byte_budget`, used to clamp a reservation to capacity
    /// instead of waiting forever when the configured inflight budget is small.
    byte_budget_capacity: u32,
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
        let byte_budget_capacity = u32::try_from(kib_permits).unwrap_or(u32::MAX);
        let bg_slots = (config.max_forward_inflight_bytes / config.max_forward_bytes).max(8);

        Self {
            config,
            http_client,
            smtp_transport,
            byte_budget: Arc::new(Semaphore::new(kib_permits)),
            byte_budget_capacity,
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

        // Acquire byte-budgeted permits so concurrent forwards cannot spike
        // memory. Webhook attachment uploads need the raw message plus decoded
        // attachment copies, so reserve twice the raw size in one acquisition.
        // Clamping to the semaphore's capacity keeps small configured budgets
        // working: such forwards serialize instead of waiting forever, and no
        // task ever holds permits while waiting for more.
        let needed_kib = forward_byte_reservation(
            raw.len(),
            forward_webhook_enabled,
            self.byte_budget_capacity,
        );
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

        // The raw message is shared as an Arc: no multi-MB copy on this path.
        // Attachment payloads are extracted when either channel needs them:
        // email forwarding relays the files and Discord forwarding uploads them.
        let env_from_owned = envelope_from.to_string();
        let include_attachment_bytes = forward_email_enabled || forward_webhook_enabled;
        let parts = match tokio::task::spawn_blocking(move || {
            mime::extract_forward_parts(&raw, &env_from_owned, include_attachment_bytes)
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

        let footer_text = discord_footer_text(
            is_permanent,
            no_store,
            self.config.permanent_unread_ttl_secs,
            self.config.permanent_read_ttl_secs,
            self.config.unread_ttl_secs,
            self.config.read_ttl_secs,
        );

        let plan = build_discord_forward_plan(parts, envelope_to, &title, &footer_text, no_store)?;
        for batch in &plan.batches {
            self.post_discord_batch(&valid, batch, &plan.files, &parts.attachments)
                .await?;
        }
        Ok(())
    }

    async fn post_discord_json(&self, valid_url: &str, payload: &Value) -> Result<(), String> {
        let batch = DiscordBatch {
            payload: payload.clone(),
            file_indices: Vec::new(),
        };
        self.post_discord_batch(valid_url, &batch, &[], &[]).await
    }

    async fn post_discord_batch(
        &self,
        valid_url: &str,
        batch: &DiscordBatch,
        files: &[DiscordFile],
        attachments: &[mime::AttachmentData],
    ) -> Result<(), String> {
        for attempt in 0..2 {
            let response = self
                .send_discord_batch_once(valid_url, batch, files, attachments)
                .await?;
            match classify_discord_response(response).await {
                DiscordResponse::Success => return Ok(()),
                DiscordResponse::RateLimited(retry_after) => {
                    if attempt == 0
                        && let Some(seconds) = retry_after
                    {
                        tokio::time::sleep(Duration::from_secs_f64(seconds)).await;
                        continue;
                    }
                    return Err("Discord webhook rate-limited (HTTP 429)".to_string());
                }
                DiscordResponse::Failure(message) => return Err(message),
            }
        }
        Err("Discord webhook rate-limited (HTTP 429)".to_string())
    }

    async fn send_discord_batch_once(
        &self,
        valid_url: &str,
        batch: &DiscordBatch,
        files: &[DiscordFile],
        attachments: &[mime::AttachmentData],
    ) -> Result<reqwest::Response, String> {
        // Without wait=true Discord may acknowledge a message it never saves.
        // Set this after validation so user-supplied query strings stay forbidden.
        let request = self.http_client.post(valid_url).query(&[("wait", "true")]);
        let request = if batch.file_indices.is_empty() {
            request.timeout(DISCORD_JSON_TIMEOUT).json(&batch.payload)
        } else {
            let payload = serde_json::to_string(&batch.payload)
                .map_err(|_| "Failed to serialize Discord payload".to_string())?;
            let mut form = Form::new().text("payload_json", payload);
            for (id, &file_index) in batch.file_indices.iter().enumerate() {
                let file = files
                    .get(file_index)
                    .ok_or_else(|| "Discord attachment plan is inconsistent".to_string())?;
                let mut part =
                    Part::bytes(file.bytes(attachments).to_vec()).file_name(file.filename.clone());
                if let Some(mime_type) = discord_mime_type(&file.content_type) {
                    match part.mime_str(&mime_type) {
                        Ok(with_mime) => part = with_mime,
                        Err(_) => {
                            part = Part::bytes(file.bytes(attachments).to_vec())
                                .file_name(file.filename.clone());
                        }
                    }
                }
                form = form.part(format!("files[{id}]"), part);
            }
            request.timeout(DISCORD_UPLOAD_TIMEOUT).multipart(form)
        };

        request.send().await.map_err(|error| {
            // Never leak the webhook URL or token in error strings or logs.
            if error.is_timeout() {
                "Webhook request timed out".to_string()
            } else if error.is_connect() {
                "Could not connect to Discord webhook".to_string()
            } else {
                "Discord webhook request failed".to_string()
            }
        })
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

fn forward_byte_reservation(raw_len: usize, webhook_enabled: bool, capacity: u32) -> u32 {
    let raw_kib = u32::try_from(raw_len.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
    let wanted = if webhook_enabled {
        raw_kib.saturating_mul(2)
    } else {
        raw_kib
    };
    wanted.min(capacity)
}

fn build_discord_forward_plan(
    parts: &ForwardParts,
    envelope_to: &str,
    title: &str,
    footer_text: &str,
    no_store: bool,
) -> Result<DiscordForwardPlan, String> {
    let files = normalize_discord_files(&parts.attachments);
    let (file_batches, omitted) = pack_discord_files(&files);

    if no_store && !omitted.is_empty() {
        let entries: Vec<String> = omitted
            .iter()
            .map(|&index| format_discord_attachment(&files[index]))
            .collect();
        return Err(format!(
            "{} attachment(s) exceed Discord upload limits; keeping the message in the inbox ({})",
            omitted.len(),
            joined_names(&entries, 300)
        ));
    }

    let uploaded_indices: Vec<usize> = file_batches.iter().flatten().copied().collect();
    let inventory = if files.is_empty() {
        None
    } else {
        let names: Vec<String> = files.iter().map(|file| file.filename.clone()).collect();
        Some(joined_names(&names, DISCORD_EMBED_FIELD_VALUE_CHARS))
    };
    let omission_notice = if omitted.is_empty() {
        None
    } else {
        let entries: Vec<String> = omitted
            .iter()
            .map(|&index| format_discord_attachment(&files[index]))
            .collect();
        Some(joined_names(&entries, DISCORD_EMBED_FIELD_VALUE_CHARS))
    };

    let primary_embed = build_primary_discord_embed(
        parts,
        envelope_to,
        title,
        footer_text,
        &files,
        &uploaded_indices,
        inventory.as_deref(),
        omission_notice.as_deref(),
        &parts.attachments,
    );

    let mut batches = Vec::new();
    if file_batches.is_empty() {
        let payload = discord_payload(vec![primary_embed], &[], &files);
        batches.push(DiscordBatch {
            payload,
            file_indices: Vec::new(),
        });
    } else {
        for (batch_number, indices) in file_batches.iter().enumerate() {
            let embed = if batch_number == 0 {
                primary_embed.clone()
            } else {
                let mut embed = DiscordEmbed::new(
                    bounded_chars(
                        &format!(
                            "{title} (attachments {}/{})",
                            batch_number + 1,
                            file_batches.len()
                        ),
                        DISCORD_EMBED_TITLE_CHARS,
                    ),
                    footer_text.to_string(),
                );
                embed.description = "Additional attachments from the forwarded email.".to_string();
                embed.trim_to_limit();
                embed
            };
            let payload = discord_payload(vec![embed], indices, &files);
            batches.push(DiscordBatch {
                payload,
                file_indices: indices.clone(),
            });
        }
    }

    Ok(DiscordForwardPlan { batches, files })
}

#[allow(clippy::too_many_arguments)]
fn build_primary_discord_embed(
    parts: &ForwardParts,
    envelope_to: &str,
    title: &str,
    footer_text: &str,
    files: &[DiscordFile],
    uploaded_indices: &[usize],
    inventory: Option<&str>,
    omission_notice: Option<&str>,
    attachments: &[mime::AttachmentData],
) -> DiscordEmbed {
    let title = bounded_chars(title, DISCORD_EMBED_TITLE_CHARS);
    let title = if title.is_empty() {
        "(no subject)".to_string()
    } else {
        title
    };
    let mut embed = DiscordEmbed::new(title, bounded_chars(footer_text, 2048));

    let to_value = nonempty(mime::sanitize_header_text(envelope_to, 180), "(unknown)");
    let from_value = nonempty(
        mime::sanitize_header_text(&parts.header_from, 180),
        "(unknown)",
    );
    embed.push_field("To", &to_value, true);
    embed.push_field("From", &from_value, true);

    if let Some(inventory) = inventory {
        embed.push_field(&format!("Attachments ({})", files.len()), inventory, false);
    }
    if let Some(notice) = omission_notice {
        embed.push_field("Not uploaded", notice, false);
    }

    let mandatory = embed.char_count() + DISCORD_EMBED_SAFETY_CHARS;
    let mut remaining = DISCORD_EMBED_TOTAL_CHARS.saturating_sub(mandatory);

    let mut text_previews: Vec<(&DiscordFile, String)> = Vec::new();
    for &index in uploaded_indices {
        let Some(file) = files.get(index) else {
            continue;
        };
        if !is_text_like_content_type(&file.content_type) {
            continue;
        }
        if let Some(text) = attachment_preview(file.bytes(attachments), &file.content_type) {
            text_previews.push((file, text));
        }
    }
    let preview_count = text_previews.len();

    // Keep the full aggregate headroom for attachment previews; only the body
    // itself is capped at Discord's per-description limit. If there are no
    // previews to reserve space for, let the body use everything.
    let body_budget = if preview_count > 0 {
        (remaining * 3 / 5).min(DISCORD_EMBED_DESCRIPTION_CHARS)
    } else {
        remaining.min(DISCORD_EMBED_DESCRIPTION_CHARS)
    };
    if let Some(body) = body_preview(parts, body_budget) {
        remaining = remaining.saturating_sub(body.chars().count());
        embed.description = body;
    }

    for (position, (file, text)) in text_previews.into_iter().enumerate() {
        if remaining < 64 || embed.fields.len() >= DISCORD_EMBED_MAX_FIELDS {
            break;
        }
        let slots = preview_count - position;
        let name = bounded_chars(&file.filename, DISCORD_EMBED_FIELD_NAME_CHARS);
        let name_len = name.chars().count();
        let available = remaining.saturating_sub(name_len);
        if name.is_empty() || available < 16 {
            break;
        }
        let share = (available / slots.max(1))
            .min(DISCORD_ATTACHMENT_PREVIEW_CHARS)
            .min(DISCORD_EMBED_FIELD_VALUE_CHARS);
        let Some(block) = code_block_preview(&text, share) else {
            continue;
        };
        let cost = name_len + block.chars().count();
        if cost > remaining {
            continue;
        }
        embed.fields.push(DiscordField {
            name,
            value: block,
            inline: false,
        });
        remaining = remaining.saturating_sub(cost);
    }

    embed.trim_to_limit();
    embed
}

fn discord_payload(
    embeds: Vec<DiscordEmbed>,
    file_indices: &[usize],
    files: &[DiscordFile],
) -> Value {
    let mut payload = json!({
        "allowed_mentions": { "parse": [] },
        "embeds": embeds.iter().map(DiscordEmbed::to_json).collect::<Vec<_>>(),
    });
    if !file_indices.is_empty() {
        let attachments: Vec<Value> = file_indices
            .iter()
            .enumerate()
            .filter_map(|(id, &index)| {
                files.get(index).map(|file| {
                    json!({
                        "id": id,
                        "filename": file.filename,
                    })
                })
            })
            .collect();
        if !attachments.is_empty() {
            payload["attachments"] = Value::Array(attachments);
        }
    }
    payload
}

fn normalize_discord_files(attachments: &[mime::AttachmentData]) -> Vec<DiscordFile> {
    let mut used = HashSet::new();
    let mut next_suffix = HashMap::new();
    attachments
        .iter()
        .enumerate()
        .map(|(source_index, attachment)| DiscordFile {
            source_index,
            filename: normalize_discord_filename(&attachment.filename, &mut used, &mut next_suffix),
            content_type: attachment.content_type.clone(),
            size: attachment.bytes.len(),
        })
        .collect()
}

fn normalize_discord_filename(
    original: &str,
    used: &mut HashSet<String>,
    next_suffix: &mut HashMap<String, usize>,
) -> String {
    // The MIME sanitizer preserves a valid extension within its 160-character
    // cap. Normalize again here to enforce Discord's ASCII-safe 100-character
    // limit and per-message uniqueness.
    let base = original
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(original)
        .trim();
    let mut ascii: String = base
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .take(1024)
        .collect();
    ascii = ascii.trim_matches('.').to_string();
    if ascii.is_empty() {
        ascii = "attachment".to_string();
    }

    let (raw_stem, raw_extension) = match ascii.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => {
            (stem.to_string(), Some(extension.to_string()))
        }
        _ => (ascii, None),
    };
    let mut stem = raw_stem.trim_matches('.').to_string();
    if !stem
        .chars()
        .any(|character| character.is_ascii_alphanumeric())
    {
        stem = "attachment".to_string();
    }
    let extension = raw_extension
        .map(|extension| {
            extension
                .chars()
                .filter(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '_' | '-')
                })
                .take(16)
                .collect::<String>()
        })
        .filter(|extension| !extension.is_empty());
    let extension_suffix = extension
        .map(|extension| format!(".{extension}"))
        .unwrap_or_default();

    let candidate = format!(
        "{}{}",
        truncate_ascii(
            &stem,
            100usize.saturating_sub(extension_suffix.len()).max(1)
        ),
        extension_suffix
    );
    let key = candidate.to_ascii_lowercase();
    if used.insert(key.clone()) {
        return candidate;
    }

    let counter = next_suffix.entry(key).or_insert(2);
    loop {
        let suffix = format!("-{counter}");
        *counter += 1;
        let max_stem = 100usize
            .saturating_sub(extension_suffix.len() + suffix.len())
            .max(1);
        let candidate = format!(
            "{}{}{}",
            truncate_ascii(&stem, max_stem),
            suffix,
            extension_suffix
        );
        if used.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
}

fn truncate_ascii(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn pack_discord_files(files: &[DiscordFile]) -> (Vec<Vec<usize>>, Vec<usize>) {
    let mut batches: Vec<Vec<usize>> = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;
    let mut omitted = Vec::new();

    for (index, file) in files.iter().enumerate() {
        if file.size > DISCORD_MAX_FILE_BYTES {
            omitted.push(index);
            continue;
        }
        let exceeds_count = current.len() >= DISCORD_MAX_FILES_PER_MESSAGE;
        let exceeds_bytes =
            current_bytes.saturating_add(file.size) > DISCORD_MAX_MESSAGE_FILE_BYTES;
        if !current.is_empty() && (exceeds_count || exceeds_bytes) {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        if batches.len() >= DISCORD_MAX_BATCHES {
            omitted.push(index);
            continue;
        }
        current.push(index);
        current_bytes = current_bytes.saturating_add(file.size);
    }
    if !current.is_empty() {
        if batches.len() < DISCORD_MAX_BATCHES {
            batches.push(current);
        } else {
            omitted.extend(current);
        }
    }
    (batches, omitted)
}

fn format_discord_attachment(file: &DiscordFile) -> String {
    format!("{} ({})", file.filename, format_bytes(file.size))
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn joined_names(names: &[String], max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut output = String::new();
    for (index, name) in names.iter().enumerate() {
        let separator = if output.is_empty() { "" } else { ", " };
        let remaining_after = names.len() - index - 1;
        let suffix = if remaining_after > 0 {
            format!(" (+{remaining_after} more)")
        } else {
            String::new()
        };
        let base_len = output.chars().count() + separator.chars().count();

        if base_len + name.chars().count() + suffix.chars().count() <= max_chars {
            output.push_str(separator);
            output.push_str(name);
            continue;
        }

        // This name does not fit in full. Prefer showing part of it with the
        // "(+N more)" marker, then a plain ellipsis.
        let available = max_chars.saturating_sub(base_len);
        let suffix_len = suffix.chars().count();
        if !suffix.is_empty() && available > suffix_len {
            output.push_str(separator);
            output.extend(name.chars().take(available - suffix_len));
            output.push_str(&suffix);
            return bounded_chars(&output, max_chars);
        }
        if available > 0 {
            output.push_str(separator);
            output.extend(name.chars().take(available.saturating_sub(1)));
            output.push('…');
            return bounded_chars(&output, max_chars);
        }

        // No room after the separator: mark the existing list as truncated.
        if output.chars().count() < max_chars {
            output.push('…');
        } else {
            output.pop();
            output.push('…');
        }
        return bounded_chars(&output, max_chars);
    }
    output
}

fn nonempty(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_string()
    } else {
        value
    }
}

fn body_preview(parts: &ForwardParts, max_chars: usize) -> Option<String> {
    if max_chars < 16 {
        return None;
    }
    // mime's truncator may append an ellipsis after the requested count, so
    // leave one character of headroom.
    let preview = mime::plain_preview_from_parts(parts, max_chars.saturating_sub(1));
    let trimmed = preview.trim();
    if trimmed.is_empty() || trimmed == "(empty message)" {
        None
    } else {
        Some(preview)
    }
}

fn is_text_like_content_type(content_type: &str) -> bool {
    let content_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    content_type.starts_with("text/")
        || content_type.ends_with("+json")
        || content_type.ends_with("+xml")
        || content_type.ends_with("+yaml")
        || matches!(
            content_type.as_str(),
            "application/json"
                | "application/xml"
                | "application/x-yaml"
                | "application/yaml"
                | "application/csv"
                | "application/javascript"
                | "application/x-ndjson"
                | "application/sql"
                | "application/graphql"
                | "message/rfc822"
        )
}

fn attachment_preview(bytes: &[u8], content_type: &str) -> Option<String> {
    if let Some((_, charset)) = content_type.split_once("; charset=")
        && let Some(decode) =
            mail_parser::decoders::charsets::map::charset_decoder(charset.as_bytes())
    {
        let prefix = &bytes[..bytes.len().min(DISCORD_PREVIEW_SCAN_BYTES)];
        return previewable_text(decode(prefix).as_bytes());
    }
    previewable_text(bytes)
}

fn previewable_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.contains(&0) {
        return None;
    }
    // Decode only a small, UTF-8-safe prefix. The embed can show at most a few
    // hundred characters, so copying a multi-megabyte attachment here would
    // break the forwarding byte budget for no benefit.
    let mut end = bytes.len().min(DISCORD_PREVIEW_SCAN_BYTES);
    if end < bytes.len() {
        // Avoid cutting a valid UTF-8 sequence at the scan boundary. Internal
        // invalid bytes are deliberately left to from_utf8_lossy so the
        // replacement-ratio guard can still reject binary content.
        let mut backed_up = 0usize;
        while end > 0 && backed_up < 3 && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
            end -= 1;
            backed_up += 1;
        }
    }
    if end == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes[..end]);
    let mut total = 0usize;
    let mut printable = 0usize;
    let mut replacement = 0usize;
    for character in text.chars() {
        total += 1;
        if character == '\u{FFFD}' {
            replacement += 1;
        }
        if !character.is_control() || matches!(character, '\n' | '\r' | '\t') {
            printable += 1;
        }
    }
    if total == 0 || replacement * 20 > total || printable * 100 < total * 90 {
        return None;
    }
    Some(text.into_owned())
}

fn code_block_preview(text: &str, max_chars: usize) -> Option<String> {
    if max_chars < 16 {
        return None;
    }
    let text = sanitize_preview_text(text);
    if text.trim().is_empty() {
        return None;
    }
    // Choose the fence from what can actually be displayed. A long backtick
    // run later in the file must not suppress a perfectly safe preview.
    let preview_window = bounded_chars(&text, max_chars.saturating_sub(8));
    let fence_len = longest_backtick_run(&preview_window)
        .saturating_add(1)
        .max(3);
    let overhead = fence_len.saturating_mul(2).saturating_add(2);
    if overhead.saturating_add(8) > max_chars {
        return None;
    }
    let content = bounded_chars(&preview_window, max_chars - overhead);
    if content.trim().is_empty() {
        return None;
    }
    let fence = "`".repeat(fence_len);
    Some(format!("{fence}\n{content}\n{fence}"))
}

fn sanitize_preview_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\r' => {
                if characters.peek() == Some(&'\n') {
                    characters.next();
                }
                output.push('\n');
            }
            '\n' | '\t' => output.push(character),
            _ if is_bidi_or_zero_width(character) || character.is_control() => {}
            _ => output.push(character),
        }
    }
    output
}

fn is_bidi_or_zero_width(character: char) -> bool {
    matches!(
        character,
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

fn longest_backtick_run(text: &str) -> usize {
    let mut longest = 0usize;
    let mut current = 0usize;
    for character in text.chars() {
        if character == '`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    longest
}

fn bounded_chars(value: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut output: String = value.chars().take(max_chars - 1).collect();
    output.push('…');
    output
}

fn discord_mime_type(content_type: &str) -> Option<String> {
    let value = content_type.split(';').next()?.trim();
    let (top_level, sub_type) = value.split_once('/')?;
    if top_level.is_empty() || sub_type.is_empty() || sub_type.contains('/') || value.len() > 127 {
        return None;
    }
    let valid = value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'/'
            )
    });
    if !valid {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

async fn classify_discord_response(response: reqwest::Response) -> DiscordResponse {
    let status = response.status();
    if status.as_u16() == 429 {
        return DiscordResponse::RateLimited(read_retry_after(response).await);
    }
    match discord_status_failure(status.as_u16()) {
        Some(message) => DiscordResponse::Failure(message),
        None => DiscordResponse::Success,
    }
}

fn discord_status_failure(status: u16) -> Option<String> {
    match status {
        200 => None,
        201..=299 => Some(format!("Discord did not confirm message delivery (HTTP {status})")),
        401 | 404 => Some(format!(
            "Discord webhook rejected (HTTP {status} - check webhook URL)"
        )),
        413 => Some(
            "Discord webhook rejected the upload as too large (HTTP 413; check the Discord server's file size limit)"
                .to_string(),
        ),
        code => Some(format!("Discord webhook returned HTTP {code}")),
    }
}

async fn read_retry_after(mut response: reqwest::Response) -> Option<f64> {
    let body = tokio::time::timeout(DISCORD_ERROR_BODY_TIMEOUT, async move {
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if body.len().saturating_add(chunk.len()) > DISCORD_ERROR_BODY_BYTES {
                        return None;
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => return Some(body),
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()
    .flatten()?;
    parse_retry_after(&body)
}

fn parse_retry_after(body: &[u8]) -> Option<f64> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let raw = value.get("retry_after")?;
    let seconds = raw
        .as_f64()
        .or_else(|| raw.as_str().and_then(|text| text.parse::<f64>().ok()))?;
    if seconds.is_finite() && (0.0..=DISCORD_RETRY_AFTER_MAX_SECS).contains(&seconds) {
        Some(seconds)
    } else {
        None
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

#[cfg(test)]
mod tests {
    use super::*;

    fn attachment(name: &str, content_type: &str, bytes: &[u8]) -> mime::AttachmentData {
        mime::AttachmentData {
            filename: name.to_string(),
            content_type: content_type.to_string(),
            bytes: bytes.to_vec(),
        }
    }

    fn forward_parts(attachments: Vec<mime::AttachmentData>) -> ForwardParts {
        ForwardParts {
            header_from: "Sender <sender@example.com>".to_string(),
            reply_to: None,
            subject: "Attachment test".to_string(),
            text_body: None,
            html_body: None,
            attachments,
        }
    }

    #[test]
    fn byte_reservation_is_clamped_to_one_acquisition() {
        assert_eq!(forward_byte_reservation(1024, false, 4096), 1);
        assert_eq!(forward_byte_reservation(3 * 1024, true, 4096), 6);
        assert_eq!(
            forward_byte_reservation(5 * 1024 * 1024, true, 5 * 1024),
            5 * 1024
        );
        assert_eq!(forward_byte_reservation(usize::MAX, true, 4096), 4096);
    }

    #[test]
    fn attachment_bytes_are_extracted_only_when_requested() {
        let raw = b"From: sender@example.com\nTo: rcpt@example.com\nSubject: attachment test\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"b\"\n\n--b\nContent-Type: text/plain\n\nbody\n--b\nContent-Type: text/plain; name=\"note.txt\"\nContent-Disposition: attachment; filename=\"note.txt\"\n\nhello attachment\n--b--\n";

        let with_bytes = mime::extract_forward_parts(raw, "fallback@example.com", true);
        assert_eq!(with_bytes.attachments.len(), 1);
        assert_eq!(with_bytes.attachments[0].filename, "note.txt");
        assert!(
            String::from_utf8_lossy(&with_bytes.attachments[0].bytes).contains("hello attachment")
        );

        let without_bytes = mime::extract_forward_parts(raw, "fallback@example.com", false);
        assert_eq!(without_bytes.attachments.len(), 1);
        assert!(without_bytes.attachments[0].bytes.is_empty());
    }

    fn latin1_parts(encoding: &str, body: &[u8]) -> ForwardParts {
        let mut raw = format!(
            "From: sender@example.org\r\nContent-Type: multipart/mixed; boundary=z\r\n\r\n\
             --z\r\nContent-Type: text/plain\r\n\r\nbody\r\n\
             --z\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\
             Content-Disposition: attachment; filename=test.txt\r\n\
             Content-Transfer-Encoding: {encoding}\r\n\r\n"
        )
        .into_bytes();
        raw.extend_from_slice(body);
        raw.extend_from_slice(b"\r\n--z--\r\n");
        mime::extract_forward_parts(&raw, "sender@example.org", true)
    }

    #[test]
    fn text_files_keep_original_bytes_and_preview_in_unicode() {
        for (encoding, body) in [
            ("base64", b"Y2Fm\r\n6Q==".as_slice()),
            ("quoted-printable", b"ca=\r\nf=E9"),
            ("8bit", b"caf\xe9"),
        ] {
            let parts = latin1_parts(encoding, body);
            let file = &parts.attachments[0];
            assert_eq!(file.bytes, b"caf\xe9", "{encoding}");
            assert_eq!(file.content_type, "text/plain; charset=iso-8859-1");
            let plan = build_discord_forward_plan(&parts, "to@example.org", "test", "footer", true)
                .unwrap();
            assert_eq!(plan.files[0].size, 4);
            assert!(plan.batches[0].payload.to_string().contains("café"));
        }
    }

    #[tokio::test]
    async fn webhook_requests_confirmation_and_uploads_unmodified_bytes() {
        use axum::{
            Router,
            body::Bytes,
            http::{StatusCode, Uri},
            routing::post,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut forwarder = Forwarder::new(crate::tests::test_config(&dir));
        forwarder.http_client = reqwest::Client::builder().no_proxy().build().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            "/",
            post(move |uri: Uri, body: Bytes| async move {
                tx.send((uri, body)).unwrap();
                StatusCode::NO_CONTENT
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let parts = latin1_parts("base64", b"Y2Fm6Q==");
        let plan =
            build_discord_forward_plan(&parts, "to@example.org", "test", "footer", true).unwrap();
        let error = forwarder
            .post_discord_batch(&url, &plan.batches[0], &plan.files, &parts.attachments)
            .await
            .unwrap_err();
        assert!(error.contains("did not confirm"));
        let (uri, body) = rx.recv().await.unwrap();
        assert_eq!(uri.query(), Some("wait=true"));
        let file = b"\r\n\r\ncaf\xe9\r\n--";
        assert!(body.windows(file.len()).any(|window| window == file));
        server.abort();
    }

    #[test]
    fn discord_filenames_are_ascii_unique_and_bounded() {
        let mut used = HashSet::new();
        let mut next_suffix = HashMap::new();
        assert_eq!(
            normalize_discord_filename("报告.pdf", &mut used, &mut next_suffix),
            "attachment.pdf"
        );
        assert_eq!(
            normalize_discord_filename("report.pdf", &mut used, &mut next_suffix),
            "report.pdf"
        );
        assert_eq!(
            normalize_discord_filename("report.pdf", &mut used, &mut next_suffix),
            "report-2.pdf"
        );

        let long = format!("{}.txt", "a".repeat(200));
        let normalized = normalize_discord_filename(&long, &mut used, &mut next_suffix);
        assert!(normalized.len() <= 100);
        assert!(normalized.ends_with(".txt"));
    }

    #[test]
    fn code_block_preview_is_bounded_and_fence_safe() {
        let block = code_block_preview("hello ``` world", 100).expect("preview");
        assert!(block.chars().count() <= 100);
        assert!(block.starts_with("````\n"));

        let adversarial = "`".repeat(500);
        assert!(code_block_preview(&adversarial, 100).is_none());
    }

    #[test]
    fn discord_plan_uploads_and_previews_text_attachments() {
        let parts = forward_parts(vec![attachment(
            "note.txt",
            "text/plain",
            b"hello attachment",
        )]);
        let plan = build_discord_forward_plan(
            &parts,
            "rcpt@example.com",
            "Attachment test",
            "Email Proxy",
            true,
        )
        .expect("plan");

        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.batches.len(), 1);
        assert_eq!(plan.batches[0].file_indices, vec![0]);
        let payload = &plan.batches[0].payload;
        assert_eq!(payload["attachments"][0]["id"], 0);
        assert_eq!(payload["attachments"][0]["filename"], "note.txt");

        let fields = payload["embeds"][0]["fields"].as_array().expect("fields");
        assert!(fields.iter().any(|field| {
            field["name"] == "note.txt"
                && field["value"]
                    .as_str()
                    .is_some_and(|value| value.contains("hello attachment"))
        }));
    }

    #[test]
    fn discord_plan_attaches_binary_without_inline_preview() {
        let parts = forward_parts(vec![attachment(
            "blob.bin",
            "application/octet-stream",
            &[0, 159, 146, 150],
        )]);
        let plan = build_discord_forward_plan(
            &parts,
            "rcpt@example.com",
            "Attachment test",
            "Email Proxy",
            true,
        )
        .expect("plan");

        let payload = &plan.batches[0].payload;
        assert_eq!(payload["attachments"][0]["filename"], "blob.bin");
        let fields = payload["embeds"][0]["fields"].as_array().expect("fields");
        assert!(!fields.iter().any(|field| field["name"] == "blob.bin"));
    }

    #[test]
    fn no_store_refuses_to_drop_attachments_that_do_not_fit() {
        let attachments: Vec<mime::AttachmentData> = (0..21)
            .map(|index| attachment(&format!("file-{index}.txt"), "text/plain", b"x"))
            .collect();
        let parts = forward_parts(attachments);

        let error = build_discord_forward_plan(
            &parts,
            "rcpt@example.com",
            "Attachment test",
            "Email Proxy",
            true,
        )
        .expect_err("no-store plan must fail when an attachment is omitted");
        assert!(error.contains("keeping the message in the inbox"));

        let plan = build_discord_forward_plan(
            &parts,
            "rcpt@example.com",
            "Attachment test",
            "Email Proxy",
            false,
        )
        .expect("stored-copy plan may continue with a notice");
        assert_eq!(plan.batches.len(), 2);
        assert_eq!(plan.batches[0].payload["attachments"][0]["id"], 0);
        assert_eq!(plan.batches[1].payload["attachments"][0]["id"], 0);
        for batch in &plan.batches {
            assert_eq!(
                batch.payload["allowed_mentions"]["parse"],
                Value::Array(Vec::new())
            );
        }
        let fields = plan.batches[0].payload["embeds"][0]["fields"]
            .as_array()
            .expect("fields");
        assert!(fields.iter().any(|field| field["name"] == "Not uploaded"));
    }

    #[test]
    fn discord_embeds_stay_within_documented_limits() {
        let attachments: Vec<mime::AttachmentData> = (0..10)
            .map(|index| {
                attachment(
                    &format!("{}-{index}.txt", "a".repeat(200)),
                    "text/plain",
                    &vec![b'x'; 5000],
                )
            })
            .collect();
        let parts = forward_parts(attachments);
        let plan = build_discord_forward_plan(
            &parts,
            "rcpt@example.com",
            &"t".repeat(400),
            "Email Proxy",
            true,
        )
        .expect("plan");

        for batch in &plan.batches {
            for embed in batch.payload["embeds"].as_array().expect("embeds") {
                let mut total = 0usize;
                total += embed["title"].as_str().unwrap_or("").chars().count();
                total += embed["description"].as_str().unwrap_or("").chars().count();
                total += embed["footer"]["text"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .count();
                assert!(embed["title"].as_str().unwrap_or("").chars().count() <= 256);
                assert!(embed["description"].as_str().unwrap_or("").chars().count() <= 4096);
                if let Some(fields) = embed["fields"].as_array() {
                    assert!(fields.len() <= 25);
                    for field in fields {
                        let name = field["name"].as_str().expect("field name");
                        let value = field["value"].as_str().expect("field value");
                        assert!(!name.is_empty());
                        assert!(!value.is_empty());
                        assert!(name.chars().count() <= 256);
                        assert!(value.chars().count() <= 1024);
                        total += name.chars().count() + value.chars().count();
                    }
                }
                assert!(
                    total <= DISCORD_EMBED_TOTAL_CHARS,
                    "embed uses {total} chars"
                );
            }
        }
    }

    #[test]
    fn embed_trim_guard_enforces_the_aggregate_limit() {
        let mut embed = DiscordEmbed::new("t".repeat(1000), "f".repeat(1000));
        embed.description = "d".repeat(10000);
        for index in 0..40 {
            embed.push_field(&format!("field-{index}"), &"v".repeat(2000), false);
        }
        embed.trim_to_limit();
        assert!(embed.char_count() <= DISCORD_EMBED_TOTAL_CHARS);
    }

    #[test]
    fn retry_after_values_are_finite_and_bounded() {
        assert_eq!(parse_retry_after(br#"{"retry_after":1.5}"#), Some(1.5));
        assert_eq!(parse_retry_after(br#"{"retry_after":"0.25"}"#), Some(0.25));
        assert_eq!(parse_retry_after(br#"{"retry_after":-1}"#), None);
        assert_eq!(parse_retry_after(br#"{"retry_after":3}"#), None);
        assert_eq!(parse_retry_after(br#"{"retry_after":"NaN"}"#), None);
        assert_eq!(parse_retry_after(br#"{"retry_after":"inf"}"#), None);
        assert_eq!(parse_retry_after(br#"{}"#), None);
    }

    #[test]
    fn discord_mime_types_are_validated_before_upload() {
        assert_eq!(
            discord_mime_type("text/plain; charset=utf-8"),
            Some("text/plain".to_string())
        );
        assert_eq!(discord_mime_type("not-a-mime"), None);
        assert_eq!(discord_mime_type("text/plain\r\nX-Injected: yes"), None);
        assert_eq!(discord_mime_type("text/"), None);
    }

    #[test]
    fn joined_names_preserves_content_when_truncating() {
        let names = vec!["first".to_string(), "second".repeat(20)];
        let joined = joined_names(&names, 20);
        assert!(joined.starts_with("first"));
        assert!(joined.chars().count() <= 20);

        let names = vec!["only".repeat(30)];
        let joined = joined_names(&names, 10);
        assert!(!joined.starts_with(' '));
        assert!(joined.ends_with('…'));
        assert!(joined.chars().count() <= 10);

        let names = vec!["a".to_string(), "b".repeat(100)];
        let joined = joined_names(&names, 8);
        assert!(joined.starts_with('a'));
        assert!(joined.ends_with('…'));
        assert!(joined.chars().count() <= 8);

        let names = vec!["a".to_string(), "b".repeat(100), "c".to_string()];
        let joined = joined_names(&names, 30);
        assert!(joined.ends_with("(+1 more)"));
        assert!(joined.chars().count() <= 30);

        let names = vec![
            "alpha.txt".to_string(),
            "beta.txt".to_string(),
            "gamma.txt".to_string(),
        ];
        let joined = joined_names(&names, 21);
        assert!(joined.ends_with('…'));
        assert!(joined.chars().count() <= 21);
    }

    #[test]
    fn discord_file_packing_honors_count_byte_and_file_limits() {
        let mib = 1024 * 1024;
        let file = |index: usize, size: usize| DiscordFile {
            source_index: index,
            filename: format!("file-{index}.bin"),
            content_type: "application/octet-stream".to_string(),
            size,
        };

        let files = vec![file(0, 15 * mib), file(1, 15 * mib), file(2, 15 * mib)];
        let (batches, omitted) = pack_discord_files(&files);
        assert_eq!(batches, vec![vec![0], vec![1]]);
        assert_eq!(omitted, vec![2]);

        let files = vec![file(0, 20 * mib)];
        let (batches, omitted) = pack_discord_files(&files);
        assert!(batches.is_empty());
        assert_eq!(omitted, vec![0]);
    }

    #[test]
    fn text_previews_are_bounded_before_allocation() {
        let huge = "a".repeat(1024 * 1024);
        let preview = previewable_text(huge.as_bytes()).expect("text preview");
        assert!(preview.len() <= DISCORD_PREVIEW_SCAN_BYTES);

        let with_late_backticks = format!("{}```````", "a".repeat(2000));
        let block = code_block_preview(&with_late_backticks, 100).expect("preview");
        assert!(block.starts_with("```\n"));
        assert!(block.chars().count() <= 100);
    }

    #[test]
    fn mime_filename_cap_preserves_the_extension() {
        let long = format!("{}.txt", "a".repeat(200));
        let sanitized = mime::sanitize_filename(&long);
        assert!(sanitized.ends_with(".txt"));
        assert!(sanitized.chars().count() <= 160);
        assert_eq!(mime::sanitize_filename("///"), "attachment.bin");
    }

    #[test]
    fn previewable_text_rejects_binary_after_an_ascii_prefix() {
        let mut bytes = b"hello world".to_vec();
        bytes.extend(vec![0xFF; 100]);
        assert!(previewable_text(&bytes).is_none());
    }

    #[test]
    fn utf8_boundary_backoff_is_capped() {
        let mut bytes = vec![b'a'; 100];
        bytes.extend(vec![0x80; DISCORD_PREVIEW_SCAN_BYTES]);
        assert!(previewable_text(&bytes).is_none());

        let mut valid = vec![b'a'; DISCORD_PREVIEW_SCAN_BYTES - 1];
        valid.extend_from_slice("é".as_bytes());
        let preview = previewable_text(&valid).expect("valid UTF-8 prefix");
        assert_eq!(preview.len(), DISCORD_PREVIEW_SCAN_BYTES - 1);
    }

    #[test]
    fn discord_filename_dedup_tracks_a_counter_per_base() {
        let mut used = HashSet::new();
        let mut next_suffix = HashMap::new();
        for _ in 0..1000 {
            let _ = normalize_discord_filename("same.txt", &mut used, &mut next_suffix);
        }
        assert_eq!(used.len(), 1000);
    }

    #[test]
    fn discord_status_errors_are_explicit() {
        assert!(discord_status_failure(413).unwrap().contains("HTTP 413"));
        assert!(
            discord_status_failure(404)
                .unwrap()
                .contains("check webhook URL")
        );
        assert_eq!(discord_status_failure(200), None);
        assert!(
            discord_status_failure(204)
                .unwrap()
                .contains("did not confirm")
        );
        assert!(discord_status_failure(500).unwrap().contains("HTTP 500"));
    }
}
