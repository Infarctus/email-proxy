//! Lightweight in-process operational metrics.
//!
//! Counters live in a shared `Arc` so the SMTP server, the HTTP layer and the
//! forwarder all update the same values without any additional dependency.
//! Storage figures are *not* tracked here: they are read from the database at
//! scrape time (see [`Store::storage_totals`](crate::store::Store::storage_totals)).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Cloneable handle to the process-wide metrics counters.
#[derive(Clone, Default)]
pub struct Metrics {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    // SMTP connections.
    smtp_active_connections: AtomicU64,
    smtp_connections_total: AtomicU64,
    smtp_connections_rejected_global_total: AtomicU64,
    smtp_connections_rejected_per_ip_total: AtomicU64,

    // SMTP message outcomes.
    smtp_messages_ingested_total: AtomicU64,
    smtp_messages_blackholed_total: AtomicU64,
    smtp_messages_rejected_too_large_total: AtomicU64,
    smtp_messages_rejected_rate_limited_total: AtomicU64,
    smtp_messages_rejected_storage_full_total: AtomicU64,
    smtp_messages_rejected_temp_failure_total: AtomicU64,

    // Forwarding outcomes, split by channel.
    forward_attempts_email_total: AtomicU64,
    forward_successes_email_total: AtomicU64,
    forward_failures_email_total: AtomicU64,
    forward_attempts_discord_total: AtomicU64,
    forward_successes_discord_total: AtomicU64,
    forward_failures_discord_total: AtomicU64,
    forward_spill_to_store_total: AtomicU64,

    // HTTP/SSE.
    sse_active_streams: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    fn saturating_dec(gauge: &AtomicU64) {
        let mut current = gauge.load(Ordering::Relaxed);
        while current > 0 {
            match gauge.compare_exchange_weak(
                current,
                current - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
    }

    // -- SMTP connections ---------------------------------------------------

    pub fn smtp_connection_opened(&self) {
        Self::inc(&self.inner.smtp_connections_total);
        self.inner
            .smtp_active_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn smtp_connection_closed(&self) {
        // Saturating decrement keeps the gauge non-negative even if a guard
        // ever outlives the connection it was created for.
        Self::saturating_dec(&self.inner.smtp_active_connections);
    }

    pub fn smtp_connection_rejected_global(&self) {
        Self::inc(&self.inner.smtp_connections_rejected_global_total);
    }

    pub fn smtp_connection_rejected_per_ip(&self) {
        Self::inc(&self.inner.smtp_connections_rejected_per_ip_total);
    }

    // -- SMTP messages ------------------------------------------------------

    pub fn message_ingested(&self) {
        Self::inc(&self.inner.smtp_messages_ingested_total);
    }

    pub fn message_blackholed(&self) {
        Self::inc(&self.inner.smtp_messages_blackholed_total);
    }

    pub fn message_rejected_too_large(&self) {
        Self::inc(&self.inner.smtp_messages_rejected_too_large_total);
    }

    pub fn message_rejected_rate_limited(&self) {
        Self::inc(&self.inner.smtp_messages_rejected_rate_limited_total);
    }

    pub fn message_rejected_storage_full(&self) {
        Self::inc(&self.inner.smtp_messages_rejected_storage_full_total);
    }

    pub fn message_rejected_temp_failure(&self) {
        Self::inc(&self.inner.smtp_messages_rejected_temp_failure_total);
    }

    // -- Forwarding ---------------------------------------------------------

    pub fn forward_attempted(&self, email: bool) {
        if email {
            Self::inc(&self.inner.forward_attempts_email_total);
        } else {
            Self::inc(&self.inner.forward_attempts_discord_total);
        }
    }

    pub fn forward_succeeded(&self, email: bool) {
        if email {
            Self::inc(&self.inner.forward_successes_email_total);
        } else {
            Self::inc(&self.inner.forward_successes_discord_total);
        }
    }

    pub fn forward_failed(&self, email: bool) {
        if email {
            Self::inc(&self.inner.forward_failures_email_total);
        } else {
            Self::inc(&self.inner.forward_failures_discord_total);
        }
    }

    pub fn forward_spilled_to_store(&self) {
        Self::inc(&self.inner.forward_spill_to_store_total);
    }

    // -- HTTP/SSE -----------------------------------------------------------

    pub fn sse_stream_opened(&self) {
        self.inner
            .sse_active_streams
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn sse_stream_closed(&self) {
        Self::saturating_dec(&self.inner.sse_active_streams);
    }

    /// Render all counters in the Prometheus text exposition format.
    ///
    /// `smtp_up` is `1` while the SMTP task is alive; `storage_msgs` and
    /// `storage_bytes` are read from the database by the caller at scrape time.
    pub fn render_prometheus(
        &self,
        smtp_up: bool,
        storage_msgs: i64,
        storage_bytes: i64,
    ) -> String {
        let inner = &self.inner;
        let mut out = String::with_capacity(4 * 1024);

        metric_header(
            &mut out,
            "email_proxy_smtp_up",
            "gauge",
            "Whether the SMTP listener is alive (1) or has stopped (0).",
        );
        out.push_str(&format!(
            "email_proxy_smtp_up {}\n",
            if smtp_up { 1 } else { 0 }
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_active_connections",
            "gauge",
            "SMTP connections currently being handled.",
        );
        out.push_str(&format!(
            "email_proxy_smtp_active_connections {}\n",
            Self::get(&inner.smtp_active_connections)
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_connections_total",
            "counter",
            "SMTP TCP connections accepted.",
        );
        out.push_str(&format!(
            "email_proxy_smtp_connections_total {}\n",
            Self::get(&inner.smtp_connections_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_connections_rejected_total",
            "counter",
            "SMTP connections rejected by a concurrency limit.",
        );
        out.push_str(&format!(
            "email_proxy_smtp_connections_rejected_total{{reason=\"global_limit\"}} {}\n",
            Self::get(&inner.smtp_connections_rejected_global_total)
        ));
        out.push_str(&format!(
            "email_proxy_smtp_connections_rejected_total{{reason=\"per_ip_limit\"}} {}\n",
            Self::get(&inner.smtp_connections_rejected_per_ip_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_messages_ingested_total",
            "counter",
            "Inbound messages accepted and delivered to at least one recipient.",
        );
        out.push_str(&format!(
            "email_proxy_smtp_messages_ingested_total {}\n",
            Self::get(&inner.smtp_messages_ingested_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_messages_blackholed_total",
            "counter",
            "Inbound messages intentionally discarded (relay bounce or tombstone).",
        );
        out.push_str(&format!(
            "email_proxy_smtp_messages_blackholed_total {}\n",
            Self::get(&inner.smtp_messages_blackholed_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_smtp_messages_rejected_total",
            "counter",
            "Inbound messages rejected, by reason.",
        );
        for (reason, counter) in [
            ("too_large", &inner.smtp_messages_rejected_too_large_total),
            (
                "rate_limited",
                &inner.smtp_messages_rejected_rate_limited_total,
            ),
            (
                "storage_full",
                &inner.smtp_messages_rejected_storage_full_total,
            ),
            (
                "temp_failure",
                &inner.smtp_messages_rejected_temp_failure_total,
            ),
        ] {
            out.push_str(&format!(
                "email_proxy_smtp_messages_rejected_total{{reason=\"{reason}\"}} {}\n",
                Self::get(counter)
            ));
        }

        metric_header(
            &mut out,
            "email_proxy_forward_attempts_total",
            "counter",
            "Forwarding attempts, by channel.",
        );
        out.push_str(&format!(
            "email_proxy_forward_attempts_total{{channel=\"email\"}} {}\n",
            Self::get(&inner.forward_attempts_email_total)
        ));
        out.push_str(&format!(
            "email_proxy_forward_attempts_total{{channel=\"discord\"}} {}\n",
            Self::get(&inner.forward_attempts_discord_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_forward_successes_total",
            "counter",
            "Successful forwards, by channel.",
        );
        out.push_str(&format!(
            "email_proxy_forward_successes_total{{channel=\"email\"}} {}\n",
            Self::get(&inner.forward_successes_email_total)
        ));
        out.push_str(&format!(
            "email_proxy_forward_successes_total{{channel=\"discord\"}} {}\n",
            Self::get(&inner.forward_successes_discord_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_forward_failures_total",
            "counter",
            "Failed forwards, by channel.",
        );
        out.push_str(&format!(
            "email_proxy_forward_failures_total{{channel=\"email\"}} {}\n",
            Self::get(&inner.forward_failures_email_total)
        ));
        out.push_str(&format!(
            "email_proxy_forward_failures_total{{channel=\"discord\"}} {}\n",
            Self::get(&inner.forward_failures_discord_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_forward_spill_to_store_total",
            "counter",
            "Direct forwards that fell back to storing the message in the inbox.",
        );
        out.push_str(&format!(
            "email_proxy_forward_spill_to_store_total {}\n",
            Self::get(&inner.forward_spill_to_store_total)
        ));

        metric_header(
            &mut out,
            "email_proxy_sse_active_streams",
            "gauge",
            "SSE event streams currently open.",
        );
        out.push_str(&format!(
            "email_proxy_sse_active_streams {}\n",
            Self::get(&inner.sse_active_streams)
        ));

        metric_header(
            &mut out,
            "email_proxy_storage_messages_total",
            "gauge",
            "Live messages currently stored.",
        );
        out.push_str(&format!(
            "email_proxy_storage_messages_total {storage_msgs}\n"
        ));

        metric_header(
            &mut out,
            "email_proxy_storage_bytes_total",
            "gauge",
            "Live bytes currently stored.",
        );
        out.push_str(&format!(
            "email_proxy_storage_bytes_total {storage_bytes}\n"
        ));

        out
    }
}

fn metric_header(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str(&format!("# HELP {name} {help}\n"));
    out.push_str(&format!("# TYPE {name} {kind}\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_and_gauges_render_in_prometheus_format() {
        let metrics = Metrics::new();
        metrics.smtp_connection_opened();
        metrics.smtp_connection_opened();
        metrics.smtp_connection_closed();
        metrics.smtp_connection_rejected_global();
        metrics.smtp_connection_rejected_per_ip();
        metrics.message_ingested();
        metrics.message_blackholed();
        metrics.message_rejected_too_large();
        metrics.message_rejected_rate_limited();
        metrics.message_rejected_storage_full();
        metrics.message_rejected_temp_failure();
        metrics.forward_attempted(true);
        metrics.forward_succeeded(true);
        metrics.forward_attempted(false);
        metrics.forward_failed(false);
        metrics.forward_spilled_to_store();
        metrics.sse_stream_opened();

        let text = metrics.render_prometheus(true, 7, 1234);

        assert!(text.contains("# TYPE email_proxy_smtp_up gauge\n"));
        assert!(text.contains("email_proxy_smtp_up 1\n"));
        assert!(text.contains("email_proxy_smtp_active_connections 1\n"));
        assert!(text.contains("email_proxy_smtp_connections_total 2\n"));
        assert!(
            text.contains(
                "email_proxy_smtp_connections_rejected_total{reason=\"global_limit\"} 1\n"
            )
        );
        assert!(
            text.contains(
                "email_proxy_smtp_connections_rejected_total{reason=\"per_ip_limit\"} 1\n"
            )
        );
        assert!(text.contains("email_proxy_smtp_messages_ingested_total 1\n"));
        assert!(text.contains("email_proxy_smtp_messages_blackholed_total 1\n"));
        for reason in ["too_large", "rate_limited", "storage_full", "temp_failure"] {
            assert!(
                text.contains(&format!(
                    "email_proxy_smtp_messages_rejected_total{{reason=\"{reason}\"}} 1\n"
                )),
                "missing rejected reason {reason}"
            );
        }
        assert!(text.contains("email_proxy_forward_attempts_total{channel=\"email\"} 1\n"));
        assert!(text.contains("email_proxy_forward_successes_total{channel=\"email\"} 1\n"));
        assert!(text.contains("email_proxy_forward_attempts_total{channel=\"discord\"} 1\n"));
        assert!(text.contains("email_proxy_forward_failures_total{channel=\"discord\"} 1\n"));
        assert!(text.contains("email_proxy_forward_spill_to_store_total 1\n"));
        assert!(text.contains("email_proxy_sse_active_streams 1\n"));
        assert!(text.contains("email_proxy_storage_messages_total 7\n"));
        assert!(text.contains("email_proxy_storage_bytes_total 1234\n"));
        assert!(!text.contains("NaN"));
    }

    #[test]
    fn gauges_do_not_underflow() {
        let metrics = Metrics::new();
        metrics.smtp_connection_closed();
        metrics.sse_stream_closed();
        let text = metrics.render_prometheus(false, 0, 0);
        assert!(text.contains("email_proxy_smtp_active_connections 0\n"));
        assert!(text.contains("email_proxy_sse_active_streams 0\n"));
        assert!(text.contains("email_proxy_smtp_up 0\n"));
    }
}
