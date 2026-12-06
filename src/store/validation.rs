use super::*;

impl Store {
    pub fn format_email(&self, local_part: &str) -> String {
        format!("{local_part}@{}", self.config.mail_domain)
    }

    pub(crate) fn is_relay_bounce_local_part(&self, lp: &str) -> bool {
        let base = lp.split_once('+').map(|(b, _)| b).unwrap_or(lp);
        self.config
            .relay_from_local_part_on_domain()
            .is_some_and(|relay_lp| lp == relay_lp || base == relay_lp)
    }

    pub(crate) fn is_reserved_local_part(&self, lp: &str) -> bool {
        let base = lp.split_once('+').map(|(b, _)| b).unwrap_or(lp);
        if RESERVED_LOCAL_PARTS.contains(&lp) || RESERVED_LOCAL_PARTS.contains(&base) {
            return true;
        }
        if self.is_relay_bounce_local_part(lp) {
            return true;
        }
        false
    }

    pub fn normalize_local_part(input: &str, domain: &str) -> Result<String, StoreError> {
        let trimmed = input.trim().to_ascii_lowercase();
        let lp = if let Some((left, right)) = trimmed.split_once('@') {
            if right != domain {
                return Err(StoreError::InvalidLocalPart(format!(
                    "Only @{domain} addresses are supported"
                )));
            }
            left
        } else {
            trimmed.as_str()
        };

        if lp.is_empty() || lp.len() > 64 {
            return Err(StoreError::InvalidLocalPart(
                "Local part must be 1 to 64 characters".to_string(),
            ));
        }
        if lp.starts_with('.') || lp.ends_with('.') || lp.contains("..") {
            return Err(StoreError::InvalidLocalPart(
                "Invalid dots in local part".to_string(),
            ));
        }
        if !lp.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'+' | b'-')
        }) {
            return Err(StoreError::InvalidLocalPart(
                "Only letters, digits, and . _ + - are allowed".to_string(),
            ));
        }

        Ok(lp.to_string())
    }

    pub fn validate_forward_email(input: &str, mail_domain: &str) -> Result<String, StoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err(StoreError::InvalidTarget(
                "Invalid email address length".to_string(),
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        {
            return Err(StoreError::InvalidTarget(
                "Invalid characters in email address".to_string(),
            ));
        }
        let (local, domain_raw) = trimmed
            .split_once('@')
            .ok_or_else(|| StoreError::InvalidTarget("Email must contain '@'".to_string()))?;
        if local.is_empty() || local.len() > 64 || domain_raw.contains('@') {
            return Err(StoreError::InvalidTarget(
                "Invalid email address format".to_string(),
            ));
        }
        let domain = domain_raw.to_ascii_lowercase();
        if domain == mail_domain || domain.ends_with(&format!(".{mail_domain}")) {
            return Err(StoreError::InvalidTarget(format!(
                "Cannot forward to @{mail_domain} (prevents forwarding loops)"
            )));
        }
        if !domain.contains('.')
            || domain.len() > 253
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err(StoreError::InvalidTarget(
                "Invalid destination domain".to_string(),
            ));
        }
        Ok(format!("{local}@{domain}"))
    }

    /// Strict anchored Discord webhook URL validator (SSRF-proof: no IP literals, no query/fragment,
    /// only discord.com / canary.discord.com / ptb.discord.com).
    pub fn validate_discord_webhook(input: &str) -> Result<String, StoreError> {
        let trimmed = input.trim();
        let rest = trimmed.strip_prefix("https://").ok_or_else(|| {
            StoreError::InvalidTarget("Webhook must start with https://".to_string())
        })?;

        if rest.contains('?')
            || rest.contains('#')
            || rest.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(StoreError::InvalidTarget(
                "Webhook URL must not contain query strings, fragments, or whitespace".to_string(),
            ));
        }

        let (host, path) = rest
            .split_once('/')
            .ok_or_else(|| StoreError::InvalidTarget("Invalid Discord webhook URL".to_string()))?;
        let host_lower = host.to_ascii_lowercase();
        if !matches!(
            host_lower.as_str(),
            "discord.com" | "canary.discord.com" | "ptb.discord.com"
        ) {
            return Err(StoreError::InvalidTarget(
                "Webhook host must be discord.com, canary.discord.com, or ptb.discord.com"
                    .to_string(),
            ));
        }

        let trimmed_path = path.strip_suffix('/').unwrap_or(path);
        let parts: Vec<&str> = trimmed_path.split('/').collect();
        if parts.len() != 4 || parts[0] != "api" || parts[1] != "webhooks" {
            return Err(StoreError::InvalidTarget(
                "Webhook path must be /api/webhooks/<id>/<token>".to_string(),
            ));
        }
        let id = parts[2];
        let token = parts[3];
        if !(15..=25).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StoreError::InvalidTarget(
                "Invalid Discord webhook ID".to_string(),
            ));
        }
        if !(30..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(StoreError::InvalidTarget(
                "Invalid Discord webhook token".to_string(),
            ));
        }

        Ok(format!("https://{host_lower}/api/webhooks/{id}/{token}"))
    }

    pub fn mask_discord_webhook(url: &str) -> String {
        if let Some(rest) = url.strip_prefix("https://") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() >= 5 {
                let id = parts[3];
                let id_preview = if id.len() > 6 {
                    format!("{}…{}", &id[..4], &id[id.len() - 2..])
                } else {
                    id.to_string()
                };
                return format!("https://{}/api/webhooks/{id_preview}/••••••••", parts[0]);
            }
        }
        "https://discord.com/api/webhooks/••••••••".to_string()
    }

    pub(super) fn validate_msg_id(msg_id: &str) -> Result<String, StoreError> {
        Uuid::parse_str(msg_id)
            .map(|u| u.to_string())
            .map_err(|_| StoreError::NotFound)
    }
}
