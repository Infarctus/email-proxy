use super::*;

impl Store {
    // ---- Email Forwarding Verification & Permanent Refusals ----

    pub fn canonical_email(email: &str) -> String {
        email.trim().to_ascii_lowercase()
    }

    pub fn is_valid_verify_token_format(token: &str) -> bool {
        token.len() == VERIFY_TOKEN_STR_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }

    fn generate_verify_token() -> String {
        let mut bytes = [0u8; VERIFY_TOKEN_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn hash_verify_token(token: &str) -> String {
        let digest = digest::digest(&digest::SHA256, token.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in digest.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn is_email_refused_conn(
        conn: &Connection,
        email_canonical: &str,
    ) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM forward_email_refusals WHERE email_canonical = ?1",
                params![email_canonical],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub(super) fn is_email_verified_for_user_conn(
        conn: &Connection,
        user_id: &str,
        email: &str,
    ) -> Result<bool, rusqlite::Error> {
        let canonical = Self::canonical_email(email);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.user_id = ?1
                   AND v.email_canonical = ?2
                   AND v.verified_at IS NOT NULL
                   AND r.email_canonical IS NULL",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub(super) fn load_verified_emails_conn(
        conn: &Connection,
        user_id: &str,
    ) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(
            "SELECT v.email_canonical
             FROM forward_email_verifications v
             LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
             WHERE v.user_id = ?1
               AND v.verified_at IS NOT NULL
               AND r.email_canonical IS NULL",
        )?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
        rows.collect()
    }

    pub fn is_email_verified_for_user(
        &self,
        user_id: &str,
        email: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn();
        Ok(Self::is_email_verified_for_user_conn(
            &conn, user_id, email,
        )?)
    }

    pub fn is_user_configured_forward_email(
        &self,
        user_id: &str,
        raw_email: &str,
    ) -> Result<Option<String>, StoreError> {
        let valid = Self::validate_forward_email(raw_email, &self.config.mail_domain)?;
        let canonical = Self::canonical_email(&valid);
        let conn = self.lock_conn();
        let from_default: Option<String> = conn
            .query_row(
                "SELECT default_forward_email
                 FROM user_settings
                 WHERE user_id = ?1
                   AND default_forward_email IS NOT NULL
                   AND LOWER(default_forward_email) = ?2",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?;
        if from_default.is_some() {
            return Ok(from_default);
        }
        let from_override: Option<String> = if self.config.auth.mode
            == crate::config::AuthMode::None
            && user_id == self.config.auth.anonymous_user_id
        {
            conn.query_row(
                "SELECT forward_email_override
                 FROM addresses
                 WHERE (owner_id = ?1 OR (owner_id IS NULL AND lock_password_hash IS NOT NULL))
                   AND forward_email_override IS NOT NULL
                   AND LOWER(forward_email_override) = ?2
                 LIMIT 1",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?
        } else {
            conn.query_row(
                "SELECT forward_email_override
                 FROM addresses
                 WHERE owner_id = ?1
                   AND forward_email_override IS NOT NULL
                   AND LOWER(forward_email_override) = ?2
                 LIMIT 1",
                params![user_id, canonical],
                |r| r.get(0),
            )
            .optional()?
        };
        Ok(from_override)
    }

    /// Prepare a per-account verification token for `raw_email`.
    /// Enforces cooldown and daily cap BEFORE checking global refusals so
    /// refused addresses cannot be distinguished from pending ones.
    pub fn prepare_email_verification(
        &self,
        user_id: &str,
        raw_email: &str,
        now: i64,
    ) -> Result<VerifyPrep, StoreError> {
        let email_display = Self::validate_forward_email(raw_email, &self.config.mail_domain)?;
        let canonical = Self::canonical_email(&email_display);
        let day_key = Self::day_key(now);

        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let existing: Option<(Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT verified_at, token_created_at
                 FROM forward_email_verifications
                 WHERE user_id = ?1 AND email_canonical = ?2",
                params![user_id, canonical],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let refused = Self::is_email_refused_conn(&tx, &canonical)?;

        if let Some((Some(_), _)) = existing
            && !refused
        {
            tx.commit()?;
            return Ok(VerifyPrep::AlreadyVerified);
        }

        if let Some((_, Some(created_at))) = existing {
            let elapsed = now.saturating_sub(created_at);
            if elapsed < VERIFY_RESEND_COOLDOWN_SECS {
                let wait = (VERIFY_RESEND_COOLDOWN_SECS - elapsed).max(1);
                tx.commit()?;
                return Err(StoreError::VerifyCooldown(wait));
            }
        }

        let used: i64 = tx
            .query_row(
                "SELECT count FROM user_verify_usage WHERE user_id = ?1 AND day_key = ?2",
                params![user_id, day_key],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if used as usize >= self.config.max_verify_emails_per_user_per_day {
            tx.commit()?;
            return Err(StoreError::VerifyLimitReached);
        }

        tx.execute(
            "INSERT INTO user_verify_usage (user_id, day_key, count)
             VALUES (?1, ?2, 1)
             ON CONFLICT(user_id, day_key) DO UPDATE SET count = count + 1",
            params![user_id, day_key],
        )?;

        if refused {
            // Record cooldown timestamp identically to a real send without creating a usable token.
            tx.execute(
                "INSERT INTO forward_email_verifications
                    (user_id, email_canonical, email_display, verified_at, token_hash, token_created_at, token_expires_at)
                 VALUES (?1, ?2, ?3, NULL, NULL, ?4, NULL)
                 ON CONFLICT(user_id, email_canonical) DO UPDATE SET
                    email_display = excluded.email_display,
                    verified_at = NULL,
                    token_hash = NULL,
                    token_created_at = excluded.token_created_at,
                    token_expires_at = NULL",
                params![user_id, canonical, email_display, now],
            )?;
            tx.commit()?;
            return Ok(VerifyPrep::SuppressedRefused);
        }

        let token = Self::generate_verify_token();
        let token_hash = Self::hash_verify_token(&token);
        let expires_at = now.saturating_add(self.config.verify_token_ttl_secs);

        tx.execute(
            "INSERT INTO forward_email_verifications
                (user_id, email_canonical, email_display, verified_at, token_hash, token_created_at, token_expires_at)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)
             ON CONFLICT(user_id, email_canonical) DO UPDATE SET
                email_display = excluded.email_display,
                verified_at = NULL,
                token_hash = excluded.token_hash,
                token_created_at = excluded.token_created_at,
                token_expires_at = excluded.token_expires_at",
            params![user_id, canonical, email_display, token_hash, now, expires_at],
        )?;
        tx.commit()?;

        Ok(VerifyPrep::SendToken {
            token,
            token_hash,
            email_display,
            day_key,
        })
    }

    /// Roll back a failed background confirmation send without clobbering any newer token.
    pub fn rollback_verify_send(&self, user_id: &str, token_hash: &str, day_key: i64) {
        let mut conn = self.lock_conn();
        let Ok(tx) = conn.transaction() else {
            return;
        };
        let _ = tx.execute(
            "UPDATE user_verify_usage
             SET count = MAX(count - 1, 0)
             WHERE user_id = ?1 AND day_key = ?2",
            params![user_id, day_key],
        );
        let _ = tx.execute(
            "DELETE FROM user_verify_usage
             WHERE user_id = ?1 AND day_key = ?2 AND count <= 0",
            params![user_id, day_key],
        );
        let _ = tx.execute(
            "UPDATE forward_email_verifications
             SET token_hash = NULL, token_created_at = NULL, token_expires_at = NULL
             WHERE user_id = ?1 AND token_hash = ?2 AND verified_at IS NULL",
            params![user_id, token_hash],
        );
        let _ = tx.commit();
    }

    pub fn lookup_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<Option<PendingVerificationInfo>, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(None);
        }
        let token_hash = Self::hash_verify_token(token);
        let conn = self.lock_conn();
        let email_display: Option<String> = conn
            .query_row(
                "SELECT v.email_display
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.token_hash = ?1
                   AND v.verified_at IS NULL
                   AND v.token_expires_at > ?2
                   AND r.email_canonical IS NULL",
                params![token_hash, now],
                |r| r.get(0),
            )
            .optional()?;
        Ok(email_display.map(|email_display| PendingVerificationInfo { email_display }))
    }

    pub fn confirm_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<VerifyDecisionOutcome, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        }
        let token_hash = Self::hash_verify_token(token);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT v.user_id, v.email_canonical, v.email_display
                 FROM forward_email_verifications v
                 LEFT JOIN forward_email_refusals r ON r.email_canonical = v.email_canonical
                 WHERE v.token_hash = ?1
                   AND v.verified_at IS NULL
                   AND v.token_expires_at > ?2
                   AND r.email_canonical IS NULL",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let Some((user_id, email_canonical, email_display)) = row else {
            tx.commit()?;
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        };

        tx.execute(
            "UPDATE forward_email_verifications
             SET verified_at = ?1, token_hash = NULL, token_expires_at = NULL
             WHERE user_id = ?2 AND email_canonical = ?3",
            params![now, user_id, email_canonical],
        )?;
        tx.commit()?;
        Ok(VerifyDecisionOutcome::Confirmed { email_display })
    }

    pub fn refuse_verification_token(
        &self,
        token: &str,
        now: i64,
    ) -> Result<VerifyDecisionOutcome, StoreError> {
        if !Self::is_valid_verify_token_format(token) {
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        }
        let token_hash = Self::hash_verify_token(token);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT email_canonical, email_display
                 FROM forward_email_verifications
                 WHERE token_hash = ?1
                   AND verified_at IS NULL
                   AND token_expires_at > ?2",
                params![token_hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((email_canonical, email_display)) = row else {
            tx.commit()?;
            return Ok(VerifyDecisionOutcome::InvalidOrExpired);
        };

        tx.execute(
            "INSERT INTO forward_email_refusals (email_canonical, refused_at)
             VALUES (?1, ?2)
             ON CONFLICT(email_canonical) DO NOTHING",
            params![email_canonical, now],
        )?;
        tx.execute(
            "DELETE FROM forward_email_verifications WHERE email_canonical = ?1",
            params![email_canonical],
        )?;
        tx.execute(
            "UPDATE addresses
             SET forward_email_enabled = 0
             WHERE LOWER(forward_email_override) = ?1
                OR (
                    forward_email_override IS NULL
                    AND (
                        owner_id IN (
                            SELECT user_id FROM user_settings WHERE LOWER(default_forward_email) = ?1
                        )
                        OR (
                            owner_id IS NULL
                            AND lock_password_hash IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM user_settings
                                WHERE user_id = ?2 AND LOWER(default_forward_email) = ?1
                            )
                        )
                    )
                )",
            params![email_canonical, self.config.auth.anonymous_user_id],
        )?;
        tx.commit()?;
        Ok(VerifyDecisionOutcome::Refused { email_display })
    }
}
