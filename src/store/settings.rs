use super::*;

impl Store {
    fn daily_relay_used_conn(
        conn: &Connection,
        user_id: &str,
        now: i64,
    ) -> Result<usize, rusqlite::Error> {
        let count: i64 = conn
            .query_row(
                "SELECT count FROM user_relay_usage WHERE user_id = ?1 AND day_key = ?2",
                params![user_id, Self::day_key(now)],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(count.max(0) as usize)
    }

    // ---- User Settings ----

    pub fn get_user_settings(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<UserSettingsView, StoreError> {
        let conn = self.lock_conn();
        let (raw_email, raw_webhook) = Self::load_user_defaults_conn(&conn, user_id)?;
        let email = if self.config.enable_email_forwarding {
            raw_email
        } else {
            None
        };
        let default_forward_email_verified = match &email {
            Some(e) => Self::is_email_verified_for_user_conn(&conn, user_id, e)?,
            None => false,
        };
        let webhook = if self.config.enable_discord_forwarding {
            raw_webhook
        } else {
            None
        };
        let daily_relay_used = if self.config.enable_email_forwarding {
            Self::daily_relay_used_conn(&conn, user_id, now)?
        } else {
            0
        };
        Ok(UserSettingsView {
            default_forward_email: email,
            default_forward_email_verified,
            default_forward_webhook_set: webhook.is_some(),
            default_forward_webhook_masked: webhook.as_deref().map(Self::mask_discord_webhook),
            smtp_relay_configured: self.config.is_relay_active(),
            relay_from: if self.config.enable_email_forwarding {
                self.config.default_relay_from()
            } else {
                String::new()
            },
            daily_relay_used,
            daily_relay_limit: if self.config.enable_email_forwarding {
                self.config.max_relay_emails_per_user_per_day
            } else {
                0
            },
        })
    }

    pub fn get_user_settings_raw(
        &self,
        user_id: &str,
    ) -> Result<(Option<String>, Option<String>), StoreError> {
        let conn = self.lock_conn();
        Ok(Self::load_user_defaults_conn(&conn, user_id)?)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_user_settings(
        &self,
        user_id: &str,
        default_email: Option<String>,
        clear_email: bool,
        default_webhook: Option<String>,
        clear_webhook: bool,
        now: i64,
    ) -> Result<UserSettingsView, StoreError> {
        let (view, _) = self.update_user_settings_tracking(
            user_id,
            default_email,
            clear_email,
            default_webhook,
            clear_webhook,
            now,
        )?;
        Ok(view)
    }

    /// Updates user settings and returns `(view, email_needing_verification)`, where
    /// `email_needing_verification` is `Some(email)` only when `default_forward_email`
    /// changed to a new canonical address that is not yet verified for `user_id`.
    pub fn update_user_settings_tracking(
        &self,
        user_id: &str,
        default_email: Option<String>,
        clear_email: bool,
        default_webhook: Option<String>,
        clear_webhook: bool,
        now: i64,
    ) -> Result<(UserSettingsView, Option<String>), StoreError> {
        let validated_email = match (clear_email, default_email) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => Some(Some(
                Self::validate_forward_email(&raw, &self.config.mail_domain)?,
            )),
            _ => None, // null/empty without clear_email = unchanged
        };

        let validated_webhook = match (clear_webhook, default_webhook) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => {
                Some(Some(Self::validate_discord_webhook(&raw)?))
            }
            _ => None, // null/empty without clear_webhook = unchanged!
        };

        let email_needing_verification = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let (cur_email, cur_webhook) = Self::load_user_defaults_tx(&tx, user_id)?;
            let prev_canonical = cur_email.as_deref().map(Self::canonical_email);
            let next_email = validated_email.unwrap_or(cur_email);
            let next_webhook = validated_webhook.unwrap_or(cur_webhook);
            let next_canonical = next_email.as_deref().map(Self::canonical_email);

            tx.execute(
                "INSERT INTO user_settings (user_id, default_forward_email, default_forward_webhook, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(user_id) DO UPDATE SET
                   default_forward_email = excluded.default_forward_email,
                   default_forward_webhook = excluded.default_forward_webhook,
                   updated_at = excluded.updated_at",
                params![user_id, next_email, next_webhook, now],
            )?;

            let mut need_verify = None;
            let email_changed = next_canonical != prev_canonical;
            let mut reset_default_email_addrs = false;
            if clear_email {
                reset_default_email_addrs = true;
            } else if email_changed && let Some(ref e) = next_email {
                let verified = Self::is_email_verified_for_user_conn(&tx, user_id, e)?;
                if !verified {
                    reset_default_email_addrs = true;
                    need_verify = Some(e.clone());
                }
            }
            if reset_default_email_addrs {
                if self.config.auth.mode == crate::config::AuthMode::None
                    && user_id == self.config.auth.anonymous_user_id
                {
                    tx.execute(
                        "UPDATE addresses
                         SET forward_email_enabled = 0
                         WHERE (owner_id = ?1 OR (owner_id IS NULL AND lock_password_hash IS NOT NULL))
                           AND forward_email_override IS NULL",
                        params![user_id],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE addresses
                         SET forward_email_enabled = 0
                         WHERE owner_id = ?1 AND forward_email_override IS NULL",
                        params![user_id],
                    )?;
                }
            }

            tx.commit()?;
            need_verify
        };

        let view = self.get_user_settings(user_id, now)?;
        Ok((view, email_needing_verification))
    }

    /// Atomically reserve 1 outbound relay email slot for `user_id` today.
    /// Returns `Ok(Some(day_key))` if reserved, `Ok(None)` if daily limit is already reached.
    pub fn reserve_relay_quota(&self, user_id: &str, now: i64) -> Result<Option<i64>, StoreError> {
        let limit = self.config.max_relay_emails_per_user_per_day as i64;
        if limit <= 0 {
            return Ok(None);
        }
        let day_key = Self::day_key(now);
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO user_relay_usage (user_id, day_key, count)
             VALUES (?1, ?2, 0)
             ON CONFLICT(user_id, day_key) DO NOTHING",
            params![user_id, day_key],
        )?;
        let updated = tx.execute(
            "UPDATE user_relay_usage
             SET count = count + 1
             WHERE user_id = ?1 AND day_key = ?2 AND count < ?3",
            params![user_id, day_key, limit],
        )?;
        tx.commit()?;
        Ok((updated > 0).then_some(day_key))
    }

    /// Refund 1 reserved outbound relay email slot for the exact `day_key` that was charged.
    pub fn refund_relay_quota(&self, user_id: &str, day_key: i64) {
        let conn = self.lock_conn();
        let _ = conn.execute(
            "UPDATE user_relay_usage
             SET count = MAX(0, count - 1)
             WHERE user_id = ?1 AND day_key = ?2",
            params![user_id, day_key],
        );
    }
}
