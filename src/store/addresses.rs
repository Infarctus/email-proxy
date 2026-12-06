use super::*;

impl Store {
    pub(super) fn purge_expired_lock_for_local_part(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<Vec<String>, rusqlite::Error> {
        let expired_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM addresses
                 WHERE local_part = ?1
                   AND is_permanent = 0
                   AND locked_until IS NOT NULL
                   AND locked_until <= ?2",
                params![local_part, now],
                |row| row.get(0),
            )
            .optional()?;

        let Some(addr_id) = expired_id else {
            return Ok(Vec::new());
        };

        let mut stmt = tx.prepare("SELECT id FROM messages WHERE address_id = ?1")?;
        let blob_ids: Vec<String> = stmt
            .query_map(params![addr_id], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        tx.execute("DELETE FROM addresses WHERE id = ?1", params![addr_id])?;
        Ok(blob_ids)
    }

    fn check_tombstone_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT former_owner_id, expires_at FROM tombstones WHERE local_part = ?1",
                params![local_part],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((former_owner, expires_at)) = row {
            if expires_at > now && former_owner != user_id {
                return Err(StoreError::Tombstoned);
            }
            if expires_at <= now || former_owner == user_id {
                tx.execute(
                    "DELETE FROM tombstones WHERE local_part = ?1",
                    params![local_part],
                )?;
            }
        }
        Ok(())
    }

    fn check_base_tombstone_readonly_tx(
        tx: &rusqlite::Transaction<'_>,
        base_local_part: &str,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT former_owner_id, expires_at FROM tombstones WHERE local_part = ?1",
                params![base_local_part],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((former_owner, expires_at)) = row
            && expires_at > now
            && former_owner != user_id
        {
            return Err(StoreError::Tombstoned);
        }
        Ok(())
    }

    fn is_tombstoned_active_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<bool, rusqlite::Error> {
        let found: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                params![local_part, now],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub(super) fn is_tombstoned_or_base_tx(
        tx: &rusqlite::Transaction<'_>,
        local_part: &str,
        now: i64,
    ) -> Result<bool, rusqlite::Error> {
        if Self::is_tombstoned_active_tx(tx, local_part, now)? {
            return Ok(true);
        }
        if let Some((base, _)) = local_part.split_once('+')
            && !base.is_empty()
            && Self::is_tombstoned_active_tx(tx, base, now)?
        {
            return Ok(true);
        }
        Ok(false)
    }

    // ---- Permanent & Temporary Address Management ----

    #[allow(clippy::too_many_arguments)]
    fn build_address_view(
        &self,
        local_part: String,
        is_permanent: bool,
        locked: bool,
        owned_by_me: bool,
        owner_name: Option<String>,
        created_at: i64,
        locked_until: Option<i64>,
        extensions: i64,
        message_count: i64,
        unread_count: i64,
        forward_email_enabled: bool,
        forward_webhook_enabled: bool,
        forward_keep_copy: bool,
        forward_email_override: Option<String>,
        forward_webhook_override: Option<String>,
        user_default_email: Option<&str>,
        user_default_webhook: Option<&str>,
        effective_email_verified: bool,
        last_forward_at: Option<i64>,
        last_forward_error: Option<String>,
    ) -> AddressView {
        let email_feature = self.config.enable_email_forwarding;
        let discord_feature = self.config.enable_discord_forwarding;
        let any_feature = self.config.any_forwarding_enabled();

        let email_override = if owned_by_me && email_feature {
            forward_email_override
        } else {
            None
        };
        let effective_email = if owned_by_me && email_feature {
            email_override
                .clone()
                .or_else(|| user_default_email.map(str::to_string))
        } else {
            None
        };
        let eff_email_verified =
            owned_by_me && email_feature && effective_email.is_some() && effective_email_verified;

        let effective_webhook_raw = if owned_by_me && discord_feature {
            forward_webhook_override.as_deref().or(user_default_webhook)
        } else {
            None
        };
        let webhook_override_masked = if owned_by_me && discord_feature {
            forward_webhook_override
                .as_deref()
                .map(Self::mask_discord_webhook)
        } else {
            None
        };
        let effective_webhook_masked = effective_webhook_raw.map(Self::mask_discord_webhook);

        AddressView {
            email: self.format_email(&local_part),
            local_part,
            is_permanent,
            locked,
            owned_by_me,
            owner_name: if locked || is_permanent {
                owner_name
            } else {
                None
            },
            created_at,
            locked_until: if is_permanent {
                None
            } else if locked {
                locked_until
            } else {
                None
            },
            extensions,
            message_count,
            unread_count,
            forward_email_enabled: owned_by_me
                && email_feature
                && forward_email_enabled
                && eff_email_verified,
            forward_webhook_enabled: owned_by_me && discord_feature && forward_webhook_enabled,
            forward_keep_copy: owned_by_me && any_feature && forward_keep_copy,
            forward_email_override: email_override,
            forward_webhook_override_set: owned_by_me
                && discord_feature
                && forward_webhook_override.is_some(),
            forward_webhook_override_masked: webhook_override_masked,
            effective_forward_email: effective_email,
            effective_forward_email_verified: eff_email_verified,
            effective_forward_webhook_set: effective_webhook_raw.is_some(),
            effective_forward_webhook_masked: effective_webhook_masked,
            last_forward_at: if owned_by_me && any_feature {
                last_forward_at
            } else {
                None
            },
            last_forward_error: if owned_by_me && any_feature {
                last_forward_error
            } else {
                None
            },
        }
    }

    fn check_permanent_limit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        user_id: &str,
    ) -> Result<(), StoreError> {
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM addresses WHERE owner_id = ?1 AND is_permanent = 1",
            params![user_id],
            |row| row.get(0),
        )?;
        if (count as usize) >= self.config.max_permanent_per_user {
            return Err(StoreError::PermanentLimitReached);
        }
        Ok(())
    }

    fn check_user_lock_limit_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        user_id: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let count: i64 = if self.config.auth.mode == crate::config::AuthMode::None {
            tx.query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE owner_id IS NULL AND is_permanent = 0
                   AND lock_password_hash IS NOT NULL
                   AND locked_until IS NOT NULL AND locked_until > ?1",
                params![now],
                |row| row.get(0),
            )?
        } else {
            tx.query_row(
                "SELECT COUNT(*) FROM addresses
                 WHERE owner_id = ?1 AND is_permanent = 0
                   AND locked_until IS NOT NULL AND locked_until > ?2",
                params![user_id, now],
                |row| row.get(0),
            )?
        };
        if (count as usize) >= self.config.max_locks_per_user {
            return Err(StoreError::LockLimitReached);
        }
        Ok(())
    }

    pub fn create_permanent_address(
        &self,
        user_id: &str,
        user_name: &str,
        custom_local_part: Option<&str>,
        format: &str,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        if !self.config.permanent_slots_enabled() {
            return Err(StoreError::PermanentDisabled);
        }
        let (lp, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            self.check_permanent_limit_tx(&tx, user_id)?;

            let lp = if let Some(raw) = custom_local_part.filter(|s| !s.trim().is_empty()) {
                let normalized = Self::normalize_local_part(raw, &self.config.mail_domain)?;
                if normalized.contains('+') {
                    return Err(StoreError::InvalidLocalPart(
                        "Permanent addresses cannot contain '+' (use base+tag automatically once created)".to_string(),
                    ));
                }
                if self.is_reserved_local_part(&normalized) {
                    return Err(StoreError::ReservedLocalPart(normalized));
                }
                normalized
            } else {
                let mut chosen = None;
                for _ in 0..16 {
                    let candidate = match format {
                        "short" => random_short_id(8),
                        _ => Uuid::new_v4().to_string(),
                    };
                    let exists: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM addresses WHERE local_part = ?1",
                            params![candidate],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let tombstoned: Option<i64> = tx
                        .query_row(
                            "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                            params![candidate, now],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if exists.is_none() && tombstoned.is_none() {
                        chosen = Some(candidate);
                        break;
                    }
                }
                chosen.ok_or_else(|| {
                    StoreError::InvalidLocalPart("Failed to generate unique address".to_string())
                })?
            };

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            let existing: Option<(i64, Option<String>, i64)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            match existing {
                Some((_, Some(ref owner), _)) if owner != user_id => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                Some((id, Some(_), is_perm_i)) => {
                    if is_perm_i == 0 {
                        tx.execute(
                            "UPDATE addresses
                             SET is_permanent = 1,
                                 locked_until = NULL,
                                 owner_name = ?1,
                                 last_activity_at = ?2,
                                 forward_keep_copy = CASE
                                     WHEN forward_email_enabled = 0 AND forward_webhook_enabled = 0 THEN 0
                                     ELSE forward_keep_copy
                                 END
                             WHERE id = ?3",
                            params![user_name, now, id],
                        )?;
                        // Bump existing messages to permanent 7d/24h TTLs
                        tx.execute(
                            "UPDATE messages
                             SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                             WHERE address_id = ?3 AND expires_at > ?4",
                            params![
                                self.config.permanent_unread_ttl_secs,
                                self.config.permanent_read_ttl_secs,
                                id,
                                now
                            ],
                        )?;
                    }
                }
                Some((id, None, _)) => {
                    tx.execute(
                        "UPDATE addresses
                         SET owner_id = ?1, owner_name = ?2, is_permanent = 1, locked_until = NULL,
                             forward_keep_copy = 0, last_activity_at = ?3
                         WHERE id = ?4 AND owner_id IS NULL",
                        params![user_id, user_name, now, id],
                    )?;
                    tx.execute(
                        "UPDATE messages
                         SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                         WHERE address_id = ?3 AND expires_at > ?4",
                        params![
                            self.config.permanent_unread_ttl_secs,
                            self.config.permanent_read_ttl_secs,
                            id,
                            now
                        ],
                    )?;
                }
                None => {
                    tx.execute(
                        "INSERT INTO addresses (
                            local_part, owner_id, owner_name, created_at, last_activity_at,
                            locked_until, extensions, is_permanent, forward_keep_copy
                         ) VALUES (?1, ?2, ?3, ?4, ?4, NULL, 0, 1, 0)",
                        params![lp, user_id, user_name, now],
                    )?;
                }
            }

            tx.commit()?;
            (lp, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox(user_id, &lp, now)?;
        Ok(view)
    }

    pub fn promote_to_permanent(
        &self,
        user_id: &str,
        user_name: &str,
        raw_local_part: &str,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        if !self.config.permanent_slots_enabled() {
            return Err(StoreError::PermanentDisabled);
        }
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if lp.contains('+') {
            return Err(StoreError::InvalidLocalPart(
                "Permanent addresses cannot contain '+'".to_string(),
            ));
        }
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            let row: Option<(i64, Option<String>, i64)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;

            let Some((id, owner_id, is_perm_i)) = row else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::LockedByOther);
            }

            if is_perm_i == 0 {
                self.check_permanent_limit_tx(&tx, user_id)?;
                tx.execute(
                    "UPDATE addresses
                     SET is_permanent = 1,
                         locked_until = NULL,
                         owner_name = ?1,
                         last_activity_at = ?2,
                         forward_keep_copy = CASE
                             WHEN forward_email_enabled = 0 AND forward_webhook_enabled = 0 THEN 0
                             ELSE forward_keep_copy
                         END
                     WHERE id = ?3",
                    params![user_name, now, id],
                )?;
                tx.execute(
                    "UPDATE messages
                     SET unread_ttl_secs = ?1, read_ttl_secs = ?2
                     WHERE address_id = ?3 AND expires_at > ?4",
                    params![
                        self.config.permanent_unread_ttl_secs,
                        self.config.permanent_read_ttl_secs,
                        id,
                        now
                    ],
                )?;
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox(user_id, &lp, now)?;
        Ok(view)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn update_address_forwarding(
        &self,
        user_id: &str,
        raw_local_part: &str,
        patch: ForwardingPatch,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let (view, _) =
            self.update_address_forwarding_tracking(user_id, raw_local_part, patch, password, now)?;
        Ok(view)
    }

    /// Updates per-address forwarding settings and returns `(view, email_needing_verification)`
    /// where `email_needing_verification` is `Some(email)` only when `forward_email_override`
    /// changed to a new canonical address that is not yet verified for `user_id`.
    pub fn update_address_forwarding_tracking(
        &self,
        user_id: &str,
        raw_local_part: &str,
        patch: ForwardingPatch,
        password: Option<&str>,
        now: i64,
    ) -> Result<(AddressView, Option<String>), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;

        let validated_email_ov = match (patch.clear_email_override, patch.forward_email_override) {
            (true, _) => Some(None),
            (false, Some(raw)) if !raw.trim().is_empty() => Some(Some(
                Self::validate_forward_email(&raw, &self.config.mail_domain)?,
            )),
            _ => None, // null/empty without clear_email_override => unchanged
        };

        let validated_webhook_ov =
            match (patch.clear_webhook_override, patch.forward_webhook_override) {
                (true, _) => Some(None),
                (false, Some(raw)) if !raw.trim().is_empty() => {
                    Some(Some(Self::validate_discord_webhook(&raw)?))
                }
                _ => None, // null/empty without clear_webhook_override => unchanged
            };

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let (to_unlink, email_needing_verification) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<ForwardSettingsRow> = tx
                .query_row(
                    "SELECT id, owner_id, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            lock_password_hash
                     FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                id,
                owner_id,
                cur_email_en_i,
                cur_webhook_en_i,
                cur_keep_copy_i,
                cur_email_ov,
                cur_webhook_ov,
                lock_hash,
            )) = row
            else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            if let Some(hash) = lock_hash.as_deref() {
                if verified_hash.as_deref() != Some(hash) {
                    self.check_password_gate(&lp, hash, password, now)?;
                }
            } else if owner_id.as_deref() != Some(user_id) {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::LockedByOther);
            }

            let cur_email_en = cur_email_en_i != 0;
            let cur_webhook_en = cur_webhook_en_i != 0;
            let prev_ov_canonical = cur_email_ov.as_deref().map(Self::canonical_email);

            let next_keep_copy = patch.forward_keep_copy.unwrap_or(cur_keep_copy_i != 0);
            let next_email_ov = validated_email_ov.unwrap_or(cur_email_ov);
            let next_webhook_ov = validated_webhook_ov.unwrap_or(cur_webhook_ov);
            let next_ov_canonical = next_email_ov.as_deref().map(Self::canonical_email);
            let email_ov_changed = next_ov_canonical != prev_ov_canonical;

            let (def_email, def_webhook) = Self::load_user_defaults_tx(&tx, user_id)?;
            let eff_email = next_email_ov.as_deref().or(def_email.as_deref());
            let eff_webhook = next_webhook_ov.as_deref().or(def_webhook.as_deref());

            let eff_email_verified = match eff_email {
                Some(e) => Self::is_email_verified_for_user_conn(&tx, user_id, e)?,
                None => false,
            };

            let mut next_email_en = patch.forward_email_enabled.unwrap_or(cur_email_en);
            let mut next_webhook_en = patch.forward_webhook_enabled.unwrap_or(cur_webhook_en);

            // Only validate/enforce email toggle when email forwarding is enabled in config
            // (preserving untouched column when feature is disabled).
            if self.config.enable_email_forwarding && next_email_en {
                if eff_email.is_none() {
                    if patch.forward_email_enabled == Some(true) && !patch.clear_email_override {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::InvalidTarget(
                            "Set a default forwarding email (in Settings) or an override email first"
                                .to_string(),
                        ));
                    }
                    next_email_en = false;
                } else if !eff_email_verified {
                    if email_ov_changed || patch.clear_email_override {
                        // Saving or clearing an override to an unverified target auto-pauses
                        // email forwarding rather than rejecting the override edit.
                        next_email_en = false;
                    } else {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::EmailNotVerified);
                    }
                }
            }

            if self.config.enable_discord_forwarding && next_webhook_en && eff_webhook.is_none() {
                if patch.forward_webhook_enabled == Some(true) && !patch.clear_webhook_override {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::InvalidTarget(
                        "Set a default Discord webhook (in Settings) or an override webhook first"
                            .to_string(),
                    ));
                }
                next_webhook_en = false;
            }

            let mut need_verify = None;
            if self.config.enable_email_forwarding
                && email_ov_changed
                && let Some(ref new_ov) = next_email_ov
                && !Self::is_email_verified_for_user_conn(&tx, user_id, new_ov)?
            {
                need_verify = Some(new_ov.clone());
            }

            tx.execute(
                "UPDATE addresses
                 SET forward_email_enabled = ?1,
                     forward_webhook_enabled = ?2,
                     forward_keep_copy = ?3,
                     forward_email_override = ?4,
                     forward_webhook_override = ?5,
                     last_forward_error = NULL,
                     last_activity_at = ?6
                 WHERE id = ?7",
                params![
                    if next_email_en { 1 } else { 0 },
                    if next_webhook_en { 1 } else { 0 },
                    if next_keep_copy { 1 } else { 0 },
                    next_email_ov,
                    next_webhook_ov,
                    now,
                    id,
                ],
            )?;

            tx.commit()?;
            (to_unlink, need_verify)
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok((view, email_needing_verification))
    }

    pub fn generate_address(
        &self,
        user_id: &str,
        user_name: &str,
        format: &str,
        lock_immediately: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let password_hash = if lock_immediately
            && self.config.auth.mode == crate::config::AuthMode::None
        {
            let pw = password.ok_or(StoreError::PasswordRequired)?;
            let len = pw.chars().count();
            if !(MIN_LOCK_PASSWORD_CHARS..=MAX_LOCK_PASSWORD_CHARS).contains(&len) {
                return Err(StoreError::InvalidLocalPart(format!(
                    "password must be {MIN_LOCK_PASSWORD_CHARS}-{MAX_LOCK_PASSWORD_CHARS} characters"
                )));
            }
            Some(self.hash_lock_password(pw)?)
        } else {
            None
        };
        let lp = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            if lock_immediately {
                self.check_user_lock_limit_tx(&tx, user_id, now)?;
            }

            let mut chosen = None;
            for _ in 0..16 {
                let candidate = match format {
                    "short" => random_short_id(8),
                    _ => Uuid::new_v4().to_string(),
                };
                let exists: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM addresses WHERE local_part = ?1",
                        params![candidate],
                        |row| row.get(0),
                    )
                    .optional()?;
                let tombstoned: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM tombstones WHERE local_part = ?1 AND expires_at > ?2",
                        params![candidate, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                if exists.is_none() && tombstoned.is_none() {
                    chosen = Some(candidate);
                    break;
                }
            }
            let local_part = chosen.ok_or_else(|| {
                StoreError::InvalidLocalPart("Failed to generate unique address".to_string())
            })?;

            let lock_until =
                (now + self.config.lock_duration_secs).min(now + self.config.max_lock_horizon_secs);
            let (owner_id, owner_name, locked_until) = if lock_immediately {
                if self.config.auth.mode == crate::config::AuthMode::None {
                    (None, None, Some(lock_until))
                } else {
                    (Some(user_id), Some(user_name), Some(lock_until))
                }
            } else {
                (None, None, None)
            };

            tx.execute(
                "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy, lock_password_hash)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, 0, 1, ?6)",
                params![local_part, owner_id, owner_name, now, locked_until, password_hash],
            )?;

            tx.commit()?;
            local_part
        };

        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn list_user_addresses(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<(Vec<AddressView>, Vec<AddressView>), StoreError> {
        let conn = self.lock_conn();
        let (def_email, def_webhook) = Self::load_user_defaults_conn(&conn, user_id)?;
        let verified_emails = if self.config.enable_email_forwarding {
            Self::load_verified_emails_conn(&conn, user_id)?
        } else {
            HashSet::new()
        };

        // AUTH_MODE=none password locks keep owner_id NULL; the anonymous
        // identity sees every locked address (each stays password-gated).
        let owner_filter = if self.config.auth.mode == crate::config::AuthMode::None {
            "a.owner_id IS NULL"
        } else {
            "a.owner_id = ?1"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT
                a.local_part,
                a.is_permanent,
                a.owner_name,
                a.created_at,
                a.locked_until,
                a.extensions,
                a.forward_email_enabled,
                a.forward_webhook_enabled,
                a.forward_keep_copy,
                a.forward_email_override,
                a.forward_webhook_override,
                a.last_forward_at,
                a.last_forward_error,
                (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id AND m.expires_at > ?2) AS msg_count,
                (SELECT COUNT(*) FROM messages m WHERE m.address_id = a.id AND m.expires_at > ?2 AND m.first_read_at IS NULL) AS unread_count
             FROM addresses a
             WHERE {owner_filter}
               AND (a.is_permanent = 1 OR (a.locked_until IS NOT NULL AND a.locked_until > ?2))
             ORDER BY a.is_permanent DESC, a.created_at ASC"
        ))?;

        let mut permanent = Vec::new();
        let mut locked = Vec::new();

        let rows = stmt.query_map(params![user_id, now], |row| {
            let lp: String = row.get(0)?;
            let is_perm = row.get::<_, i64>(1)? != 0;
            let owner_name: Option<String> = row.get(2)?;
            let created_at: i64 = row.get(3)?;
            let locked_until: Option<i64> = row.get(4)?;
            let extensions: i64 = row.get(5)?;
            let fwd_email = row.get::<_, i64>(6)? != 0;
            let fwd_webhook = row.get::<_, i64>(7)? != 0;
            let fwd_keep_copy = row.get::<_, i64>(8)? != 0;
            let email_ov: Option<String> = row.get(9)?;
            let webhook_ov: Option<String> = row.get(10)?;
            let last_fwd_at: Option<i64> = row.get(11)?;
            let last_fwd_err: Option<String> = row.get(12)?;
            let msg_count: i64 = row.get(13)?;
            let unread_count: i64 = row.get(14)?;
            let eff_email_verified = email_ov
                .as_deref()
                .or(def_email.as_deref())
                .is_some_and(|e| verified_emails.contains(&Self::canonical_email(e)));
            Ok(self.build_address_view(
                lp,
                is_perm,
                !is_perm,
                true,
                owner_name,
                created_at,
                locked_until,
                extensions,
                msg_count,
                unread_count,
                fwd_email,
                fwd_webhook,
                fwd_keep_copy,
                email_ov,
                webhook_ov,
                def_email.as_deref(),
                def_webhook.as_deref(),
                eff_email_verified,
                last_fwd_at,
                last_fwd_err,
            ))
        })?;

        for item in rows {
            let view = item?;
            if view.is_permanent {
                permanent.push(view);
            } else {
                locked.push(view);
            }
        }
        Ok((permanent, locked))
    }

    #[cfg(test)]
    pub fn list_locked_addresses(
        &self,
        user_id: &str,
        now: i64,
    ) -> Result<Vec<AddressView>, StoreError> {
        let (_, locked) = self.list_user_addresses(user_id, now)?;
        Ok(locked)
    }

    pub fn get_inbox(
        &self,
        user_id: &str,
        raw_local_part: &str,
        now: i64,
    ) -> Result<(AddressView, Vec<MessageSummary>), StoreError> {
        self.get_inbox_with_password(user_id, raw_local_part, None, now)
    }

    /// `password` unlocks addresses locked with a password (AUTH_MODE=none).
    pub fn get_inbox_with_password(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(AddressView, Vec<MessageSummary>), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }
        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let (view, messages, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            // Plus-addressing lookup: if `base+tag` has an owned or password-locked base,
            // route to `base` (denying foreign users with LockedByOther or gating with the
            // base's password).
            let mut lookup_lp = lp.clone();
            if let Some((base, _tag)) = lp.split_once('+')
                && !base.is_empty()
            {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                let base_state: Option<(Option<String>, Option<String>)> = tx
                    .query_row(
                        "SELECT owner_id, lock_password_hash FROM addresses
                         WHERE local_part = ?1
                           AND (owner_id IS NOT NULL OR lock_password_hash IS NOT NULL)
                           AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                        params![base, now],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((base_owner, _base_lock_hash)) = base_state {
                    if let Some(owner) = base_owner
                        && owner != user_id
                    {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                    lookup_lp = base.to_string();
                }
            }

            let addr_row: Option<InboxAddressRow> = tx
                .query_row(
                    "SELECT id, owner_id, owner_name, created_at, locked_until, extensions,
                            is_permanent, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            last_forward_at, last_forward_error, lock_password_hash
                     FROM addresses
                     WHERE local_part = ?1",
                    params![lookup_lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                            row.get(7)?,
                            row.get(8)?,
                            row.get(9)?,
                            row.get(10)?,
                            row.get(11)?,
                            row.get(12)?,
                            row.get(13)?,
                            row.get(14)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                addr_id,
                owner_id,
                owner_name,
                created_at,
                locked_until,
                extensions,
                is_perm_i,
                fwd_email_i,
                fwd_webhook_i,
                fwd_keep_copy_i,
                email_ov,
                webhook_ov,
                last_fwd_at,
                last_fwd_err,
                lock_hash,
            )) = addr_row
            else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Ok((
                    self.build_address_view(
                        lookup_lp, false, false, false, None, now, None, 0, 0, 0, false, false,
                        false, None, None, None, None, false, None, None,
                    ),
                    Vec::new(),
                ));
            };

            let is_permanent = is_perm_i != 0;
            let is_locked = !is_permanent && locked_until.is_some_and(|t| t > now);
            let is_private = is_permanent || is_locked || owner_id.is_some() || lock_hash.is_some();
            let owned_by_me = owner_id.as_deref() == Some(user_id);

            if is_private && !owned_by_me {
                if let Some(hash) = lock_hash.as_deref() {
                    if verified_hash.as_deref() != Some(hash) {
                        self.check_password_gate(&lookup_lp, hash, password, now)?;
                    }
                } else {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
            }

            let manageable = owned_by_me || lock_hash.is_some();
            let (def_email, def_webhook) = if manageable {
                Self::load_user_defaults_tx(&tx, user_id)?
            } else {
                (None, None)
            };

            let mut stmt = tx.prepare(
                "SELECT id, envelope_from, header_from, header_to, subject, snippet,
                        size_bytes, has_attachments, received_at, first_read_at, expires_at, unread_ttl_secs
                 FROM messages
                 WHERE address_id = ?1 AND expires_at > ?2
                 ORDER BY received_at DESC",
            )?;

            let messages: Vec<MessageSummary> = stmt
                .query_map(params![addr_id, now], |row| {
                    Ok(MessageSummary {
                        id: row.get(0)?,
                        local_part: lookup_lp.clone(),
                        envelope_from: row.get(1)?,
                        header_from: row.get(2)?,
                        header_to: row.get(3)?,
                        subject: row.get(4)?,
                        snippet: row.get(5)?,
                        size_bytes: row.get(6)?,
                        has_attachments: row.get::<_, i64>(7)? != 0,
                        received_at: row.get(8)?,
                        first_read_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        unread_ttl_secs: row.get(11)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let unread_count = messages
                .iter()
                .filter(|m| m.first_read_at.is_none())
                .count() as i64;
            let eff_email_verified = if manageable && self.config.enable_email_forwarding {
                match email_ov.as_deref().or(def_email.as_deref()) {
                    Some(e) => Self::is_email_verified_for_user_conn(&tx, user_id, e)?,
                    None => false,
                }
            } else {
                false
            };
            let view = self.build_address_view(
                lookup_lp,
                is_permanent,
                is_locked,
                manageable,
                owner_name,
                created_at,
                locked_until,
                extensions,
                messages.len() as i64,
                unread_count,
                fwd_email_i != 0,
                fwd_webhook_i != 0,
                fwd_keep_copy_i != 0,
                email_ov,
                webhook_ov,
                def_email.as_deref(),
                def_webhook.as_deref(),
                eff_email_verified,
                last_fwd_at,
                last_fwd_err,
            );

            tx.commit()?;
            (view, messages, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        Ok((view, messages))
    }

    pub fn lock_address(
        &self,
        user_id: &str,
        user_name: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }
        let plus_base = lp.split_once('+').map(|(b, _)| b).filter(|b| !b.is_empty());
        if let Some(base) = plus_base
            && self.is_reserved_local_part(base)
        {
            return Err(StoreError::ReservedLocalPart(base.to_string()));
        }
        // In unauthenticated mode a lock is a password lock: owner_id stays NULL
        // and access is gated by the argon2 hash stored on the address.
        let password_lock = if self.config.auth.mode == crate::config::AuthMode::None {
            let pw = password.ok_or(StoreError::PasswordRequired)?;
            let len = pw.chars().count();
            if !(MIN_LOCK_PASSWORD_CHARS..=MAX_LOCK_PASSWORD_CHARS).contains(&len) {
                return Err(StoreError::InvalidLocalPart(format!(
                    "password must be {MIN_LOCK_PASSWORD_CHARS}-{MAX_LOCK_PASSWORD_CHARS} characters"
                )));
            }
            Some(self.hash_lock_password(pw)?)
        } else {
            None
        };

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;
            Self::check_tombstone_tx(&tx, &lp, user_id, now)?;

            // Prevent locking `base+tag` when `base` is tombstoned, owned by another user,
            // or already password-locked (in which case `base+tag` routes to `base`).
            if let Some(base) = plus_base {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                Self::check_base_tombstone_readonly_tx(&tx, base, user_id, now)?;
                let base_state: Option<(Option<String>, Option<String>)> = tx
                    .query_row(
                        "SELECT owner_id, lock_password_hash FROM addresses
                         WHERE local_part = ?1
                           AND (owner_id IS NOT NULL OR lock_password_hash IS NOT NULL)
                           AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                        params![base, now],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((base_owner, base_lock_hash)) = base_state {
                    let blocked = base_lock_hash.is_some()
                        || base_owner.as_deref().is_some_and(|owner| owner != user_id);
                    if blocked {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                }
            }

            let existing: Option<LockStateRow> = tx
                .query_row(
                    "SELECT id, owner_id, locked_until, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let max_allowed = now + self.config.max_lock_horizon_secs;
            let lock_until = (now + self.config.lock_duration_secs).min(max_allowed);

            match existing {
                Some((_, Some(ref owner), _, _, _)) if owner != user_id => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                Some((_, Some(_), _, is_perm, _)) if is_perm != 0 => {
                    // Already permanent for this user; no-op
                }
                Some((id, Some(_), existing_until, _, _)) => {
                    let target = existing_until
                        .unwrap_or(now)
                        .max(lock_until)
                        .min(max_allowed);
                    tx.execute(
                        "UPDATE addresses SET owner_name = ?1, locked_until = ?2, last_activity_at = ?3 WHERE id = ?4",
                        params![user_name, target, now, id],
                    )?;
                }
                Some((id, None, _, _, Some(hash))) => {
                    if verified_hash.as_deref() != Some(hash.as_str()) {
                        self.check_password_gate(&lp, &hash, password, now)?;
                    }
                    let target = lock_until.min(max_allowed);
                    tx.execute(
                        "UPDATE addresses SET locked_until = ?1, last_activity_at = ?2 WHERE id = ?3",
                        params![target, now, id],
                    )?;
                }
                Some((id, None, existing_until, _, None)) if password_lock.is_some() => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    let target = existing_until
                        .unwrap_or(now)
                        .max(lock_until)
                        .min(max_allowed);
                    tx.execute(
                        "UPDATE addresses
                         SET locked_until = ?1, lock_password_hash = ?2, forward_keep_copy = 1, last_activity_at = ?3
                         WHERE id = ?4 AND owner_id IS NULL AND lock_password_hash IS NULL",
                        params![target, password_lock, now, id],
                    )?;
                }
                Some((id, None, _existing_until, _, None)) => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    let updated = tx.execute(
                        "UPDATE addresses
                         SET owner_id = ?1, owner_name = ?2, locked_until = ?3, forward_keep_copy = 1, last_activity_at = ?4
                         WHERE id = ?5 AND owner_id IS NULL",
                        params![user_id, user_name, lock_until, now, id],
                    )?;
                    if updated == 0 {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                }
                None if password_lock.is_some() => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy, lock_password_hash)
                         VALUES (?1, NULL, NULL, ?2, ?2, ?3, 0, 0, 1, ?4)",
                        params![lp, now, lock_until, password_lock],
                    )?;
                }
                None => {
                    self.check_user_lock_limit_tx(&tx, user_id, now)?;
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy)
                         VALUES (?1, ?2, ?3, ?4, ?4, ?5, 0, 0, 1)",
                        params![lp, user_id, user_name, now, lock_until],
                    )?;
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn extend_lock(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<AddressView, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<LockStateRow> = tx
                .query_row(
                    "SELECT id, owner_id, locked_until, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((id, owner_id, locked_until, is_perm, lock_hash)) = row else {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            };

            match (owner_id.as_deref(), lock_hash.as_deref()) {
                (Some(owner), _) if owner == user_id => {
                    if is_perm == 0 {
                        let max_allowed = now + self.config.max_lock_horizon_secs;
                        let target = (now + self.config.lock_duration_secs).min(max_allowed);
                        let new_until = locked_until.unwrap_or(now).max(target).min(max_allowed);
                        tx.execute(
                            "UPDATE addresses
                             SET locked_until = ?1, extensions = extensions + 1, last_activity_at = ?2
                             WHERE id = ?3",
                            params![new_until, now, id],
                        )?;
                    }
                }
                (Some(_), _) => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::LockedByOther);
                }
                (None, Some(hash)) => {
                    if verified_hash.as_deref() != Some(hash) {
                        self.check_password_gate(&lp, hash, password, now)?;
                    }
                    let max_allowed = now + self.config.max_lock_horizon_secs;
                    let target = (now + self.config.lock_duration_secs).min(max_allowed);
                    let new_until = locked_until.unwrap_or(now).max(target).min(max_allowed);
                    tx.execute(
                        "UPDATE addresses
                         SET locked_until = ?1, extensions = extensions + 1, last_activity_at = ?2
                         WHERE id = ?3",
                        params![new_until, now, id],
                    )?;
                }
                (None, None) => {
                    tx.commit()?;
                    drop(conn);
                    self.unlink_blobs(&to_unlink);
                    return Err(StoreError::NotFound);
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        let (view, _) = self.get_inbox_with_password(user_id, &lp, password, now)?;
        Ok(view)
    }

    pub fn delete_address(
        &self,
        user_id: &str,
        raw_local_part: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp)
            || lp
                .split_once('+')
                .is_some_and(|(base, _)| !base.is_empty() && self.is_reserved_local_part(base))
        {
            return Err(StoreError::ReservedLocalPart(lp));
        }

        let verified_hash = self.preverify_address_password(&lp, password, now)?;

        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let row: Option<(i64, Option<String>, i64, Option<String>)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                        ))
                    },
                )
                .optional()?;

            if let Some((addr_id, owner_id, is_perm_i, lock_hash)) = row {
                match (owner_id.as_deref(), lock_hash.as_deref()) {
                    (Some(owner), _) if owner == user_id => {}
                    (Some(_), _) => {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::LockedByOther);
                    }
                    (None, Some(hash)) => {
                        if verified_hash.as_deref() != Some(hash) {
                            self.check_password_gate(&lp, hash, password, now)?;
                        }
                    }
                    (None, None) => {
                        tx.commit()?;
                        drop(conn);
                        self.unlink_blobs(&to_unlink);
                        return Err(StoreError::OwnerRequired);
                    }
                }
                let mut stmt = tx.prepare("SELECT id FROM messages WHERE address_id = ?1")?;
                let ids: Vec<String> = stmt
                    .query_map(params![addr_id], |row| row.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                drop(stmt);
                to_unlink.extend(ids);
                tx.execute("DELETE FROM addresses WHERE id = ?1", params![addr_id])?;

                // Tombstone released permanent addresses (90d cooldown against re-claim hijacking)
                if is_perm_i != 0
                    && self.config.tombstone_ttl_secs > 0
                    && let Some(owner) = owner_id
                {
                    tx.execute(
                            "INSERT INTO tombstones (local_part, former_owner_id, released_at, expires_at)
                             VALUES (?1, ?2, ?3, ?4)
                             ON CONFLICT(local_part) DO UPDATE SET
                               former_owner_id = excluded.former_owner_id,
                               released_at = excluded.released_at,
                               expires_at = excluded.expires_at",
                            params![lp, owner, now, now + self.config.tombstone_ttl_secs],
                        )?;
                }
            }

            tx.commit()?;
            to_unlink
        };

        self.unlink_blobs(&to_unlink);
        Ok(())
    }
}

fn random_short_id(len: usize) -> String {
    let mut rng = rand::rng();
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..SHORT_ALPHABET.len());
            SHORT_ALPHABET[idx] as char
        })
        .collect()
}
