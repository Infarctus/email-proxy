use super::*;

impl Store {
    // ---- Message Ingest ----

    #[cfg(test)]
    pub fn ingest_message(
        &self,
        local_part: &str,
        envelope_from: &str,
        envelope_to: &str,
        raw: &[u8],
        now: i64,
    ) -> Result<(String, Option<String>), StoreError> {
        let summary = mime::parse_summary(raw, envelope_from, envelope_to);
        self.ingest_parsed_message(local_part, envelope_from, envelope_to, raw, &summary, now)
    }

    pub fn ingest_parsed_message(
        &self,
        local_part: &str,
        envelope_from: &str,
        envelope_to: &str,
        raw: &[u8],
        summary: &ParsedSummary,
        now: i64,
    ) -> Result<(String, Option<String>), StoreError> {
        let lp = Self::normalize_local_part(local_part, &self.config.mail_domain)?;
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }
        let msg_id = Uuid::now_v7().to_string();

        let pending_guard = self.track_pending_blob(&msg_id);
        let (final_path, disk_len) = self.write_blob_atomic(&msg_id, raw)?;
        let raw_size_bytes = raw.len() as i64;
        let disk_bytes = disk_len as i64;

        let db_result: Result<(Vec<String>, Option<String>), StoreError> = (|| {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            if Self::is_tombstoned_or_base_tx(&tx, &lp, now)? {
                return Err(StoreError::Tombstoned);
            }

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            let addr_row: Option<(i64, Option<String>, i64, Option<String>)> = tx
                .query_row(
                    "SELECT id, owner_id, is_permanent, lock_password_hash FROM addresses WHERE local_part = ?1",
                    params![lp],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;

            let (address_id, owner_id, is_permanent, has_password_lock) = match addr_row {
                Some((id, owner_id, is_perm_i, lock_hash)) => {
                    tx.execute(
                        "UPDATE addresses SET last_activity_at = ?1 WHERE id = ?2",
                        params![now, id],
                    )?;
                    (id, owner_id, is_perm_i != 0, lock_hash.is_some())
                }
                None => {
                    tx.execute(
                        "INSERT INTO addresses (local_part, owner_id, owner_name, created_at, last_activity_at, locked_until, extensions, is_permanent, forward_keep_copy)
                         VALUES (?1, NULL, NULL, ?2, ?2, NULL, 0, 0, 1)",
                        params![lp, now],
                    )?;
                    (tx.last_insert_rowid(), None, false, false)
                }
            };

            let is_protected = owner_id.is_some() || has_password_lock;
            let (unread_ttl, read_ttl) = if is_permanent {
                (
                    self.config.permanent_unread_ttl_secs,
                    self.config.permanent_read_ttl_secs,
                )
            } else {
                (self.config.unread_ttl_secs, self.config.read_ttl_secs)
            };

            let evicted =
                self.enforce_quotas_tx(&tx, address_id, &lp, is_protected, disk_bytes as u64, now)?;
            to_unlink.extend(evicted);

            tx.execute(
                "INSERT INTO messages (
                    id, address_id, received_at, first_read_at, extended_until,
                    unread_ttl_secs, read_ttl_secs, size_bytes, disk_bytes,
                    envelope_from, envelope_to, header_from, header_to,
                    subject, snippet, has_attachments
                 ) VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    msg_id,
                    address_id,
                    now,
                    unread_ttl,
                    read_ttl,
                    raw_size_bytes,
                    disk_bytes,
                    envelope_from,
                    envelope_to,
                    summary.header_from,
                    summary.header_to,
                    summary.subject,
                    summary.snippet,
                    if summary.has_attachments { 1 } else { 0 },
                ],
            )?;

            tx.commit()?;
            Ok((to_unlink, owner_id))
        })();

        match db_result {
            Ok((to_unlink, owner_id)) => {
                drop(pending_guard);
                self.unlink_blobs(&to_unlink);
                Ok((msg_id, owner_id))
            }
            Err(e) => {
                let _ = fs::remove_file(&final_path);
                drop(pending_guard);
                Err(e)
            }
        }
    }

    fn enforce_quotas_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        address_id: i64,
        local_part: &str,
        is_protected: bool,
        incoming_disk_bytes: u64,
        now: i64,
    ) -> Result<Vec<String>, StoreError> {
        let mut evicted = Vec::new();

        // 1. Per-address quota:
        //    - Protected (user-owned, permanent, or password-locked) inboxes refuse
        //      new mail with StorageFull (452) instead of letting an outsider push out
        //      the owner's existing messages.
        //    - Public unclaimed catch-all inboxes evict soonest-expiring mail (FIFO).
        loop {
            let (addr_count, addr_bytes): (i64, i64) = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0)
                 FROM messages
                 WHERE address_id = ?1 AND expires_at > ?2",
                params![address_id, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;

            let over_count = (addr_count as usize) >= self.config.max_messages_per_address;
            let over_bytes = (addr_bytes as u64).saturating_add(incoming_disk_bytes)
                > self.config.max_bytes_per_address;
            if !over_count && !over_bytes {
                break;
            }

            if is_protected {
                return Err(StoreError::StorageFull);
            }

            let oldest: Option<String> = tx
                .query_row(
                    "SELECT id FROM messages WHERE address_id = ?1 ORDER BY expires_at ASC, received_at ASC LIMIT 1",
                    params![address_id],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(old_id) = oldest else {
                return Err(StoreError::StorageFull);
            };
            tx.execute("DELETE FROM messages WHERE id = ?1", params![old_id])?;
            evicted.push(old_id);
        }

        if !evicted.is_empty() {
            tracing::warn!(
                local_part = %local_part,
                evicted_count = evicted.len(),
                "Evicted oldest messages within unclaimed address due to per-address quota"
            );
        }

        // 2. Global unclaimed pool: evict oldest unclaimed messages globally (FIFO)
        //    instead of rejecting all public mail, so a single spammer cannot DoS
        //    public catch-all delivery for 24h. Never touches owned or password-locked mail.
        if !is_protected {
            if self.config.max_unclaimed_messages == 0
                || incoming_disk_bytes > self.config.max_unclaimed_bytes
            {
                return Err(StoreError::StorageFull);
            }
            let mut global_unclaimed_evicted = 0usize;
            loop {
                let (total_count, total_bytes): (i64, i64) = tx.query_row(
                    "SELECT msg_count, msg_bytes FROM storage_stats WHERE id = 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                let maybe_over = (total_count as u64) >= self.config.max_unclaimed_messages as u64
                    || (total_bytes as u64).saturating_add(incoming_disk_bytes)
                        > self.config.max_unclaimed_bytes;
                if !maybe_over {
                    break;
                }

                let (unclaimed_cnt, unclaimed_bytes): (i64, i64) = tx.query_row(
                    "SELECT COUNT(m.id), COALESCE(SUM(m.disk_bytes), 0)
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE a.owner_id IS NULL
                       AND a.lock_password_hash IS NULL
                       AND m.expires_at > ?1",
                    params![now],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                if (unclaimed_cnt as usize) < self.config.max_unclaimed_messages
                    && (unclaimed_bytes as u64).saturating_add(incoming_disk_bytes)
                        <= self.config.max_unclaimed_bytes
                {
                    break;
                }

                let oldest_unclaimed: Option<String> = tx
                    .query_row(
                        "SELECT m.id
                         FROM messages m
                         JOIN addresses a ON a.id = m.address_id
                         WHERE a.owner_id IS NULL
                           AND a.lock_password_hash IS NULL
                         ORDER BY m.expires_at ASC, m.received_at ASC
                         LIMIT 1",
                        [],
                        |row| row.get(0),
                    )
                    .optional()?;
                let Some(old_id) = oldest_unclaimed else {
                    return Err(StoreError::StorageFull);
                };
                tx.execute("DELETE FROM messages WHERE id = ?1", params![old_id])?;
                evicted.push(old_id);
                global_unclaimed_evicted += 1;
            }
            if global_unclaimed_evicted > 0 {
                tracing::warn!(
                    evicted_count = global_unclaimed_evicted,
                    "Evicted oldest unclaimed messages globally (FIFO) to stay within unclaimed quota"
                );
            }
        }

        // 3. Global total disk budget: reclaim oldest unclaimed messages first so
        //    unclaimed traffic cannot starve protected inboxes; fail with StorageFull
        //    only if protected mail alone fills `max_total_bytes`.
        loop {
            let total_bytes: i64 = tx.query_row(
                "SELECT msg_bytes FROM storage_stats WHERE id = 1",
                [],
                |row| row.get(0),
            )?;
            if (total_bytes as u64).saturating_add(incoming_disk_bytes)
                <= self.config.max_total_bytes
            {
                break;
            }
            let oldest_unclaimed: Option<String> = tx
                .query_row(
                    "SELECT m.id
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE a.owner_id IS NULL
                       AND a.lock_password_hash IS NULL
                     ORDER BY m.expires_at ASC, m.received_at ASC
                     LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(old_id) = oldest_unclaimed else {
                return Err(StoreError::StorageFull);
            };
            tx.execute("DELETE FROM messages WHERE id = ?1", params![old_id])?;
            evicted.push(old_id);
        }

        Ok(evicted)
    }

    // ---- Reading, Extending, Downloading & Deleting Messages ----

    /// Shared message authorization check used by all message endpoints.
    ///
    /// Expired temporary locks (both user-locked and password-locked) are
    /// checked and purged *before* verifying password hashes or ownership so
    /// messages inside an expired lock are never accessible during the window
    /// before the periodic janitor runs.
    #[allow(clippy::too_many_arguments)]
    fn authorize_message_access_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        op: &str,
        msg_id: &str,
        local_part: &str,
        owner_id: Option<&str>,
        locked_until: Option<i64>,
        is_permanent: bool,
        lock_hash: Option<&str>,
        user_id: &str,
        password: Option<&str>,
        verified_hash: Option<&str>,
        now: i64,
    ) -> Result<Option<Vec<String>>, StoreError> {
        if is_permanent {
            if owner_id != Some(user_id) {
                return Err(StoreError::LockedByOther);
            }
            return Ok(None);
        }

        if let Some(until) = locked_until
            && until <= now
        {
            let expired_blobs = Self::purge_expired_lock_for_local_part(tx, local_part, now)?;
            return Ok(Some(expired_blobs));
        }

        if let Some(hash) = lock_hash {
            if verified_hash != Some(hash) {
                self.check_password_gate(local_part, hash, password, now)?;
            }
        } else if locked_until.is_some() {
            if owner_id != Some(user_id) {
                return Err(StoreError::LockedByOther);
            }
        } else if owner_id.is_some() {
            tracing::error!(
                local_part = %local_part,
                msg_id = %msg_id,
                op = %op,
                "Unexpected address state: owned but neither permanent nor locked"
            );
            return Err(StoreError::LockedByOther);
        }

        Ok(None)
    }

    pub fn read_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<MessageDetail, StoreError> {
        let blob_path = self.blob_path_checked(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, now, true)?;

        let meta = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let row: Option<MessageMetaRow> = tx
                .query_row(
                    "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent,
                            m.envelope_from, m.envelope_to, m.size_bytes, m.received_at, m.unread_ttl_secs,
                            a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1 AND m.expires_at > ?2",
                    params![msg_id, now],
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
                            r.get(8)?,
                            r.get(9)?,
                        ))
                    },
                )
                .optional()?;

            let Some((
                local_part,
                owner_id,
                locked_until,
                is_perm_i,
                env_from,
                env_to,
                size_bytes,
                received_at,
                unread_ttl_secs,
                lock_hash,
            )) = row
            else {
                tx.commit()?;
                return Err(StoreError::NotFound);
            };

            if let Some(to_unlink) = self.authorize_message_access_tx(
                &tx,
                "read_message",
                msg_id,
                &local_part,
                owner_id.as_deref(),
                locked_until,
                is_perm_i != 0,
                lock_hash.as_deref(),
                user_id,
                password,
                verified_hash.as_deref(),
                now,
            )? {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            }

            tx.commit()?;
            (
                local_part,
                env_from,
                env_to,
                size_bytes,
                received_at,
                unread_ttl_secs,
            )
        };

        let disk_bytes = match fs::read(&blob_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let raw = self.decompress_if_gzip(disk_bytes)?;

        let (first_read_at, expires_at) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let updated = tx.execute(
                "UPDATE messages
                 SET first_read_at = COALESCE(first_read_at, ?1)
                 WHERE id = ?2 AND expires_at > ?1",
                params![now, msg_id],
            )?;
            if updated == 0 {
                tx.commit()?;
                return Err(StoreError::NotFound);
            }
            let pair: (Option<i64>, i64) = tx.query_row(
                "SELECT first_read_at, expires_at FROM messages WHERE id = ?1",
                params![msg_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            tx.commit()?;
            pair
        };

        let (local_part, env_from, env_to, size_bytes, received_at, unread_ttl_secs) = meta;
        let parsed = mime::parse_body(&raw, &env_from, &env_to);

        Ok(MessageDetail {
            id: msg_id.to_string(),
            email: self.format_email(&local_part),
            local_part,
            envelope_from: env_from,
            envelope_to: env_to,
            header_from: parsed.header_from,
            header_to: parsed.header_to,
            subject: parsed.subject,
            size_bytes,
            received_at,
            first_read_at,
            expires_at,
            unread_ttl_secs,
            text_body: parsed.text_body,
            html_srcdoc: parsed.html_srcdoc,
            blocked_remote_images: parsed.blocked_remote_images,
            blocked_remote_image_count: parsed.blocked_remote_image_count,
            attachments: parsed.attachments,
        })
    }

    pub fn get_raw_message_encoded(
        &self,
        user_id: &str,
        msg_id: &str,
        accept_gzip: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<RawBlob, StoreError> {
        let blob_path = self.blob_path_checked(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, now, true)?;
        {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;
            let row: Option<AttachmentAccessRow> = tx
                .query_row(
                    "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent, a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1 AND m.expires_at > ?2",
                    params![msg_id, now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            let Some((local_part, owner_id, locked_until, is_perm_i, lock_hash)) = row else {
                tx.commit()?;
                return Err(StoreError::NotFound);
            };
            if let Some(to_unlink) = self.authorize_message_access_tx(
                &tx,
                "get_raw_message_encoded",
                msg_id,
                &local_part,
                owner_id.as_deref(),
                locked_until,
                is_perm_i != 0,
                lock_hash.as_deref(),
                user_id,
                password,
                verified_hash.as_deref(),
                now,
            )? {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Err(StoreError::NotFound);
            }
            tx.commit()?;
        }

        let disk_bytes = match fs::read(&blob_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(StoreError::Io(e)),
        };

        if Self::is_gzip(&disk_bytes) {
            if accept_gzip {
                Ok(RawBlob::Gzip(disk_bytes))
            } else {
                Ok(RawBlob::Plain(self.decompress_if_gzip(disk_bytes)?))
            }
        } else {
            Ok(RawBlob::Plain(disk_bytes))
        }
    }

    pub fn get_raw_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<Vec<u8>, StoreError> {
        match self.get_raw_message_encoded(user_id, msg_id, false, password, now)? {
            RawBlob::Plain(bytes) => Ok(bytes),
            RawBlob::Gzip(bytes) => self.decompress_if_gzip(bytes),
        }
    }

    pub fn get_html_srcdoc(
        &self,
        user_id: &str,
        msg_id: &str,
        allow_remote_images: bool,
        password: Option<&str>,
        now: i64,
    ) -> Result<String, StoreError> {
        let raw = self.get_raw_message(user_id, msg_id, password, now)?;
        mime::parse_html_srcdoc(&raw, allow_remote_images).ok_or(StoreError::NotFound)
    }

    pub fn get_attachment(
        &self,
        user_id: &str,
        msg_id: &str,
        index: usize,
        password: Option<&str>,
        now: i64,
    ) -> Result<AttachmentData, StoreError> {
        let raw = self.get_raw_message(user_id, msg_id, password, now)?;
        mime::extract_attachment(&raw, index).ok_or(StoreError::NotFound)
    }

    /// Extend a live message's expiry to its policy's unread TTL from `now`
    /// (24h for temporary/catch-all mail, 7d for permanent mail).
    pub fn extend_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<i64, StoreError> {
        let _ = Self::validate_msg_id(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, now, true)?;
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;

        let row: Option<MessageOwnerRow> = tx
            .query_row(
                "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent, m.unread_ttl_secs,
                        a.lock_password_hash
                 FROM messages m
                 JOIN addresses a ON a.id = m.address_id
                 WHERE m.id = ?1 AND m.expires_at > ?2",
                params![msg_id, now],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((local_part, owner_id, locked_until, is_perm_i, unread_ttl_secs, lock_hash)) = row
        else {
            tx.commit()?;
            return Err(StoreError::NotFound);
        };

        if let Some(expired_blobs) = self.authorize_message_access_tx(
            &tx,
            "extend_message",
            msg_id,
            &local_part,
            owner_id.as_deref(),
            locked_until,
            is_perm_i != 0,
            lock_hash.as_deref(),
            user_id,
            password,
            verified_hash.as_deref(),
            now,
        )? {
            tx.commit()?;
            drop(conn);
            self.unlink_blobs(&expired_blobs);
            return Err(StoreError::NotFound);
        }

        let new_until = now + unread_ttl_secs;
        let updated = tx.execute(
            "UPDATE messages
             SET extended_until = ?1
             WHERE id = ?2 AND expires_at > ?3",
            params![new_until, msg_id, now],
        )?;
        if updated == 0 {
            tx.commit()?;
            return Err(StoreError::NotFound);
        }

        let expires_at: i64 = tx.query_row(
            "SELECT expires_at FROM messages WHERE id = ?1",
            params![msg_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(expires_at)
    }

    pub fn delete_message(
        &self,
        user_id: &str,
        msg_id: &str,
        password: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let _ = Self::validate_msg_id(msg_id)?;
        let verified_hash = self.preverify_message_password(msg_id, password, now, false)?;
        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let row: Option<AttachmentAccessRow> = tx
                .query_row(
                    "SELECT a.local_part, a.owner_id, a.locked_until, a.is_permanent, a.lock_password_hash
                     FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE m.id = ?1",
                    params![msg_id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                        ))
                    },
                )
                .optional()?;

            let Some((local_part, owner_id, locked_until, is_perm_i, lock_hash)) = row else {
                tx.commit()?;
                return Err(StoreError::NotFound);
            };

            if let Some(expired_blobs) = self.authorize_message_access_tx(
                &tx,
                "delete_message",
                msg_id,
                &local_part,
                owner_id.as_deref(),
                locked_until,
                is_perm_i != 0,
                lock_hash.as_deref(),
                user_id,
                password,
                verified_hash.as_deref(),
                now,
            )? {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&expired_blobs);
                return Err(StoreError::NotFound);
            }

            tx.execute("DELETE FROM messages WHERE id = ?1", params![msg_id])?;
            tx.commit()?;
            vec![msg_id.to_string()]
        };

        self.unlink_blobs(&to_unlink);
        Ok(())
    }

    /// Fast liveness probe for the database connection.
    pub fn health_check(&self) -> Result<(), StoreError> {
        let conn = self.lock_conn();
        conn.query_row("SELECT 1", [], |_| Ok(()))?;
        Ok(())
    }

    /// Trigger-maintained running totals over all message rows.
    pub fn storage_totals(&self) -> Result<(i64, i64), StoreError> {
        let conn = self.lock_conn();
        let (count, bytes): (i64, i64) = conn.query_row(
            "SELECT msg_count, msg_bytes FROM storage_stats WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((count, bytes))
    }

    /// Best-effort uncompressed size hint used by HTTP endpoints to reserve
    /// bounded render memory before decompressing and parsing a message blob.
    pub fn message_raw_size_hint(&self, msg_id: &str) -> Option<usize> {
        let valid_id = Self::validate_msg_id(msg_id).ok()?;
        let conn = self.lock_conn();
        let size: Option<i64> = conn
            .query_row(
                "SELECT size_bytes FROM messages WHERE id = ?1",
                params![valid_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        size.and_then(|n| usize::try_from(n).ok())
    }

    /// Independent scan of the message table; used by tests to validate that
    /// the trigger-maintained `storage_stats` counters never drift.
    #[cfg(test)]
    pub(crate) fn table_message_totals(&self) -> (i64, i64) {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(disk_bytes), 0) FROM messages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("failed to scan message totals")
    }
}
