use super::*;

impl Store {
    fn is_tmp_pending(rest: &str, pending: &HashSet<String>) -> bool {
        if pending.is_empty() {
            return false;
        }
        if rest.len() > 37
            && rest.as_bytes()[rest.len() - 37] == b'-'
            && Uuid::parse_str(&rest[rest.len() - 36..]).is_ok()
        {
            let embedded = &rest[..rest.len() - 37];
            if pending.contains(embedded) {
                return true;
            }
        }
        pending
            .iter()
            .any(|id| rest.starts_with(id.as_str()) && rest.as_bytes().get(id.len()) == Some(&b'-'))
    }

    pub fn sweep(
        &self,
        now: i64,
        orphan_grace_secs: u64,
        sweep_orphans: bool,
    ) -> Result<SweepStats, StoreError> {
        let mut stats = SweepStats::default();
        let to_unlink = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink: Vec<String> = Vec::new();

            // 1. Expired temporary locked addresses (never touches permanent addresses!)
            {
                let mut stmt = tx.prepare(
                    "SELECT m.id FROM messages m
                     JOIN addresses a ON a.id = m.address_id
                     WHERE a.is_permanent = 0
                       AND a.locked_until IS NOT NULL
                       AND a.locked_until <= ?1",
                )?;
                let ids: Vec<String> = stmt
                    .query_map(params![now], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                to_unlink.extend(ids);
            }
            stats.expired_locks = tx.execute(
                "DELETE FROM addresses
                 WHERE is_permanent = 0
                   AND locked_until IS NOT NULL
                   AND locked_until <= ?1",
                params![now],
            )?;

            // 2. Expired messages (honors both 24h/4h temp and 7d/24h permanent TTLs automatically!)
            {
                let mut stmt = tx.prepare("SELECT id FROM messages WHERE expires_at <= ?1")?;
                let ids: Vec<String> = stmt
                    .query_map(params![now], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                to_unlink.extend(ids);
            }
            stats.expired_messages =
                tx.execute("DELETE FROM messages WHERE expires_at <= ?1", params![now])?;

            // 3. Idle unlocked addresses with no live messages
            let idle_cutoff = now - self.config.idle_unlocked_ttl_secs;
            stats.idle_addresses = tx.execute(
                "DELETE FROM addresses
                 WHERE owner_id IS NULL
                   AND is_permanent = 0
                   AND last_activity_at <= ?1
                   AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.address_id = addresses.id)",
                params![idle_cutoff],
            )?;

            // 4. Expired tombstones, old daily counters (> 3 days old), and expired unverified tokens
            stats.expired_tombstones = tx.execute(
                "DELETE FROM tombstones WHERE expires_at <= ?1",
                params![now],
            )?;
            let _ = tx.execute(
                "DELETE FROM user_relay_usage WHERE day_key < ?1",
                params![Self::day_key(now) - 3],
            );
            let _ = tx.execute(
                "DELETE FROM user_verify_usage WHERE day_key < ?1",
                params![Self::day_key(now) - 3],
            );
            let _ = tx.execute(
                "DELETE FROM forward_email_verifications
                 WHERE verified_at IS NULL
                   AND (
                       (token_expires_at IS NOT NULL AND token_expires_at <= ?1)
                       OR (token_hash IS NULL AND (token_created_at IS NULL OR token_created_at <= ?2))
                   )",
                params![now, now - 3600],
            );

            tx.commit()?;
            if stats.expired_locks > 0
                || stats.expired_messages > 0
                || stats.idle_addresses > 0
                || stats.expired_tombstones > 0
            {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            to_unlink
        };

        stats.unlinked_blobs = self.unlink_blobs(&to_unlink);

        if sweep_orphans {
            let cutoff = SystemTime::now()
                .checked_sub(Duration::from_secs(orphan_grace_secs))
                .unwrap_or(UNIX_EPOCH);
            let mut tmp_candidates: Vec<(PathBuf, String)> = Vec::new();
            let mut eml_candidates: Vec<(PathBuf, String)> = Vec::new();

            if let Ok(entries) = fs::read_dir(self.config.blobs_dir()) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let modified = meta.modified().unwrap_or(UNIX_EPOCH);
                    if modified > cutoff {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if let Some(rest) = name.strip_prefix(".tmp-") {
                        let rest = rest.to_string();
                        tmp_candidates.push((path, rest));
                    } else if let Some(id) = name.strip_suffix(".eml") {
                        let id = id.to_string();
                        eml_candidates.push((path, id));
                    }
                }
            }

            let mut to_remove: Vec<PathBuf> = Vec::new();

            // Check .tmp-* files against pending_blobs first (no conn lock held)
            if !tmp_candidates.is_empty() {
                let pending = self.lock_pending_blobs();
                for (path, rest) in tmp_candidates {
                    if !Self::is_tmp_pending(&rest, &pending) {
                        to_remove.push(path);
                    }
                }
            }

            // Check .eml files in ~64-item batches: pending_blobs first, then
            // one DB lookup per batch (SELECT ... IN (...))
            for chunk in eml_candidates.chunks(64) {
                let non_pending: Vec<&(PathBuf, String)> = {
                    let pending = self.lock_pending_blobs();
                    chunk
                        .iter()
                        .filter(|(_, id)| !pending.contains(id))
                        .collect()
                };
                if non_pending.is_empty() {
                    continue;
                }
                let conn = self.lock_conn();
                let placeholders = non_pending
                    .iter()
                    .map(|_| "?")
                    .collect::<Vec<_>>()
                    .join(",");
                let sql = format!("SELECT id FROM messages WHERE id IN ({placeholders})");
                let live_ids: HashSet<String> = {
                    let mut stmt = conn.prepare(&sql)?;
                    let ids: Vec<&str> = non_pending.iter().map(|(_, id)| id.as_str()).collect();
                    let rows =
                        stmt.query_map(rusqlite::params_from_iter(ids), |r| r.get::<_, String>(0))?;
                    rows.collect::<Result<HashSet<_>, _>>()?
                };
                for (path, id) in non_pending {
                    if !live_ids.contains(id) {
                        to_remove.push(path.clone());
                    }
                }
            }

            for path in to_remove {
                if fs::remove_file(&path).is_ok() {
                    stats.orphan_blobs += 1;
                }
            }
        }

        Ok(stats)
    }
}
