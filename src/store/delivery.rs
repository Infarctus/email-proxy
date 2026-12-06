use super::*;

impl Store {
    // ---- Delivery Routing Snapshot (No Mutex Held Across Network I/O!) ----

    pub fn resolve_delivery_plan(
        &self,
        raw_local_part: &str,
        now: i64,
    ) -> Result<DeliveryPlan, StoreError> {
        let lp = Self::normalize_local_part(raw_local_part, &self.config.mail_domain)?;

        // Blackhole bounce traffic sent back to SMTP_RELAY_FROM if it lives on our domain
        if self.is_relay_bounce_local_part(&lp) {
            return Ok(DeliveryPlan::Blackhole);
        }

        // Never deliver reserved / DCV local parts (or their +tag aliases) into any inbox.
        if self.is_reserved_local_part(&lp) {
            return Err(StoreError::ReservedLocalPart(lp));
        }

        let (plan, to_unlink) = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction()?;

            let mut to_unlink = Self::purge_expired_lock_for_local_part(&tx, &lp, now)?;

            // Blackhole mail sent to an actively tombstoned permanent address (or its +tag aliases)
            // so released addresses never leak into public catch-all during the 90-day cooldown.
            let plus_base = lp.split_once('+').map(|(b, _)| b).filter(|b| !b.is_empty());
            if Self::is_tombstoned_or_base_tx(&tx, &lp, now)? {
                tx.commit()?;
                drop(conn);
                self.unlink_blobs(&to_unlink);
                return Ok(DeliveryPlan::Blackhole);
            }

            // Plus-addressing support: if `base+tag` has an owned or password-locked
            // active base address, route to `base` so mail never leaks to public catch-all.
            let mut routed_lp = lp.clone();
            if let Some(base) = plus_base {
                to_unlink.extend(Self::purge_expired_lock_for_local_part(&tx, base, now)?);
                let base_protected: Option<i64> = tx
                    .query_row(
                        "SELECT id FROM addresses
                         WHERE local_part = ?1
                           AND (owner_id IS NOT NULL OR lock_password_hash IS NOT NULL)
                           AND (is_permanent = 1 OR (locked_until IS NOT NULL AND locked_until > ?2))",
                        params![base, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                if base_protected.is_some() {
                    routed_lp = base.to_string();
                }
            }

            let addr_row: Option<ForwardPlanRow> = tx
                .query_row(
                    "SELECT owner_id, is_permanent, forward_email_enabled, forward_webhook_enabled,
                            forward_keep_copy, forward_email_override, forward_webhook_override,
                            lock_password_hash
                     FROM addresses
                     WHERE local_part = ?1",
                    params![routed_lp],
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

            let plan = match addr_row {
                Some((
                    owner_id,
                    is_perm_i,
                    fwd_email_i,
                    fwd_webhook_i,
                    fwd_keep_copy_i,
                    email_ov,
                    webhook_ov,
                    lock_hash,
                )) if owner_id.is_some() || lock_hash.is_some() => {
                    let is_permanent = is_perm_i != 0;
                    let mut forward_email_enabled =
                        fwd_email_i != 0 && self.config.enable_email_forwarding;
                    let forward_webhook_enabled =
                        fwd_webhook_i != 0 && self.config.enable_discord_forwarding;
                    let forward_keep_copy = fwd_keep_copy_i != 0;
                    let defaults_user = owner_id
                        .as_deref()
                        .unwrap_or(self.config.auth.anonymous_user_id.as_str());
                    let (def_email, def_webhook) = Self::load_user_defaults_tx(&tx, defaults_user)?;
                    let mut forward_email_target = if self.config.enable_email_forwarding {
                        email_ov.or(def_email)
                    } else {
                        None
                    };
                    if forward_email_enabled {
                        let verified = match forward_email_target.as_deref() {
                            Some(target) => {
                                Self::is_email_verified_for_user_conn(&tx, defaults_user, target)?
                            }
                            None => false,
                        };
                        if !verified {
                            forward_email_enabled = false;
                            forward_email_target = None;
                        }
                    }
                    let forward_webhook_target = if self.config.enable_discord_forwarding {
                        webhook_ov.or(def_webhook)
                    } else {
                        None
                    };
                    let no_store =
                        (forward_email_enabled || forward_webhook_enabled) && !forward_keep_copy;

                    DeliveryPlan::Deliver {
                        routed_local_part: routed_lp,
                        owner_id,
                        is_permanent,
                        no_store,
                        forward_email_enabled,
                        forward_email_target,
                        forward_webhook_enabled,
                        forward_webhook_target,
                    }
                }
                _ => DeliveryPlan::Deliver {
                    routed_local_part: routed_lp,
                    owner_id: None,
                    is_permanent: false,
                    no_store: false,
                    forward_email_enabled: false,
                    forward_email_target: None,
                    forward_webhook_enabled: false,
                    forward_webhook_target: None,
                },
            };

            tx.commit()?;
            (plan, to_unlink)
        };

        self.unlink_blobs(&to_unlink);
        Ok(plan)
    }

    pub fn record_forward_outcome(&self, local_part: &str, now: i64, error: Option<&str>) {
        let conn = self.lock_conn();
        let sanitized_err = error.map(|e| {
            let cleaned: String = e.chars().filter(|c| !c.is_control()).take(240).collect();
            cleaned
        });
        let _ = conn.execute(
            "UPDATE addresses
             SET last_forward_at = ?1, last_forward_error = ?2, last_activity_at = ?1
             WHERE local_part = ?3",
            params![now, sanitized_err, local_part],
        );
    }
}
