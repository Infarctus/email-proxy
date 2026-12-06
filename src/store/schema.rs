use super::*;

impl Store {
    pub(super) fn init_and_migrate(
        conn: &mut Connection,
        config: &Config,
    ) -> Result<(), StoreError> {
        let user_version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let has_addresses: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='addresses'",
                [],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        if has_addresses && user_version > SCHEMA_VERSION {
            return Err(StoreError::Internal(format!(
                "database schema version v{user_version} is newer than this binary supports (v{SCHEMA_VERSION}); upgrade email-proxy instead of downgrading"
            )));
        }

        if !has_addresses {
            // Fresh DB: create current schema directly
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE addresses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    local_part TEXT NOT NULL UNIQUE,
                    owner_id TEXT,
                    owner_name TEXT,
                    created_at INTEGER NOT NULL,
                    last_activity_at INTEGER NOT NULL,
                    locked_until INTEGER,
                    extensions INTEGER NOT NULL DEFAULT 0,
                    is_permanent INTEGER NOT NULL DEFAULT 0,
                    forward_email_enabled INTEGER NOT NULL DEFAULT 0,
                    forward_webhook_enabled INTEGER NOT NULL DEFAULT 0,
                    forward_keep_copy INTEGER NOT NULL DEFAULT 0,
                    forward_email_override TEXT,
                    forward_webhook_override TEXT,
                    last_forward_at INTEGER,
                    last_forward_error TEXT,
                    lock_password_hash TEXT
                );

                CREATE INDEX idx_addresses_owner
                    ON addresses(owner_id, is_permanent, locked_until);
                CREATE INDEX idx_addresses_locked_until
                    ON addresses(locked_until) WHERE locked_until IS NOT NULL;
                CREATE INDEX idx_addresses_last_activity
                    ON addresses(last_activity_at);

                CREATE TABLE messages (
                    id TEXT PRIMARY KEY,
                    address_id INTEGER NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
                    received_at INTEGER NOT NULL,
                    first_read_at INTEGER,
                    extended_until INTEGER,
                    unread_ttl_secs INTEGER NOT NULL DEFAULT 86400,
                    read_ttl_secs INTEGER NOT NULL DEFAULT 14400,
                    expires_at INTEGER GENERATED ALWAYS AS (
                        MAX(
                            MIN(received_at + unread_ttl_secs, COALESCE(first_read_at + read_ttl_secs, received_at + unread_ttl_secs)),
                            COALESCE(extended_until, 0)
                        )
                    ) STORED,
                    size_bytes INTEGER NOT NULL,
                    disk_bytes INTEGER NOT NULL,
                    envelope_from TEXT NOT NULL,
                    envelope_to TEXT NOT NULL,
                    header_from TEXT NOT NULL,
                    header_to TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    has_attachments INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX idx_messages_addr_received
                    ON messages(address_id, received_at DESC);
                CREATE INDEX idx_messages_expires
                    ON messages(expires_at);

                CREATE TABLE user_settings (
                    user_id TEXT PRIMARY KEY,
                    default_forward_email TEXT,
                    default_forward_webhook TEXT,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE tombstones (
                    local_part TEXT PRIMARY KEY,
                    former_owner_id TEXT NOT NULL,
                    released_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX idx_tombstones_expires ON tombstones(expires_at);

                CREATE TABLE user_relay_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );

                CREATE TABLE forward_email_verifications (
                    user_id TEXT NOT NULL,
                    email_canonical TEXT NOT NULL,
                    email_display TEXT NOT NULL,
                    verified_at INTEGER,
                    token_hash TEXT UNIQUE,
                    token_created_at INTEGER,
                    token_expires_at INTEGER,
                    PRIMARY KEY (user_id, email_canonical)
                );
                CREATE INDEX idx_fev_token_hash
                    ON forward_email_verifications(token_hash) WHERE token_hash IS NOT NULL;
                CREATE INDEX idx_fev_expires
                    ON forward_email_verifications(token_expires_at) WHERE verified_at IS NULL;

                CREATE TABLE forward_email_refusals (
                    email_canonical TEXT PRIMARY KEY,
                    refused_at INTEGER NOT NULL
                );

                CREATE TABLE user_verify_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );

                CREATE TABLE storage_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    msg_count INTEGER NOT NULL,
                    msg_bytes INTEGER NOT NULL
                );
                INSERT INTO storage_stats (id, msg_count, msg_bytes)
                    SELECT 1, 0, 0;
                CREATE TRIGGER messages_stats_insert AFTER INSERT ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count + 1, msg_bytes = msg_bytes + NEW.disk_bytes
                    WHERE id = 1;
                END;
                CREATE TRIGGER messages_stats_delete AFTER DELETE ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count - 1, msg_bytes = msg_bytes - OLD.disk_bytes
                    WHERE id = 1;
                END;
                ",
            )?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
            return Ok(());
        }

        if user_version < 2 {
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let msg_cols = Self::table_columns(conn, "messages")?;

            let tx = conn.transaction()?;

            // 1. Add permanent + forwarding columns to addresses
            let alter_stmts: &[(&str, &str)] = &[
                (
                    "is_permanent",
                    "ALTER TABLE addresses ADD COLUMN is_permanent INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_email_enabled",
                    "ALTER TABLE addresses ADD COLUMN forward_email_enabled INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_webhook_enabled",
                    "ALTER TABLE addresses ADD COLUMN forward_webhook_enabled INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "forward_email_override",
                    "ALTER TABLE addresses ADD COLUMN forward_email_override TEXT",
                ),
                (
                    "forward_webhook_override",
                    "ALTER TABLE addresses ADD COLUMN forward_webhook_override TEXT",
                ),
                (
                    "last_forward_at",
                    "ALTER TABLE addresses ADD COLUMN last_forward_at INTEGER",
                ),
                (
                    "last_forward_error",
                    "ALTER TABLE addresses ADD COLUMN last_forward_error TEXT",
                ),
            ];
            for (col, sql) in alter_stmts {
                if !addr_cols.contains(*col) {
                    tx.execute_batch(sql)?;
                }
            }
            tx.execute_batch(
                "DROP INDEX IF EXISTS idx_addresses_owner;
                 CREATE INDEX IF NOT EXISTS idx_addresses_owner ON addresses(owner_id, is_permanent, locked_until);",
            )?;

            // 2. Rebuild messages table with per-row unread_ttl_secs / read_ttl_secs, preserving extended_until
            if !msg_cols.contains("unread_ttl_secs") {
                let unread = config.unread_ttl_secs;
                let read = config.read_ttl_secs;
                let ext_expr = if msg_cols.contains("extended_until") {
                    "extended_until"
                } else {
                    "NULL"
                };
                tx.execute_batch(&format!(
                    "
                    CREATE TABLE messages_v2 (
                        id TEXT PRIMARY KEY,
                        address_id INTEGER NOT NULL REFERENCES addresses(id) ON DELETE CASCADE,
                        received_at INTEGER NOT NULL,
                        first_read_at INTEGER,
                        extended_until INTEGER,
                        unread_ttl_secs INTEGER NOT NULL DEFAULT {unread},
                        read_ttl_secs INTEGER NOT NULL DEFAULT {read},
                        expires_at INTEGER GENERATED ALWAYS AS (
                            MAX(
                                MIN(received_at + unread_ttl_secs, COALESCE(first_read_at + read_ttl_secs, received_at + unread_ttl_secs)),
                                COALESCE(extended_until, 0)
                            )
                        ) STORED,
                        size_bytes INTEGER NOT NULL,
                        envelope_from TEXT NOT NULL,
                        envelope_to TEXT NOT NULL,
                        header_from TEXT NOT NULL,
                        header_to TEXT NOT NULL,
                        subject TEXT NOT NULL,
                        snippet TEXT NOT NULL,
                        has_attachments INTEGER NOT NULL DEFAULT 0
                    );

                    INSERT INTO messages_v2 (
                        id, address_id, received_at, first_read_at, extended_until,
                        unread_ttl_secs, read_ttl_secs,
                        size_bytes, envelope_from, envelope_to, header_from, header_to,
                        subject, snippet, has_attachments
                    )
                    SELECT
                        id, address_id, received_at, first_read_at, {ext_expr},
                        {unread}, {read},
                        size_bytes, envelope_from, envelope_to, header_from, header_to,
                        subject, snippet, has_attachments
                    FROM messages;

                    DROP TABLE messages;
                    ALTER TABLE messages_v2 RENAME TO messages;

                    CREATE INDEX idx_messages_addr_received
                        ON messages(address_id, received_at DESC);
                    CREATE INDEX idx_messages_expires
                        ON messages(expires_at);
                    "
                ))?;
            }

            // 3. Create supporting tables
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS user_settings (
                    user_id TEXT PRIMARY KEY,
                    default_forward_email TEXT,
                    default_forward_webhook TEXT,
                    updated_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tombstones (
                    local_part TEXT PRIMARY KEY,
                    former_owner_id TEXT NOT NULL,
                    released_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tombstones_expires ON tombstones(expires_at);

                CREATE TABLE IF NOT EXISTS user_relay_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );
                ",
            )?;

            tx.pragma_update(None, "user_version", 2)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v2");
        }

        if user_version < 3 {
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let tx = conn.transaction()?;
            if !addr_cols.contains("forward_keep_copy") {
                tx.execute_batch(
                    "ALTER TABLE addresses ADD COLUMN forward_keep_copy INTEGER NOT NULL DEFAULT 0;
                     UPDATE addresses SET forward_keep_copy = 1 WHERE is_permanent = 0;",
                )?;
            }
            tx.pragma_update(None, "user_version", 3)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v3");
        }

        if user_version < 4 {
            // Running storage counters maintained by triggers on `messages`,
            // so per-ingest quota checks do not scan the whole corpus.
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS storage_stats (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    msg_count INTEGER NOT NULL,
                    msg_bytes INTEGER NOT NULL
                );
                INSERT INTO storage_stats (id, msg_count, msg_bytes)
                    SELECT 1, COUNT(*), COALESCE(SUM(size_bytes), 0) FROM messages
                    WHERE true
                    ON CONFLICT(id) DO NOTHING;
                DROP TRIGGER IF EXISTS messages_stats_insert;
                CREATE TRIGGER messages_stats_insert AFTER INSERT ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count + 1, msg_bytes = msg_bytes + NEW.size_bytes
                    WHERE id = 1;
                END;
                DROP TRIGGER IF EXISTS messages_stats_delete;
                CREATE TRIGGER messages_stats_delete AFTER DELETE ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count - 1, msg_bytes = msg_bytes - OLD.size_bytes
                    WHERE id = 1;
                END;
                ",
            )?;
            tx.pragma_update(None, "user_version", 4)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v4");
        }

        if user_version < 5 {
            // Password-locked addresses for unauthenticated (AUTH_MODE=none) deployments.
            let addr_cols = Self::table_columns(conn, "addresses")?;
            let tx = conn.transaction()?;
            if !addr_cols.contains("lock_password_hash") {
                tx.execute_batch("ALTER TABLE addresses ADD COLUMN lock_password_hash TEXT;")?;
            }
            tx.pragma_update(None, "user_version", 5)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v5");
        }

        if user_version < 6 {
            // Per-account email forwarding opt-in verification and global permanent refusals.
            let tx = conn.transaction()?;
            tx.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS forward_email_verifications (
                    user_id TEXT NOT NULL,
                    email_canonical TEXT NOT NULL,
                    email_display TEXT NOT NULL,
                    verified_at INTEGER,
                    token_hash TEXT UNIQUE,
                    token_created_at INTEGER,
                    token_expires_at INTEGER,
                    PRIMARY KEY (user_id, email_canonical)
                );
                CREATE INDEX IF NOT EXISTS idx_fev_token_hash
                    ON forward_email_verifications(token_hash) WHERE token_hash IS NOT NULL;
                CREATE INDEX IF NOT EXISTS idx_fev_expires
                    ON forward_email_verifications(token_expires_at) WHERE verified_at IS NULL;

                CREATE TABLE IF NOT EXISTS forward_email_refusals (
                    email_canonical TEXT PRIMARY KEY,
                    refused_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_verify_usage (
                    user_id TEXT NOT NULL,
                    day_key INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (user_id, day_key)
                );
                ",
            )?;
            tx.pragma_update(None, "user_version", 6)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v6");
        }

        if user_version < 7 {
            // Separate uncompressed message size (`size_bytes`, displayed in UI)
            // from compressed on-disk blob size (`disk_bytes`, used for storage quotas).
            let msg_cols = Self::table_columns(conn, "messages")?;
            let tx = conn.transaction()?;
            if !msg_cols.contains("disk_bytes") {
                tx.execute_batch(
                    "ALTER TABLE messages ADD COLUMN disk_bytes INTEGER NOT NULL DEFAULT 0;
                     UPDATE messages SET disk_bytes = size_bytes;",
                )?;
            }
            tx.execute_batch(
                "
                DROP TRIGGER IF EXISTS messages_stats_insert;
                CREATE TRIGGER messages_stats_insert AFTER INSERT ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count + 1, msg_bytes = msg_bytes + NEW.disk_bytes
                    WHERE id = 1;
                END;
                DROP TRIGGER IF EXISTS messages_stats_delete;
                CREATE TRIGGER messages_stats_delete AFTER DELETE ON messages
                BEGIN
                    UPDATE storage_stats
                    SET msg_count = msg_count - 1, msg_bytes = msg_bytes - OLD.disk_bytes
                    WHERE id = 1;
                END;
                UPDATE storage_stats
                SET msg_count = (SELECT COUNT(*) FROM messages),
                    msg_bytes = (SELECT COALESCE(SUM(disk_bytes), 0) FROM messages)
                WHERE id = 1;
                ",
            )?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
            tracing::info!("Migrated database schema to v{SCHEMA_VERSION}");
        }

        Ok(())
    }

    fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<Result<HashSet<_>, _>>()?;
        Ok(cols)
    }
}
