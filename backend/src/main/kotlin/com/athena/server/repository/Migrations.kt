package com.athena.server.repository

import java.sql.Connection

/**
 * Schema migrations, applied in order inside one transaction at start-up. A migration is never edited once it has
 * shipped: add a new one instead. Times are epoch milliseconds (UTC) in INTEGER columns.
 */
object Migrations {
    private val steps: List<String> = listOf(
        // 1: the whole first schema.
        """
        CREATE TABLE users (
            id                    INTEGER PRIMARY KEY,
            username              TEXT    NOT NULL UNIQUE COLLATE NOCASE CHECK (length(username) BETWEEN 1 AND 64),
            display_name          TEXT    NOT NULL CHECK (length(display_name) BETWEEN 1 AND 64),
            password_hash         TEXT    NOT NULL,
            -- The vault key, wrapped by a key derived from the master password (see crypto/MasterKey.kt). Checking
            -- the master password means unwrapping it, so no separate master password hash exists.
            master_wrap           TEXT    NOT NULL,
            totp_secret_enc       BLOB,
            totp_last_step        INTEGER,
            webauthn_handle       BLOB    NOT NULL UNIQUE CHECK (length(webauthn_handle) = 32),
            created_at            INTEGER NOT NULL,
            password_changed_at   INTEGER NOT NULL
        );

        CREATE TABLE recovery_codes (
            id         INTEGER PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            code_hash  BLOB    NOT NULL UNIQUE,
            used_at    INTEGER
        );
        CREATE INDEX recovery_codes_user ON recovery_codes(user_id);

        CREATE TABLE passkeys (
            id               INTEGER PRIMARY KEY,
            user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            rp_id            TEXT    NOT NULL,
            credential_id    BLOB    NOT NULL UNIQUE,
            public_key_cose  BLOB    NOT NULL,
            signature_count  INTEGER NOT NULL DEFAULT 0 CHECK (signature_count >= 0),
            label            TEXT    NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
            created_at       INTEGER NOT NULL,
            last_used_at     INTEGER
        );
        CREATE INDEX passkeys_user ON passkeys(user_id, rp_id);

        -- Single-use tokens made by athena-admin (for example to enrol the first passkey). Only the hash is kept.
        CREATE TABLE enrol_tokens (
            token_hash  BLOB    PRIMARY KEY CHECK (length(token_hash) = 32),
            user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            purpose     TEXT    NOT NULL CHECK (purpose IN ('PASSKEY')),
            created_at  INTEGER NOT NULL,
            expires_at  INTEGER NOT NULL,
            used_at     INTEGER
        ) WITHOUT ROWID;

        CREATE TABLE sessions (
            id                INTEGER PRIMARY KEY,
            public_id         TEXT    NOT NULL UNIQUE,
            token_hash        BLOB    NOT NULL UNIQUE CHECK (length(token_hash) = 32),
            user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token        TEXT    NOT NULL,
            created_at        INTEGER NOT NULL,
            last_seen_at      INTEGER NOT NULL,
            idle_expires_at   INTEGER NOT NULL,
            expires_at        INTEGER NOT NULL,
            elevated_until    INTEGER NOT NULL DEFAULT 0,
            step_up_failures  INTEGER NOT NULL DEFAULT 0 CHECK (step_up_failures >= 0),
            ingress           TEXT    NOT NULL CHECK (ingress IN ('TUNNEL', 'PRIVATE')),
            ip                TEXT    NOT NULL,
            place             TEXT    NOT NULL CHECK (place IN ('HOME', 'TAILNET', 'LOCAL', 'OUTSIDE')),
            country           TEXT,
            user_agent        TEXT    NOT NULL,
            ua_family         TEXT    NOT NULL,
            device_label      TEXT    NOT NULL,
            flagged           INTEGER NOT NULL DEFAULT 0 CHECK (flagged IN (0, 1))
        );
        CREATE INDEX sessions_user ON sessions(user_id);
        CREATE INDEX sessions_expires ON sessions(expires_at);

        -- Places (country and network prefix) a user signed in from, for the unfamiliar sign-in alert.
        CREATE TABLE known_places (
            user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            place_key     TEXT    NOT NULL,
            last_seen_at  INTEGER NOT NULL,
            PRIMARY KEY (user_id, place_key)
        ) WITHOUT ROWID;

        -- Failures with the right password: a wrong second factor, a wrong master password, a failed step-up.
        -- Wrong passwords are not stored per account (they are throttled per IP in memory), so nobody who only
        -- knows the username can lock the owner out.
        CREATE TABLE login_failures (
            id       INTEGER PRIMARY KEY,
            user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            ingress  TEXT    NOT NULL CHECK (ingress IN ('TUNNEL', 'PRIVATE')),
            ip       TEXT    NOT NULL,
            kind     TEXT    NOT NULL CHECK (kind IN ('SECOND_FACTOR', 'MASTER', 'STEP_UP', 'PASSWORD')),
            at       INTEGER NOT NULL
        );
        CREATE INDEX login_failures_user_at ON login_failures(user_id, ingress, at);

        -- A block applies to one ingress, so failures from the internet never lock the owner out over Tailscale.
        CREATE TABLE account_blocks (
            user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            ingress        TEXT    NOT NULL CHECK (ingress IN ('TUNNEL', 'PRIVATE')),
            blocked_until  INTEGER NOT NULL,
            reason         TEXT    NOT NULL,
            PRIMARY KEY (user_id, ingress)
        ) WITHOUT ROWID;

        -- The owner's sensitive notes. Title and body are AES-256-GCM under the vault key, which only exists in
        -- memory while Lockdown is off. Bound to the row by the AAD, so ciphertexts can't be swapped.
        CREATE TABLE vault_items (
            id          INTEGER PRIMARY KEY,
            user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title_enc   BLOB    NOT NULL,
            body_enc    BLOB    NOT NULL,
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL
        );
        CREATE INDEX vault_items_user ON vault_items(user_id);

        CREATE TABLE settings (
            key         TEXT    PRIMARY KEY,
            value       TEXT    NOT NULL,
            updated_at  INTEGER NOT NULL
        ) WITHOUT ROWID;

        CREATE TABLE sd_wear (
            id                   INTEGER PRIMARY KEY CHECK (id = 1),
            total_written_bytes  INTEGER NOT NULL CHECK (total_written_bytes >= 0),
            base_bytes           INTEGER NOT NULL CHECK (base_bytes >= 0),
            last_raw_sectors     INTEGER NOT NULL,
            last_boot_id         TEXT    NOT NULL,
            undo_base_bytes      INTEGER,
            undo_until           INTEGER,
            updated_at           INTEGER NOT NULL
        );

        CREATE TABLE metric_buckets (
            bucket_start     INTEGER PRIMARY KEY,
            samples          INTEGER NOT NULL CHECK (samples > 0),
            pc_w_avg         REAL,
            pc_w_max         REAL,
            pi_w_avg         REAL,
            pi_w_max         REAL,
            pi_temp_avg      REAL,
            pi_temp_max      REAL,
            pc_cpu_temp_avg  REAL,
            pc_cpu_temp_max  REAL,
            pc_gpu_temp_avg  REAL,
            pc_gpu_temp_max  REAL,
            pc_awake_ratio   REAL    NOT NULL CHECK (pc_awake_ratio BETWEEN 0 AND 1)
        ) WITHOUT ROWID;

        CREATE TABLE alerts (
            id            INTEGER PRIMARY KEY,
            rule          TEXT    NOT NULL,
            subject       TEXT    NOT NULL DEFAULT '',
            level         TEXT    NOT NULL CHECK (level IN ('INFO', 'WARN', 'CRIT')),
            live          INTEGER NOT NULL CHECK (live IN (0, 1)),
            title         TEXT    NOT NULL,
            detail        TEXT    NOT NULL,
            node          TEXT,
            created_at    INTEGER NOT NULL,
            resolved_at   INTEGER,
            dismissed_at  INTEGER
        );
        CREATE UNIQUE INDEX alerts_open ON alerts(rule, subject) WHERE resolved_at IS NULL AND dismissed_at IS NULL;
        CREATE INDEX alerts_created ON alerts(created_at);

        -- Hash-chained: each row stores the hash of the row before it. prev_hash is unique, so two writers can't
        -- both extend the same head. The id is the order (the Pi's clock can jump).
        CREATE TABLE audit_log (
            id          INTEGER PRIMARY KEY,
            at          INTEGER NOT NULL,
            type        TEXT    NOT NULL,
            user_id     INTEGER,
            session_id  TEXT,
            ip          TEXT,
            ingress     TEXT,
            detail      TEXT    NOT NULL,
            prev_hash   BLOB    NOT NULL UNIQUE CHECK (length(prev_hash) = 32),
            hash        BLOB    NOT NULL CHECK (length(hash) = 32)
        );
        CREATE INDEX audit_log_at ON audit_log(at);

        CREATE TABLE signing_keys (
            id               TEXT    PRIMARY KEY,
            algorithm        TEXT    NOT NULL,
            public_key       BLOB    NOT NULL,
            private_key_enc  BLOB    NOT NULL,
            created_at       INTEGER NOT NULL,
            retired_at       INTEGER
        ) WITHOUT ROWID;

        CREATE TABLE audit_checkpoints (
            id             INTEGER PRIMARY KEY,
            at             INTEGER NOT NULL,
            last_audit_id  INTEGER NOT NULL,
            head_hash      BLOB    NOT NULL CHECK (length(head_hash) = 32),
            algorithm      TEXT    NOT NULL,
            key_id         TEXT    NOT NULL REFERENCES signing_keys(id),
            signature      BLOB    NOT NULL
        );

        CREATE TABLE remote_sessions (
            id               INTEGER PRIMARY KEY,
            session_id       TEXT    NOT NULL,
            user_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            started_at       INTEGER NOT NULL,
            ended_at         INTEGER,
            end_reason       TEXT,
            ip               TEXT    NOT NULL,
            place            TEXT    NOT NULL
        );
        CREATE INDEX remote_sessions_started ON remote_sessions(started_at);
        """,
    )

    val latest: Int get() = steps.size

    fun apply(conn: Connection) {
        val current = conn.createStatement().use { st -> st.executeQuery("PRAGMA user_version").use { it.next(); it.getInt(1) } }
        require(current <= steps.size) { "The database is from a newer Athena (schema $current, this build knows ${steps.size})" }
        for (version in current + 1..steps.size) {
            conn.createStatement().use { st ->
                splitStatements(steps[version - 1]).forEach(st::execute)
                st.execute("PRAGMA user_version = $version")
            }
        }
    }

    /** Splits on `;` after dropping `--` comments. The schema has no `;` inside strings. */
    private fun splitStatements(sql: String): List<String> =
        sql.lines().joinToString("\n") { it.substringBefore("--") }
            .split(';').map { it.trim() }.filter { it.isNotEmpty() }
}
