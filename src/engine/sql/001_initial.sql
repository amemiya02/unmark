-- =============================================================================================
-- Unmark schema, migration 001 (initial).
--
-- Conventions
--   * Every table is STRICT; booleans are INTEGER 0/1 with CHECK constraints.
--   * Timestamps are INTEGER Windows FILETIME values (100 ns ticks since 1601-01-01 UTC).
--   * Text is UTF-8 (WTF-8 for file system / registry names that are not well-formed UTF-16).
--   * *_key columns hold the invariant upper-cased form used for case-insensitive lookups.
--   * Foreign keys are enforced by the connection (PRAGMA foreign_keys = ON).
-- The migration runner executes this file inside a single transaction.
-- =============================================================================================

-- ---------------------------------------------------------------------------------------------
-- Install sessions: one row per tracked installation.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE install_sessions (
    id                      INTEGER PRIMARY KEY,
    uuid                    TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
    display_name            TEXT    NOT NULL CHECK (length(display_name) BETWEEN 1 AND 512),
    product_name            TEXT,
    publisher               TEXT,
    product_version         TEXT,
    msi_product_code        TEXT,
    install_location        TEXT,
    uninstall_string        TEXT,
    quiet_uninstall_string  TEXT,
    uninstall_key_path      TEXT,
    installer_path          TEXT,
    installer_sha256        TEXT    CHECK (installer_sha256 IS NULL OR length(installer_sha256) = 64),
    user_sid                TEXT,
    state                   TEXT    NOT NULL CHECK (state IN (
                                        'tracking', 'reconciling', 'completed', 'failed', 'cancelled',
                                        'uninstalling', 'uninstalled', 'partially_uninstalled')),
    started_at              INTEGER NOT NULL,
    ended_at                INTEGER CHECK (ended_at IS NULL OR ended_at >= started_at),
    etw_events_lost         INTEGER NOT NULL DEFAULT 0 CHECK (etw_events_lost >= 0),
    etw_buffers_lost        INTEGER NOT NULL DEFAULT 0 CHECK (etw_buffers_lost >= 0),
    usn_cursors_json        TEXT    CHECK (usn_cursors_json IS NULL OR json_valid(usn_cursors_json)),
    stats_json              TEXT    CHECK (stats_json IS NULL OR json_valid(stats_json)),
    error_message           TEXT,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
) STRICT;

CREATE INDEX ix_install_sessions_state ON install_sessions (state, started_at DESC);
CREATE INDEX ix_install_sessions_product ON install_sessions (msi_product_code) WHERE msi_product_code IS NOT NULL;

-- ---------------------------------------------------------------------------------------------
-- Process tree observed during a session (installer root, children, brokers).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE session_processes (
    id              INTEGER PRIMARY KEY,
    session_id      INTEGER NOT NULL REFERENCES install_sessions (id) ON DELETE CASCADE,
    pid             INTEGER NOT NULL CHECK (pid >= 0),
    parent_pid      INTEGER,
    image_path      TEXT    NOT NULL DEFAULT '',
    command_line    TEXT    NOT NULL DEFAULT '',
    started_at      INTEGER NOT NULL,
    ended_at        INTEGER,
    exit_code       INTEGER,
    is_root         INTEGER NOT NULL DEFAULT 0 CHECK (is_root IN (0, 1)),
    is_broker       INTEGER NOT NULL DEFAULT 0 CHECK (is_broker IN (0, 1)),
    UNIQUE (session_id, pid, started_at)
) STRICT;

CREATE INDEX ix_session_processes_session ON session_processes (session_id);

-- ---------------------------------------------------------------------------------------------
-- File system artifacts (files, directories, reparse points, hard links, ADS).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE file_artifacts (
    id                   INTEGER PRIMARY KEY,
    session_id           INTEGER NOT NULL REFERENCES install_sessions (id) ON DELETE CASCADE,
    path                 TEXT    NOT NULL CHECK (length(path) > 0),
    path_key             TEXT    NOT NULL CHECK (length(path_key) > 0),
    stream_name          TEXT    NOT NULL DEFAULT '',            -- '' = default data stream
    op_type              TEXT    NOT NULL CHECK (op_type IN ('created', 'modified', 'deleted')),
    is_directory         INTEGER NOT NULL DEFAULT 0 CHECK (is_directory IN (0, 1)),
    post_install_sha256  TEXT    CHECK (post_install_sha256 IS NULL OR length(post_install_sha256) = 64),
    post_install_size    INTEGER CHECK (post_install_size IS NULL OR post_install_size >= 0),
    post_install_mtime   INTEGER,
    file_attributes      INTEGER,
    is_reparse_point     INTEGER NOT NULL DEFAULT 0 CHECK (is_reparse_point IN (0, 1)),
    reparse_tag          INTEGER,
    reparse_target       TEXT,
    hard_link_count      INTEGER CHECK (hard_link_count IS NULL OR hard_link_count >= 1),
    volume_serial        INTEGER,
    file_reference       TEXT,
    renamed_from         TEXT,
    renamed_origin_modified INTEGER NOT NULL DEFAULT 0 CHECK (renamed_origin_modified IN (0, 1)),
    attribution          TEXT    NOT NULL CHECK (attribution IN ('process', 'broker', 'correlated', 'unattributed')),
    confidence           TEXT    NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    attributed_pid       INTEGER,
    is_excluded          INTEGER NOT NULL DEFAULT 0 CHECK (is_excluded IN (0, 1)),
    exclusion_reason     TEXT,
    quarantine_path      TEXT,
    first_seen           INTEGER NOT NULL DEFAULT 0,
    last_seen            INTEGER NOT NULL DEFAULT 0,
    -- A deleted object has no post-install state.
    CHECK (op_type <> 'deleted' OR (post_install_sha256 IS NULL AND post_install_size IS NULL)),
    -- Directories and reparse points are never content-hashed.
    CHECK (post_install_sha256 IS NULL OR (is_directory = 0 AND is_reparse_point = 0)),
    -- A path may change kind (file deleted, directory created): both rows are kept.
    UNIQUE (session_id, path_key, stream_name, is_directory)
) STRICT;

CREATE INDEX ix_file_artifacts_session ON file_artifacts (session_id, op_type);
CREATE INDEX ix_file_artifacts_path_key ON file_artifacts (path_key);

-- ---------------------------------------------------------------------------------------------
-- Registry artifacts with exact binary Before-/After-State.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE registry_artifacts (
    id                 INTEGER PRIMARY KEY,
    session_id         INTEGER NOT NULL REFERENCES install_sessions (id) ON DELETE CASCADE,
    hive               TEXT    NOT NULL CHECK (hive IN ('HKLM', 'HKU')),
    subkey             TEXT    NOT NULL,
    subkey_key         TEXT    NOT NULL,
    artifact_kind      TEXT    NOT NULL CHECK (artifact_kind IN ('key', 'value')),
    value_name         TEXT,                                     -- NULL for keys, '' = default value
    value_name_key     TEXT    NOT NULL DEFAULT '',
    wow64_view         INTEGER NOT NULL DEFAULT 64 CHECK (wow64_view IN (32, 64)),
    op_type            TEXT    NOT NULL CHECK (op_type IN ('created', 'modified', 'deleted')),
    -- Any DWORD is a legal value type (device property types use 0xFFFF00xx).
    reg_type           INTEGER CHECK (reg_type IS NULL OR reg_type BETWEEN 0 AND 4294967295),  -- after-state type
    before_reg_type    INTEGER CHECK (before_reg_type IS NULL OR before_reg_type BETWEEN 0 AND 4294967295),
    before_state_blob  BLOB,
    after_state_blob   BLOB,
    attribution        TEXT    NOT NULL CHECK (attribution IN ('process', 'broker', 'correlated', 'unattributed')),
    confidence         TEXT    NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    attributed_pid     INTEGER,
    is_excluded        INTEGER NOT NULL DEFAULT 0 CHECK (is_excluded IN (0, 1)),
    exclusion_reason   TEXT,
    first_seen         INTEGER NOT NULL DEFAULT 0,
    last_seen          INTEGER NOT NULL DEFAULT 0,
    CHECK ((artifact_kind = 'key' AND value_name IS NULL AND before_state_blob IS NULL AND after_state_blob IS NULL)
        OR (artifact_kind = 'value' AND value_name IS NOT NULL)),
    -- Values that existed before the session must carry their exact Before-State.
    CHECK (artifact_kind = 'key' OR op_type = 'created'
        OR (before_reg_type IS NOT NULL AND before_state_blob IS NOT NULL)),
    -- Values that exist after the session must carry their After-State.
    CHECK (artifact_kind = 'key' OR op_type = 'deleted'
        OR (reg_type IS NOT NULL AND after_state_blob IS NOT NULL)),
    UNIQUE (session_id, hive, subkey_key, artifact_kind, value_name_key)
) STRICT;

CREATE INDEX ix_registry_artifacts_session ON registry_artifacts (session_id, artifact_kind, op_type);
CREATE INDEX ix_registry_artifacts_key ON registry_artifacts (hive, subkey_key);

-- ---------------------------------------------------------------------------------------------
-- Higher-level system artifacts (services, tasks, firewall rules, certificates, ...).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE system_artifacts (
    id                 INTEGER PRIMARY KEY,
    session_id         INTEGER NOT NULL REFERENCES install_sessions (id) ON DELETE CASCADE,
    artifact_type      TEXT    NOT NULL CHECK (artifact_type IN (
                                   'service', 'scheduled_task', 'environment_variable', 'firewall_rule',
                                   'font', 'root_certificate', 'wmi_subscription', 'com_class', 'prog_id',
                                   'file_association', 'shell_extension', 'uninstall_entry', 'startup_entry')),
    identifier         TEXT    NOT NULL CHECK (length(identifier) > 0),
    identifier_key     TEXT    NOT NULL,
    op_type            TEXT    NOT NULL CHECK (op_type IN ('created', 'modified', 'deleted')),
    before_state_json  TEXT    CHECK (before_state_json IS NULL OR json_valid(before_state_json)),
    after_state_json   TEXT    CHECK (after_state_json IS NULL OR json_valid(after_state_json)),
    attribution        TEXT    NOT NULL CHECK (attribution IN ('process', 'broker', 'correlated', 'unattributed')),
    confidence         TEXT    NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    attributed_pid     INTEGER,
    is_excluded        INTEGER NOT NULL DEFAULT 0 CHECK (is_excluded IN (0, 1)),
    exclusion_reason   TEXT,
    first_seen         INTEGER NOT NULL DEFAULT 0,
    last_seen          INTEGER NOT NULL DEFAULT 0,
    CHECK (op_type = 'created' OR before_state_json IS NOT NULL),
    CHECK (op_type = 'deleted' OR after_state_json IS NOT NULL),
    UNIQUE (session_id, artifact_type, identifier_key)
) STRICT;

CREATE INDEX ix_system_artifacts_session ON system_artifacts (session_id, artifact_type);

-- ---------------------------------------------------------------------------------------------
-- Uninstall runs: one execution of the 5-stage pipeline for a session.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE uninstall_runs (
    id                INTEGER PRIMARY KEY,
    uuid              TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
    session_id        INTEGER NOT NULL REFERENCES install_sessions (id) ON DELETE CASCADE,
    state             TEXT    NOT NULL CHECK (state IN (
                                  'planned', 'running', 'awaiting_input', 'completed',
                                  'completed_with_warnings', 'failed', 'cancelled', 'rolled_back')),
    current_stage     INTEGER NOT NULL DEFAULT 0 CHECK (current_stage BETWEEN 0 AND 5),
    plan_json         TEXT    NOT NULL CHECK (json_valid(plan_json)),
    result_json       TEXT    CHECK (result_json IS NULL OR json_valid(result_json)),
    requested_by_sid  TEXT,
    reboot_required   INTEGER NOT NULL DEFAULT 0 CHECK (reboot_required IN (0, 1)),
    created_at        INTEGER NOT NULL,
    started_at        INTEGER,
    ended_at          INTEGER,
    CHECK (ended_at IS NULL OR started_at IS NOT NULL)
) STRICT;

CREATE INDEX ix_uninstall_runs_session ON uninstall_runs (session_id, created_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Quarantine vault index. Payloads live in AES-256-GCM encrypted files inside the vault
-- directory; rows survive session deletion so a restore is always possible until expiry.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE quarantine_entries (
    id                   INTEGER PRIMARY KEY,
    uuid                 TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
    session_id           INTEGER REFERENCES install_sessions (id) ON DELETE SET NULL,
    run_id               INTEGER REFERENCES uninstall_runs (id) ON DELETE SET NULL,
    entry_kind           TEXT    NOT NULL CHECK (entry_kind IN (
                                     'file', 'directory', 'registry_tree', 'registry_value', 'system_object')),
    original_identifier  TEXT    NOT NULL CHECK (length(original_identifier) > 0),
    vault_file           TEXT    NOT NULL UNIQUE,
    plaintext_sha256     TEXT    NOT NULL CHECK (length(plaintext_sha256) = 64),
    plaintext_size       INTEGER NOT NULL CHECK (plaintext_size >= 0),
    ciphertext_size      INTEGER NOT NULL CHECK (ciphertext_size >= 0),
    metadata_json        TEXT    CHECK (metadata_json IS NULL OR json_valid(metadata_json)),
    state                TEXT    NOT NULL CHECK (state IN ('stored', 'restored', 'purged', 'corrupt')),
    created_at           INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL,
    restored_at          INTEGER,
    purged_at            INTEGER,
    CHECK (expires_at > created_at),
    CHECK (state <> 'restored' OR restored_at IS NOT NULL),
    CHECK (state <> 'purged' OR purged_at IS NOT NULL)
) STRICT;

CREATE INDEX ix_quarantine_entries_state ON quarantine_entries (state, expires_at);
CREATE INDEX ix_quarantine_entries_run ON quarantine_entries (run_id);
CREATE INDEX ix_quarantine_entries_session ON quarantine_entries (session_id);

-- ---------------------------------------------------------------------------------------------
-- Append-only, hash-chained audit log. No foreign keys on purpose: audit rows must outlive
-- every other object. row_hash = SHA-256(canonical row || prev_hash), verified by the engine.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE audit_logs (
    id           INTEGER PRIMARY KEY,
    ts           INTEGER NOT NULL,
    session_id   INTEGER,
    run_id       INTEGER,
    stage        INTEGER CHECK (stage IS NULL OR stage BETWEEN 0 AND 5),
    actor_sid    TEXT    NOT NULL DEFAULT '',
    action       TEXT    NOT NULL CHECK (length(action) > 0),
    target       TEXT    NOT NULL DEFAULT '',
    outcome      TEXT    NOT NULL CHECK (outcome IN ('success', 'failure', 'skipped', 'info', 'warning')),
    detail_json  TEXT    CHECK (detail_json IS NULL OR json_valid(detail_json)),
    prev_hash    TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    row_hash     TEXT    NOT NULL UNIQUE CHECK (length(row_hash) = 64)
) STRICT;

CREATE INDEX ix_audit_logs_session ON audit_logs (session_id, id);
CREATE INDEX ix_audit_logs_run ON audit_logs (run_id, id);

CREATE TRIGGER trg_audit_logs_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

CREATE TRIGGER trg_audit_logs_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'audit_logs is append-only');
END;

-- ---------------------------------------------------------------------------------------------
-- Key/value settings (retention, thresholds); values are JSON.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE settings (
    key         TEXT    PRIMARY KEY CHECK (length(key) > 0),
    value_json  TEXT    NOT NULL CHECK (json_valid(value_json)),
    updated_at  INTEGER NOT NULL
) STRICT;
