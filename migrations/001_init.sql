-- File: migrations/001_init.sql

-- events table: stores every event from all honeypots
CREATE TABLE IF NOT EXISTS events (
    id            VARCHAR(36) PRIMARY KEY,
    type          VARCHAR(10) NOT NULL,          -- 'ssh' or 'http'
    timestamp     TIMESTAMPTZ NOT NULL,
    source_ip     VARCHAR(45) NOT NULL,          -- IPv4 or IPv6
    source_port   INTEGER NOT NULL,
    dest_port     INTEGER NOT NULL,
    protocol      VARCHAR(10) NOT NULL DEFAULT 'tcp',

    -- SSH fields (NULL if type = 'http')
    ssh_user       TEXT,
    ssh_password   TEXT,
    ssh_client_ver TEXT,
    ssh_commands   TEXT,
    duration_ms    BIGINT NOT NULL DEFAULT 0,

    -- HTTP fields (NULL if type = 'ssh')
    http_method     VARCHAR(32),
    http_path       TEXT,
    http_user_agent TEXT,
    http_headers    TEXT,
    http_body       TEXT,
    http_status     INTEGER NOT NULL DEFAULT 0,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index on source_ip: fast lookup by attacker IP
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip);

-- Index on timestamp: fast lookup by time range
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp DESC);

-- Composite index: filter by type + timestamp
CREATE INDEX IF NOT EXISTS idx_events_type_timestamp ON events (type, timestamp DESC);


-- iocs table: extracted indicators of compromise
CREATE TABLE IF NOT EXISTS iocs (
    id         VARCHAR(36) PRIMARY KEY,
    event_id   VARCHAR(36) NOT NULL REFERENCES events(id),
    type       VARCHAR(20) NOT NULL,             -- 'ip', 'credential', 'payload', 'user_agent'
    value      TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen  TIMESTAMPTZ NOT NULL,
    count      INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs (type);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs (value);
CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs (type, value);


-- attack_mappings table: maps behavior -> MITRE ATT&CK
CREATE TABLE IF NOT EXISTS attack_mappings (
    id             VARCHAR(36) PRIMARY KEY,
    event_id       VARCHAR(36) NOT NULL REFERENCES events(id),
    tactic_id      VARCHAR(10) NOT NULL,          -- e.g., "TA0006"
    tactic_name    VARCHAR(100) NOT NULL,
    technique_id   VARCHAR(20) NOT NULL,           -- e.g., "T1110.001"
    technique_name VARCHAR(200) NOT NULL,
    confidence     VARCHAR(10) NOT NULL DEFAULT 'medium',
    detected_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_attack_mappings_technique ON attack_mappings (technique_id);
CREATE INDEX IF NOT EXISTS idx_attack_mappings_tactic ON attack_mappings (tactic_id);

-- ip_profiles table: tracks per-IP persistence, commands, and adaptive anti-spam state
CREATE TABLE IF NOT EXISTS ip_profiles (
    source_ip       VARCHAR(45) PRIMARY KEY,
    first_seen      TIMESTAMPTZ NOT NULL,
    last_seen       TIMESTAMPTZ NOT NULL,
    total_events    INTEGER NOT NULL DEFAULT 0,
    ssh_events      INTEGER NOT NULL DEFAULT 0,
    http_events     INTEGER NOT NULL DEFAULT 0,
    rejected_auths  INTEGER NOT NULL DEFAULT 0,
    unique_creds    INTEGER NOT NULL DEFAULT 0,
    commands_seen   TEXT NOT NULL DEFAULT '',
    behavior_label  VARCHAR(50) NOT NULL DEFAULT '',
    deny_all_until  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ip_profiles_last_seen ON ip_profiles (last_seen DESC);

-- ip_credentials table: deduplicated wordlist harvested per attacker IP
CREATE TABLE IF NOT EXISTS ip_credentials (
    source_ip     VARCHAR(45) NOT NULL,
    username      VARCHAR(200) NOT NULL,
    password      VARCHAR(200) NOT NULL,
    first_seen    TIMESTAMPTZ NOT NULL,
    last_seen     TIMESTAMPTZ NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    accepted      BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (source_ip, username, password)
);

CREATE INDEX IF NOT EXISTS idx_ip_creds_ip_count ON ip_credentials (source_ip, attempt_count DESC);

