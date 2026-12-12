-- File: migrations/001_init.sql

-- Bảng events: lưu mọi event từ tất cả honeypot
CREATE TABLE IF NOT EXISTS events (
    id            VARCHAR(36) PRIMARY KEY,
    type          VARCHAR(10) NOT NULL,          -- 'ssh' hoặc 'http'
    timestamp     TIMESTAMPTZ NOT NULL,
    source_ip     VARCHAR(45) NOT NULL,          -- IPv4 hoặc IPv6
    source_port   INTEGER NOT NULL,
    dest_port     INTEGER NOT NULL,
    protocol      VARCHAR(10) NOT NULL DEFAULT 'tcp',

    -- SSH fields (NULL nếu type = 'http')
    ssh_user       VARCHAR(255),
    ssh_password   VARCHAR(255),
    ssh_client_ver VARCHAR(255),
    ssh_commands   TEXT,

    -- HTTP fields (NULL nếu type = 'ssh')
    http_method     VARCHAR(10),
    http_path       TEXT,
    http_user_agent TEXT,
    http_headers    TEXT,
    http_body       TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index trên source_ip: truy vấn nhanh theo IP tấn công
CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events (source_ip);

-- Index trên timestamp: truy vấn nhanh theo khoảng thời gian
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp DESC);

-- Index composite: filter theo type + timestamp
CREATE INDEX IF NOT EXISTS idx_events_type_timestamp ON events (type, timestamp DESC);


-- Bảng iocs: chỉ báo xâm nhập đã trích xuất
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


-- Bảng attack_mappings: ánh xạ hành vi → MITRE ATT&CK
CREATE TABLE IF NOT EXISTS attack_mappings (
    id             VARCHAR(36) PRIMARY KEY,
    event_id       VARCHAR(36) NOT NULL REFERENCES events(id),
    tactic_id      VARCHAR(10) NOT NULL,          -- VD: "TA0006"
    tactic_name    VARCHAR(100) NOT NULL,
    technique_id   VARCHAR(20) NOT NULL,           -- VD: "T1110.001"
    technique_name VARCHAR(200) NOT NULL,
    confidence     VARCHAR(10) NOT NULL DEFAULT 'medium',
    detected_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_attack_mappings_technique ON attack_mappings (technique_id);
CREATE INDEX IF NOT EXISTS idx_attack_mappings_tactic ON attack_mappings (tactic_id);

