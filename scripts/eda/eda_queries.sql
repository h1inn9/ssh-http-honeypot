-- File: scripts/eda/eda_queries.sql
-- Bộ truy vấn SQL khám phá dữ liệu (EDA) cho Honeypot Network (PostgreSQL)
-- Mẹo lọc nhiễu: thêm điều kiện `AND source_ip NOT IN ('<IP_TEST_CUA_BAN>')` vào từng truy vấn nếu muốn tách traffic test nội bộ.

-- ============================================================================
-- 1. TỔNG QUAN LƯU LƯỢNG & PHÂN BỐ GIAO THỨC / HTTP STATUS / THỜI LƯỢNG SSH
-- ============================================================================
SELECT
    COUNT(*) AS total_events,
    COUNT(*) FILTER (WHERE type = 'ssh') AS ssh_events,
    COUNT(*) FILTER (WHERE type = 'http') AS http_events,
    COUNT(DISTINCT source_ip) AS unique_source_ips,
    MIN(timestamp) AS first_event_utc,
    MAX(timestamp) AS last_event_utc,
    ROUND(AVG(duration_ms) FILTER (WHERE type = 'ssh'), 1) AS avg_ssh_duration_ms
FROM events;

SELECT
    http_status,
    COUNT(*) AS hit_count
FROM events
WHERE type = 'http'
GROUP BY http_status
ORDER BY hit_count DESC;

-- ============================================================================
-- 2. PHÂN BỐ LƯU LƯỢNG THEO GIỜ (PHÁT HIỆN ĐỢT QUÉT ĐỘT BIẾN)
-- ============================================================================
SELECT
    date_trunc('hour', timestamp) AS hour_utc,
    COUNT(*) AS total,
    COUNT(*) FILTER (WHERE type = 'ssh') AS ssh_count,
    COUNT(*) FILTER (WHERE type = 'http') AS http_count
FROM events
GROUP BY hour_utc
ORDER BY hour_utc DESC
LIMIT 48;

-- ============================================================================
-- 3. TOP 15 IP TẤN CÔNG & IP TẤN CÔNG ĐA DỊCH VỤ (SSH + HTTP)
-- ============================================================================
SELECT
    source_ip,
    COUNT(*) AS total_hits,
    COUNT(*) FILTER (WHERE type = 'ssh') AS ssh_hits,
    COUNT(*) FILTER (WHERE type = 'http') AS http_hits,
    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen
FROM events
GROUP BY source_ip
ORDER BY total_hits DESC
LIMIT 15;

SELECT
    source_ip,
    COUNT(*) FILTER (WHERE type = 'ssh') AS ssh_hits,
    COUNT(*) FILTER (WHERE type = 'http') AS http_hits
FROM events
GROUP BY source_ip
HAVING COUNT(DISTINCT type) > 1
ORDER BY (COUNT(*)) DESC;

-- ============================================================================
-- 4. PHÂN TÍCH CHUYÊN SÂU SSH: CREDENTIAL, CLIENT BANNER & LỆNH SAU ĐĂNG NHẬP
-- ============================================================================
-- 4a. Top 20 cặp username:password
SELECT
    COALESCE(ssh_user, '') AS ssh_user,
    COALESCE(ssh_password, '') AS ssh_password,
    COUNT(*) AS attempts
FROM events
WHERE type = 'ssh' AND COALESCE(ssh_user, '') <> ''
GROUP BY ssh_user, ssh_password
ORDER BY attempts DESC
LIMIT 20;

-- 4b. Top 15 SSH client banner (nhận diện công cụ/botnet)
SELECT
    COALESCE(ssh_client_ver, '') AS client_version,
    COUNT(*) AS sessions
FROM events
WHERE type = 'ssh' AND COALESCE(ssh_client_ver, '') <> ''
GROUP BY ssh_client_ver
ORDER BY sessions DESC
LIMIT 15;

-- 4c. Phiên SSH có thực thi lệnh (shell / exec)
SELECT
    source_ip,
    ssh_user,
    duration_ms,
    ssh_commands,
    timestamp
FROM events
WHERE type = 'ssh' AND COALESCE(ssh_commands, '') <> ''
ORDER BY timestamp DESC
LIMIT 30;

-- ============================================================================
-- 5. PHÂN TÍCH CHUYÊN SÂU HTTP: ĐƯỜNG DẪN, USER-AGENT & PAYLOAD ĐỘC HẠI
-- ============================================================================
-- 5a. Top 20 đường dẫn bị quét
SELECT
    http_method,
    http_path,
    http_status,
    COUNT(*) AS hit_count
FROM events
WHERE type = 'http'
GROUP BY http_method, http_path, http_status
ORDER BY hit_count DESC
LIMIT 20;

-- 5b. Top 15 User-Agent
SELECT
    COALESCE(http_user_agent, '') AS user_agent,
    COUNT(*) AS hit_count
FROM events
WHERE type = 'http' AND COALESCE(http_user_agent, '') <> ''
GROUP BY http_user_agent
ORDER BY hit_count DESC
LIMIT 15;

-- 5c. Mẫu payload IOC nổi bật
SELECT value, count, first_seen, last_seen
FROM iocs
WHERE type = 'payload'
ORDER BY count DESC, last_seen DESC
LIMIT 20;

-- ============================================================================
-- 6. PHÂN BỐ MITRE ATT&CK & TỶ LỆ BAO PHỦ RULE (RULE COVERAGE RATE)
-- ============================================================================
SELECT
    tactic_id,
    tactic_name,
    technique_id,
    technique_name,
    COUNT(*) AS detections
FROM attack_mappings
GROUP BY tactic_id, tactic_name, technique_id, technique_name
ORDER BY detections DESC;

SELECT
    e.type,
    COUNT(DISTINCT e.id) AS total_events,
    COUNT(DISTINCT am.event_id) AS mapped_events,
    ROUND(
        100.0 * COUNT(DISTINCT am.event_id) / NULLIF(COUNT(DISTINCT e.id), 0),
        2
    ) AS mapped_pct
FROM events e
LEFT JOIN attack_mappings am ON am.event_id = e.id
GROUP BY e.type;
