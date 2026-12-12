-- ==============================================================================
-- File: scripts/ml/export_features.sql
-- Mục đích: Câu lệnh SQL trích xuất ma trận đặc trưng (Feature Matrix) 
--          cho bài toán Phân cụm (Clustering) và Phát hiện bất thường (Anomaly)
-- Cách dùng:
-- docker exec -i honeypot-postgres psql -U honeypot -d honeypot_db -f /path/to/export_features.sql
-- ==============================================================================

-- ------------------------------------------------------------------------------
-- 1. TRÍCH XUẤT ĐẶC TRƯNG CHO DỊCH VỤ SSH (1 phiên kết nối = 1 hàng)
-- ------------------------------------------------------------------------------
COPY (
    SELECT 
        e.id AS event_id,
        e.source_ip,
        e.timestamp,
        -- Feature 1: Số lượng lệnh shell được gõ trong phiên
        CASE 
            WHEN e.ssh_commands IS NULL OR TRIM(e.ssh_commands) = '' THEN 0
            ELSE array_length(string_to_array(TRIM(e.ssh_commands), E'\n'), 1)
        END AS num_commands,
        -- Feature 2: Cờ phát hiện lệnh thám sát hệ thống (Reconnaissance)
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(whoami|uname|id|hostname|cat /etc/passwd|pwd)' THEN 1 
            ELSE 0 
        END AS has_recon_cmd,
        -- Feature 3: Cờ phát hiện lệnh tải file mã độc (Download / C2)
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(wget|curl|tftp|ftp)' THEN 1 
            ELSE 0 
        END AS has_download_cmd,
        -- Feature 4: Cờ phát hiện lệnh cấp quyền / thực thi mã (Execution)
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(chmod|\./|sh |bash |python)' THEN 1 
            ELSE 0 
        END AS has_exec_cmd,
        -- Feature 5: Có đăng nhập bằng tài khoản root hay không
        CASE WHEN e.ssh_user = 'root' THEN 1 ELSE 0 END AS user_is_root,
        -- Feature 6: Độ dài mật khẩu thử nghiệm
        COALESCE(LENGTH(e.ssh_password), 0) AS password_length,
        -- Feature 7: Mật khẩu có thuộc từ điển thông dụng hay không
        CASE 
            WHEN LOWER(e.ssh_password) IN ('123456', 'password', 'admin', 'root', 'toor', 'admin123', '12345678') THEN 1 
            ELSE 0 
        END AS is_common_password,
        -- Feature 8: Phân loại SSH Client Version
        CASE 
            WHEN e.ssh_client_ver ILIKE '%OpenSSH%' THEN 0
            WHEN e.ssh_client_ver ILIKE '%libssh%' THEN 1
            WHEN e.ssh_client_ver ILIKE '%Go%' THEN 2
            WHEN e.ssh_client_ver ILIKE '%PuTTY%' THEN 3
            ELSE 4
        END AS client_version_type,
        -- Feature 9: Số lượng kỹ thuật MITRE ATT&CK phát hiện được trong phiên
        (SELECT COUNT(*) FROM attack_mappings am WHERE am.event_id = e.id) AS mitre_technique_count,
        -- Feature 10: Khung giờ trong ngày (0 - 23)
        EXTRACT(HOUR FROM e.timestamp)::INT AS hour_of_day,
        -- Gắn cờ lọc dữ liệu mô phỏng nội bộ
        CASE WHEN e.source_ip IN ('172.18.0.1', '127.0.0.1', 'localhost') THEN 1 ELSE 0 END AS is_simulated
    FROM events e
    WHERE e.type = 'ssh'
    ORDER BY e.timestamp ASC
) TO STDOUT WITH CSV HEADER;

-- ------------------------------------------------------------------------------
-- 2. TRÍCH XUẤT ĐẶC TRƯNG CHO DỊCH VỤ HTTP (Gom nhóm theo IP + Cửa sổ 1 Giờ)
-- ------------------------------------------------------------------------------
COPY (
    SELECT 
        e.source_ip,
        date_trunc('hour', e.timestamp) AS time_window,
        -- Feature 1: Tổng số request gửi trong cửa sổ thời gian
        COUNT(*) AS total_requests,
        -- Feature 2: Tỷ lệ request POST (thường liên quan brute-force hoặc exploit payload)
        ROUND(COUNT(CASE WHEN e.http_method = 'POST' THEN 1 END)::NUMERIC / COUNT(*), 3) AS post_ratio,
        -- Feature 3: Số lượng đường dẫn URL khác nhau bị rà quét
        COUNT(DISTINCT e.http_path) AS distinct_paths_count,
        -- Feature 4: Có gửi payload SQL Injection hay không
        MAX(CASE 
            WHEN LOWER(e.http_path || ' ' || COALESCE(e.http_body, '')) ~ '(\''|union|select|drop|or 1=1)' THEN 1 
            ELSE 0 
        END) AS has_sqli,
        -- Feature 5: Có thử dò đường dẫn Directory Traversal hay không
        MAX(CASE 
            WHEN LOWER(e.http_path) ~ '(\.\./|\.\.%2f|/etc/passwd)' THEN 1 
            ELSE 0 
        END) AS has_traversal,
        -- Feature 6: Có chèn Command Injection hay không
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_body, '') || ' ' || e.http_path) ~ '(;ls|;cat|;whoami|;id|;wget)' THEN 1 
            ELSE 0 
        END) AS has_cmd_injection,
        -- Feature 7: Có chứa mã độc XSS hay không
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_body, '') || ' ' || e.http_path) ~ '(<script>|javascript:|onerror=)' THEN 1 
            ELSE 0 
        END) AS has_xss,
        -- Feature 8: User-Agent có phải công cụ quét tự động (sqlmap, nikto, nmap...)
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_user_agent, '')) ~ '(sqlmap|nikto|nmap|dirbuster|gobuster|masscan)' THEN 1 
            ELSE 0 
        END) AS is_scanner_ua,
        -- Feature 9: Chiều dài trung bình của Body request
        ROUND(AVG(COALESCE(LENGTH(e.http_body), 0)), 1) AS avg_body_length,
        -- Feature 10: Số lượng yêu cầu nhắm vào file cấu hình/quản trị nhạy cảm
        COUNT(CASE 
            WHEN LOWER(e.http_path) ~ '(/admin|/phpmyadmin|/\.env|/config\.php|/wp-admin)' THEN 1 
        END) AS sensitive_files_hit_count,
        -- Gắn cờ mô phỏng nội bộ
        MAX(CASE WHEN e.source_ip IN ('172.18.0.1', '127.0.0.1', 'localhost') THEN 1 ELSE 0 END) AS is_simulated
    FROM events e
    WHERE e.type = 'http'
    GROUP BY e.source_ip, date_trunc('hour', e.timestamp)
    ORDER BY time_window ASC, total_requests DESC
) TO STDOUT WITH CSV HEADER;

