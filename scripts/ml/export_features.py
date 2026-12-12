#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
File: scripts/ml/export_features.py
Mục đích: Xuất các bảng ma trận đặc trưng (Feature Matrix) từ cơ sở dữ liệu PostgreSQL
          thành 2 file CSV riêng biệt cho dịch vụ SSH và HTTP.

Cách chạy:
    python scripts/ml/export_features.py
"""

import os
import sys
import subprocess

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "data")
SSH_OUTPUT_FILE = os.path.join(OUTPUT_DIR, "ssh_features.csv")
HTTP_OUTPUT_FILE = os.path.join(OUTPUT_DIR, "http_features.csv")

SSH_QUERY = """
COPY (
    SELECT 
        e.id AS event_id,
        e.source_ip,
        e.timestamp,
        CASE 
            WHEN e.ssh_commands IS NULL OR TRIM(e.ssh_commands) = '' THEN 0
            ELSE array_length(string_to_array(TRIM(e.ssh_commands), E'\\n'), 1)
        END AS num_commands,
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(whoami|uname|id|hostname|cat /etc/passwd|pwd)' THEN 1 
            ELSE 0 
        END AS has_recon_cmd,
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(wget|curl|tftp|ftp)' THEN 1 
            ELSE 0 
        END AS has_download_cmd,
        CASE 
            WHEN LOWER(e.ssh_commands) ~ '(chmod|\\./|sh |bash |python)' THEN 1 
            ELSE 0 
        END AS has_exec_cmd,
        CASE WHEN e.ssh_user = 'root' THEN 1 ELSE 0 END AS user_is_root,
        COALESCE(LENGTH(e.ssh_password), 0) AS password_length,
        CASE 
            WHEN LOWER(e.ssh_password) IN ('123456', 'password', 'admin', 'root', 'toor', 'admin123', '12345678') THEN 1 
            ELSE 0 
        END AS is_common_password,
        CASE 
            WHEN e.ssh_client_ver ILIKE '%OpenSSH%' THEN 0
            WHEN e.ssh_client_ver ILIKE '%libssh%' THEN 1
            WHEN e.ssh_client_ver ILIKE '%Go%' THEN 2
            WHEN e.ssh_client_ver ILIKE '%PuTTY%' THEN 3
            ELSE 4
        END AS client_version_type,
        (SELECT COUNT(*) FROM attack_mappings am WHERE am.event_id = e.id) AS mitre_technique_count,
        EXTRACT(HOUR FROM e.timestamp)::INT AS hour_of_day,
        CASE WHEN e.source_ip IN ('172.18.0.1', '127.0.0.1', 'localhost') THEN 1 ELSE 0 END AS is_simulated
    FROM events e
    WHERE e.type = 'ssh'
    ORDER BY e.timestamp ASC
) TO STDOUT WITH CSV HEADER;
"""

HTTP_QUERY = """
COPY (
    SELECT 
        e.source_ip,
        date_trunc('hour', e.timestamp) AS time_window,
        COUNT(*) AS total_requests,
        ROUND(COUNT(CASE WHEN e.http_method = 'POST' THEN 1 END)::NUMERIC / COUNT(*), 3) AS post_ratio,
        COUNT(DISTINCT e.http_path) AS distinct_paths_count,
        MAX(CASE 
            WHEN LOWER(e.http_path || ' ' || COALESCE(e.http_body, '')) ~ '(\\''|union|select|drop|or 1=1)' THEN 1 
            ELSE 0 
        END) AS has_sqli,
        MAX(CASE 
            WHEN LOWER(e.http_path) ~ '(\\.\\./|\\.\\.%2f|/etc/passwd)' THEN 1 
            ELSE 0 
        END) AS has_traversal,
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_body, '') || ' ' || e.http_path) ~ '(;ls|;cat|;whoami|;id|;wget)' THEN 1 
            ELSE 0 
        END) AS has_cmd_injection,
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_body, '') || ' ' || e.http_path) ~ '(<script>|javascript:|onerror=)' THEN 1 
            ELSE 0 
        END) AS has_xss,
        MAX(CASE 
            WHEN LOWER(COALESCE(e.http_user_agent, '')) ~ '(sqlmap|nikto|nmap|dirbuster|gobuster|masscan)' THEN 1 
            ELSE 0 
        END) AS is_scanner_ua,
        ROUND(AVG(COALESCE(LENGTH(e.http_body), 0)), 1) AS avg_body_length,
        COUNT(CASE 
            WHEN LOWER(e.http_path) ~ '(/admin|/phpmyadmin|/\\.env|/config\\.php|/wp-admin)' THEN 1 
        END) AS sensitive_files_hit_count,
        MAX(CASE WHEN e.source_ip IN ('172.18.0.1', '127.0.0.1', 'localhost') THEN 1 ELSE 0 END) AS is_simulated
    FROM events e
    WHERE e.type = 'http'
    GROUP BY e.source_ip, date_trunc('hour', e.timestamp)
    ORDER BY time_window ASC, total_requests DESC
) TO STDOUT WITH CSV HEADER;
"""

def export_via_docker(query: str, output_path: str, label: str):
    """Thực thi lệnh psql bên trong container Docker và ghi kết quả ra file CSV."""
    print(f"[*] Đang xuất dữ liệu đặc trưng {label}...")
    cmd = [
        "docker", "exec", "-i", "honeypot-postgres",
        "psql", "-U", "honeypot", "-d", "honeypot_db",
        "-c", query
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(res.stdout)
        line_count = len(res.stdout.strip().split("\n")) - 1 if res.stdout.strip() else 0
        print(f"[+] Thành công: {output_path} ({max(line_count, 0)} mẫu dữ liệu)")
    except subprocess.CalledProcessError as e:
        print(f"[-] Lỗi khi xuất {label}: {e.stderr}", file=sys.stderr)
    except FileNotFoundError:
        print("[-] Lỗi: Lệnh 'docker' không tìm thấy. Hãy chắc chắn Docker Desktop đã bật.", file=sys.stderr)

def main():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    print("=================================================================")
    print(" [ML FEATURE EXPORTER] TRÍCH XUẤT ĐẶC TRƯNG TỪ POSTGRESQL")
    print(f" Thư mục lưu trữ: {OUTPUT_DIR}")
    print("=================================================================")

    export_via_docker(SSH_QUERY, SSH_OUTPUT_FILE, "SSH (1 phiên = 1 hàng)")
    export_via_docker(HTTP_QUERY, HTTP_OUTPUT_FILE, "HTTP (Gom theo IP + Giờ)")

    print("=================================================================")
    print("[*] Đã hoàn thành! Bạn có thể nạp các file CSV vào Pandas để làm:")
    print("    - Phân cụm hành vi (K-Means / DBSCAN)")
    print("    - Phát hiện bất thường (Isolation Forest / Local Outlier Factor)")
    print("=================================================================")

if __name__ == "__main__":
    main()

