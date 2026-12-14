// File: scripts/eda/report.go
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func defaultDSN() string {
	user := envOr("DB_USER", "honeypot")
	pass := envOr("DB_PASSWORD", "honeypot_pass")
	host := envOr("DB_HOST", "localhost")
	port := envOr("DB_PORT", "5432")
	name := envOr("DB_NAME", "honeypot_db")
	return (&url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(user, pass),
		Host:     net.JoinHostPort(host, port),
		Path:     "/" + name,
		RawQuery: "sslmode=disable",
	}).String()
}

func parseExcludeIPs(raw string) []string {
	var ips []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			ips = append(ips, trimmed)
		}
	}
	return ips
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", "; ")
	s = strings.ReplaceAll(s, "|", "\\|")
	if len(s) > 100 {
		return s[:97] + "..."
	}
	return s
}

func main() {
	dsn := flag.String("dsn", defaultDSN(), "PostgreSQL connection DSN")
	excludeRaw := flag.String("exclude-ips", "", "Comma-separated IPs to exclude (e.g., personal/test IPs)")
	outPath := flag.String("out", "eda_report.md", "Output Markdown report file path")
	flag.Parse()

	excludeIPs := parseExcludeIPs(*excludeRaw)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		log.Fatalf("[EDA] Failed to create DB pool: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("[EDA] Failed to connect to PostgreSQL: %v", err)
	}

	var b strings.Builder
	b.WriteString("# Báo Cáo Khám Phá Dữ Liệu (EDA) — Honeypot Network\n\n")
	b.WriteString(fmt.Sprintf("- **Thời điểm xuất:** `%s`\n", time.Now().UTC().Format(time.RFC3339)))
	if len(excludeIPs) > 0 {
		b.WriteString(fmt.Sprintf("- **IP đã loại trừ (nhiễu/test nội bộ):** `%s`\n\n", strings.Join(excludeIPs, ", ")))
	} else {
		b.WriteString("- **IP đã loại trừ:** *(không có)*\n\n")
	}

	// 1. Overview
	var total, sshCnt, httpCnt, uniqueIPs int64
	var firstTs, lastTs *time.Time
	var avgSSHMs float64
	err = pool.QueryRow(ctx, `
		SELECT
			COUNT(*),
			COUNT(*) FILTER (WHERE type = 'ssh'),
			COUNT(*) FILTER (WHERE type = 'http'),
			COUNT(DISTINCT source_ip),
			MIN(timestamp),
			MAX(timestamp),
			COALESCE(AVG(duration_ms) FILTER (WHERE type = 'ssh'), 0)
		FROM events
		WHERE (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
	`, excludeIPs).Scan(&total, &sshCnt, &httpCnt, &uniqueIPs, &firstTs, &lastTs, &avgSSHMs)
	if err != nil {
		log.Fatalf("[EDA] Overview query failed: %v", err)
	}

	firstStr, lastStr := "N/A", "N/A"
	if firstTs != nil {
		firstStr = firstTs.UTC().Format(time.RFC3339)
	}
	if lastTs != nil {
		lastStr = lastTs.UTC().Format(time.RFC3339)
	}

	b.WriteString("## 1. Tổng Quan Lưu Lượng\n\n")
	b.WriteString("| Chỉ số | Giá trị |\n|---|---|\n")
	b.WriteString(fmt.Sprintf("| Tổng số events | %d |\n", total))
	b.WriteString(fmt.Sprintf("| SSH events | %d |\n", sshCnt))
	b.WriteString(fmt.Sprintf("| HTTP events | %d |\n", httpCnt))
	b.WriteString(fmt.Sprintf("| Số IP nguồn duy nhất | %d |\n", uniqueIPs))
	b.WriteString(fmt.Sprintf("| Khoảng thời gian (UTC) | `%s` → `%s` |\n", firstStr, lastStr))
	b.WriteString(fmt.Sprintf("| Thời lượng SSH trung bình | %.1f ms |\n\n", avgSSHMs))

	// 2. Hourly distribution (latest 24h buckets with traffic)
	b.WriteString("## 2. Phân Bố Theo Giờ (Tối đa 24 khung giờ gần nhất)\n\n")
	b.WriteString("| Giờ (UTC) | Tổng | SSH | HTTP |\n|---|---|---|---|\n")
	rows, err := pool.Query(ctx, `
		SELECT date_trunc('hour', timestamp) AS hr,
			COUNT(*),
			COUNT(*) FILTER (WHERE type = 'ssh'),
			COUNT(*) FILTER (WHERE type = 'http')
		FROM events
		WHERE (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY hr
		ORDER BY hr DESC
		LIMIT 24
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] Hourly query failed: %v", err)
	}
	for rows.Next() {
		var hr time.Time
		var t, s, h int64
		if err := rows.Scan(&hr, &t, &s, &h); err == nil {
			b.WriteString(fmt.Sprintf("| %s | %d | %d | %d |\n", hr.UTC().Format("2006-01-02 15:00"), t, s, h))
		}
	}
	rows.Close()
	b.WriteString("\n")

	// 3. Top Attacker IPs + Multi-service IPs
	b.WriteString("## 3. Top 15 IP Tấn Công Nhiều Nhất\n\n")
	b.WriteString("| Source IP | Tổng | SSH | HTTP |\n|---|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT source_ip, COUNT(*),
			COUNT(*) FILTER (WHERE type = 'ssh'),
			COUNT(*) FILTER (WHERE type = 'http')
		FROM events
		WHERE (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY source_ip
		ORDER BY COUNT(*) DESC
		LIMIT 15
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] Top IPs query failed: %v", err)
	}
	for rows.Next() {
		var ip string
		var t, s, h int64
		if err := rows.Scan(&ip, &t, &s, &h); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %d |\n", mdEscape(ip), t, s, h))
		}
	}
	rows.Close()
	b.WriteString("\n")

	// 4. SSH Deep Dive
	b.WriteString("## 4. Phân Tích SSH (Credentials, Client Banner & Lệnh)\n\n")
	b.WriteString("### 4a. Top 15 Cặp Username:Password\n\n")
	b.WriteString("| Username | Password | Số lần thử |\n|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT COALESCE(ssh_user, ''), COALESCE(ssh_password, ''), COUNT(*)
		FROM events
		WHERE type = 'ssh' AND COALESCE(ssh_user, '') <> ''
		  AND (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY ssh_user, ssh_password
		ORDER BY COUNT(*) DESC
		LIMIT 15
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] SSH creds query failed: %v", err)
	}
	for rows.Next() {
		var u, p string
		var cnt int64
		if err := rows.Scan(&u, &p, &cnt); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | %d |\n", mdEscape(u), mdEscape(p), cnt))
		}
	}
	rows.Close()

	b.WriteString("\n### 4b. Top 10 SSH Client Banners\n\n")
	b.WriteString("| Client Version | Số phiên |\n|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT COALESCE(ssh_client_ver, ''), COUNT(*)
		FROM events
		WHERE type = 'ssh' AND COALESCE(ssh_client_ver, '') <> ''
		  AND (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY ssh_client_ver
		ORDER BY COUNT(*) DESC
		LIMIT 10
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] SSH banner query failed: %v", err)
	}
	for rows.Next() {
		var ver string
		var cnt int64
		if err := rows.Scan(&ver, &cnt); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | %d |\n", mdEscape(ver), cnt))
		}
	}
	rows.Close()

	b.WriteString("\n### 4c. 15 Phiên SSH Có Thực Thi Lệnh Gần Nhất\n\n")
	b.WriteString("| Source IP | User | Duration (ms) | Lệnh đã chạy |\n|---|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT source_ip, COALESCE(ssh_user, ''), COALESCE(duration_ms, 0), COALESCE(ssh_commands, '')
		FROM events
		WHERE type = 'ssh' AND COALESCE(ssh_commands, '') <> ''
		  AND (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		ORDER BY timestamp DESC
		LIMIT 15
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] SSH commands query failed: %v", err)
	}
	for rows.Next() {
		var ip, u, cmds string
		var dur int64
		if err := rows.Scan(&ip, &u, &dur, &cmds); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | %d | `%s` |\n", mdEscape(ip), mdEscape(u), dur, mdEscape(cmds)))
		}
	}
	rows.Close()
	b.WriteString("\n")

	// 5. HTTP Deep Dive
	b.WriteString("## 5. Phân Tích HTTP (Đường Dẫn & User-Agent)\n\n")
	b.WriteString("### 5a. Top 15 Đường Dẫn Bị Quét\n\n")
	b.WriteString("| Method | Path | Status | Số lượt |\n|---|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT COALESCE(http_method, ''), COALESCE(http_path, ''), COALESCE(http_status, 0), COUNT(*)
		FROM events
		WHERE type = 'http'
		  AND (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY http_method, http_path, http_status
		ORDER BY COUNT(*) DESC
		LIMIT 15
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] HTTP paths query failed: %v", err)
	}
	for rows.Next() {
		var m, p string
		var st int
		var cnt int64
		if err := rows.Scan(&m, &p, &st, &cnt); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | %d | %d |\n", mdEscape(m), mdEscape(p), st, cnt))
		}
	}
	rows.Close()

	b.WriteString("\n### 5b. Top 10 HTTP User-Agent\n\n")
	b.WriteString("| User-Agent | Số lượt |\n|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT COALESCE(http_user_agent, ''), COUNT(*)
		FROM events
		WHERE type = 'http' AND COALESCE(http_user_agent, '') <> ''
		  AND (CARDINALITY($1::text[]) = 0 OR source_ip <> ALL($1::text[]))
		GROUP BY http_user_agent
		ORDER BY COUNT(*) DESC
		LIMIT 10
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] HTTP UA query failed: %v", err)
	}
	for rows.Next() {
		var ua string
		var cnt int64
		if err := rows.Scan(&ua, &cnt); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | %d |\n", mdEscape(ua), cnt))
		}
	}
	rows.Close()
	b.WriteString("\n")

	// 6. MITRE ATT&CK & Rule Coverage
	b.WriteString("## 6. Phân Bố MITRE ATT&CK & Độ Phủ Rule\n\n")
	b.WriteString("| Tactic | Technique ID | Technique Name | Số phát hiện |\n|---|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT am.tactic_name, am.technique_id, am.technique_name, COUNT(*)
		FROM attack_mappings am
		JOIN events e ON e.id = am.event_id
		WHERE (CARDINALITY($1::text[]) = 0 OR e.source_ip <> ALL($1::text[]))
		GROUP BY am.tactic_name, am.technique_id, am.technique_name
		ORDER BY COUNT(*) DESC
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] MITRE distribution query failed: %v", err)
	}
	for rows.Next() {
		var tactic, techID, techName string
		var cnt int64
		if err := rows.Scan(&tactic, &techID, &techName, &cnt); err == nil {
			b.WriteString(fmt.Sprintf("| %s | `%s` | %s | %d |\n", mdEscape(tactic), mdEscape(techID), mdEscape(techName), cnt))
		}
	}
	rows.Close()

	b.WriteString("\n### Tỷ Lệ Event Khớp Rule (Rule Coverage)\n\n")
	b.WriteString("| Dịch vụ | Tổng events | Events khớp >= 1 rule | Tỷ lệ (%) |\n|---|---|---|---|\n")
	rows, err = pool.Query(ctx, `
		SELECT e.type,
			COUNT(DISTINCT e.id),
			COUNT(DISTINCT am.event_id),
			COALESCE(ROUND(100.0 * COUNT(DISTINCT am.event_id) / NULLIF(COUNT(DISTINCT e.id), 0), 2), 0)
		FROM events e
		LEFT JOIN attack_mappings am ON am.event_id = e.id
		WHERE (CARDINALITY($1::text[]) = 0 OR e.source_ip <> ALL($1::text[]))
		GROUP BY e.type
	`, excludeIPs)
	if err != nil {
		log.Fatalf("[EDA] Rule coverage query failed: %v", err)
	}
	for rows.Next() {
		var svc string
		var tot, mapped int64
		var pct float64
		if err := rows.Scan(&svc, &tot, &mapped, &pct); err == nil {
			b.WriteString(fmt.Sprintf("| `%s` | %d | %d | %.2f%% |\n", svc, tot, mapped, pct))
		}
	}
	rows.Close()

	if err := os.WriteFile(*outPath, []byte(b.String()), 0644); err != nil {
		log.Fatalf("[EDA] Failed to write report to %s: %v", *outPath, err)
	}
	fmt.Printf("[EDA] Report written to %s\n", *outPath)
}
