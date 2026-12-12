// File: internal/analysis/ioc_extractor.go
package analysis

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"honeypot-network/internal/models"
)

// IOCExtractor thực hiện phân tích và trích xuất các chỉ báo xâm nhập (IOC) từ Event
type IOCExtractor struct{}

// NewIOCExtractor khởi tạo instance IOCExtractor
func NewIOCExtractor() *IOCExtractor {
	return &IOCExtractor{}
}

// createIOC tạo một đối tượng IOC chuẩn hóa với UUID mới
func createIOC(eventID string, iocType models.IOCType, val string, ts time.Time) models.IOC {
	return models.IOC{
		ID:        uuid.New().String(),
		EventID:   eventID,
		Type:      iocType,
		Value:     val,
		FirstSeen: ts,
		LastSeen:  ts,
		Count:     1,
	}
}

// containsAny kiểm tra xem chuỗi s có chứa bất kỳ pattern nào trong patterns hay không
func containsAny(s string, patterns []string) bool {
	lower := strings.ToLower(s)
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// extractPayload phát hiện và trích xuất payload độc hại (SQLi, XSS, Path Traversal, Cmd Injection)
func extractPayload(body, path string) (string, bool) {
	patterns := []string{
		"'", "select", "union", "or 1=1", "drop", "insert", "update", "delete",
		"<script>", "javascript:", "onerror=",
		"../", "..%2f", "/etc/passwd",
		";ls", ";cat", ";rm", ";wget", ";id", ";whoami",
	}

	if containsAny(body, patterns) {
		val := body
		if len(val) > 500 {
			val = val[:500]
		}
		return val, true
	}

	if containsAny(path, patterns) {
		val := path
		if len(val) > 500 {
			val = val[:500]
		}
		return val, true
	}

	return "", false
}

// extractCredential trích xuất thông tin username:password từ sự kiện SSH hoặc HTTP login
func extractCredential(event models.Event) (string, bool) {
	if event.Type == models.EventTypeSSH && event.SSHUser != "" {
		return event.SSHUser + ":" + event.SSHPassword, true
	}

	if event.Type == models.EventTypeHTTP && event.HTTPMethod == "POST" {
		pathLower := strings.ToLower(event.HTTPPath)
		if strings.Contains(pathLower, "login") || strings.Contains(pathLower, "wp-login") {
			vals, err := url.ParseQuery(event.HTTPBody)
			if err == nil {
				user := vals.Get("username")
				if user == "" {
					user = vals.Get("log")
				}
				pass := vals.Get("password")
				if pass == "" {
					pass = vals.Get("pwd")
				}
				if user != "" || pass != "" {
					return user + ":" + pass, true
				}
			}
		}
	}

	return "", false
}

// Extract phân tích event và trả về danh sách các IOC thu thập được
func (e *IOCExtractor) Extract(ctx context.Context, event models.Event) ([]models.IOC, error) {
	var iocs []models.IOC

	// 1. IOC IP nguồn
	if event.SourceIP != "" {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeIP, event.SourceIP, event.Timestamp))
	}

	// 2. IOC Credential bị thử
	if cred, ok := extractCredential(event); ok {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeCredential, cred, event.Timestamp))
	}

	// 3. IOC Payload độc hại
	if payload, ok := extractPayload(event.HTTPBody, event.HTTPPath); ok {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypePayload, payload, event.Timestamp))
	}

	// 4. IOC User-Agent quét nguy hiểm
	uaPatterns := []string{"sqlmap", "nikto", "nmap", "dirbuster", "gobuster", "masscan"}
	if containsAny(event.HTTPUserAgent, uaPatterns) {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeUserAgent, event.HTTPUserAgent, event.Timestamp))
	}

	return iocs, nil
}
