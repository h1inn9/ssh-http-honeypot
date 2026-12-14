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

// IOCExtractor analyzes and extracts indicators of compromise (IOC) from an Event
type IOCExtractor struct{}

// NewIOCExtractor initializes an IOCExtractor instance
func NewIOCExtractor() *IOCExtractor {
	return &IOCExtractor{}
}

// createIOC creates a normalized IOC struct with a new UUID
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

// extractPayload detects and extracts malicious payloads (SQLi, XSS, Path Traversal, Cmd Injection)
func extractPayload(body, path string) (string, bool) {
	if isMaliciousPayload(body) {
		return truncateUTF8(body, maxIOCValueBytes), true
	}

	if isMaliciousPayload(path) {
		return truncateUTF8(path, maxIOCValueBytes), true
	}

	return "", false
}

// extractCredential extracts username:password credentials from SSH or HTTP login events
func extractCredential(event models.Event) (string, bool) {
	if event.Type == models.EventTypeSSH && event.SSHUser != "" && event.SSHPassword != "" {
		return truncateUTF8(event.SSHUser+":"+event.SSHPassword, maxIOCValueBytes), true
	}

	if event.Type == models.EventTypeHTTP && strings.EqualFold(event.HTTPMethod, "POST") {
		pathLower := normalizeInput(event.HTTPPath)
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
					return truncateUTF8(user+":"+pass, maxIOCValueBytes), true
				}
			}
		}
	}

	return "", false
}

// Extract analyzes the event and returns a list of extracted IOCs
func (e *IOCExtractor) Extract(ctx context.Context, event models.Event) ([]models.IOC, error) {
	var iocs []models.IOC

	// 1. Source IP IOC
	if event.SourceIP != "" {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeIP, truncateUTF8(event.SourceIP, maxIOCValueBytes), event.Timestamp))
	}

	// 2. Attempted Credential IOC
	if cred, ok := extractCredential(event); ok {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeCredential, cred, event.Timestamp))
	}

	// 3. Malicious Payload IOC
	if payload, ok := extractPayload(event.HTTPBody, event.HTTPPath); ok {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypePayload, payload, event.Timestamp))
	}

	// 4. Dangerous scanner User-Agent IOC
	if isScannerUA(event.HTTPUserAgent) {
		iocs = append(iocs, createIOC(event.ID, models.IOCTypeUserAgent, truncateUTF8(event.HTTPUserAgent, maxIOCValueBytes), event.Timestamp))
	}

	return iocs, nil
}
