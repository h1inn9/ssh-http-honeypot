// File: internal/pipeline/normalizer.go
package pipeline

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"honeypot-network/internal/models"
)

// Normalizer is responsible for validating and normalizing raw JSON into an Event struct
type Normalizer struct{}

// NewNormalizer initializes a new Normalizer instance
func NewNormalizer() *Normalizer {
	return &Normalizer{}
}

// sanitizeString removes NUL bytes, ensures valid UTF-8, and truncates safely at maxBytes without splitting a rune
func sanitizeString(s string, maxBytes int) string {
	if s == "" || maxBytes <= 0 {
		return ""
	}
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ToValidUTF8(s, "")
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Normalize parses raw JSON, generates a UUID, sanitizes fields, and assigns defaults if missing
func (n *Normalizer) Normalize(raw json.RawMessage) (models.Event, error) {
	var event models.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return models.Event{}, fmt.Errorf("failed to unmarshal raw JSON: %w", err)
	}

	// Validate event type
	if event.Type != models.EventTypeSSH && event.Type != models.EventTypeHTTP {
		return models.Event{}, fmt.Errorf("invalid event type: %s (only ssh or http is supported)", event.Type)
	}

	// Auto-generate a unique UUID for the event
	event.ID = uuid.New().String()

	// Assign current time if the request did not provide a timestamp
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	// Default network protocol to tcp
	if event.Protocol == "" {
		event.Protocol = "tcp"
	}

	// Sanitize and bound string fields to prevent PostgreSQL NUL-byte / UTF-8 / length failures
	event.SourceIP = sanitizeString(event.SourceIP, 45)
	event.Protocol = sanitizeString(event.Protocol, 10)
	event.SSHUser = sanitizeString(event.SSHUser, 255)
	event.SSHPassword = sanitizeString(event.SSHPassword, 255)
	event.SSHClientVer = sanitizeString(event.SSHClientVer, 255)
	event.SSHCommands = sanitizeString(event.SSHCommands, 16384)
	event.HTTPMethod = sanitizeString(event.HTTPMethod, 32)
	event.HTTPPath = sanitizeString(event.HTTPPath, 4096)
	event.HTTPUserAgent = sanitizeString(event.HTTPUserAgent, 1024)
	event.HTTPHeaders = sanitizeString(event.HTTPHeaders, 8192)
	event.HTTPBody = sanitizeString(event.HTTPBody, 16384)

	// Clamp numeric bounds
	if event.DurationMs < 0 {
		event.DurationMs = 0
	}
	if event.HTTPStatus < 0 || event.HTTPStatus > 999 {
		event.HTTPStatus = 0
	}

	return event, nil
}
