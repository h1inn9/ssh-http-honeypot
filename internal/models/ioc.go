// File: internal/models/ioc.go
package models

import "time"

// IOCType classifies the indicator type
type IOCType string

const (
	IOCTypeIP         IOCType = "ip"         // Attacker IP address
	IOCTypeCredential IOCType = "credential" // Attempted username:password pair
	IOCTypePayload    IOCType = "payload"    // Malicious payload (SQLi, XSS, cmd injection)
	IOCTypeUserAgent  IOCType = "user_agent" // Suspicious User-Agent
)

// IOC represents an indicator of compromise extracted from an Event
type IOC struct {
	ID        string    `json:"id" db:"id"`                 // UUID
	EventID   string    `json:"event_id" db:"event_id"`     // Source event that generated this IOC
	Type      IOCType   `json:"type" db:"type"`             // IOC type
	Value     string    `json:"value" db:"value"`           // IOC value (IP, credential string, payload...)
	FirstSeen time.Time `json:"first_seen" db:"first_seen"` // First seen timestamp
	LastSeen  time.Time `json:"last_seen" db:"last_seen"`   // Last seen timestamp
	Count     int       `json:"count" db:"count"`           // Occurrence count
}
