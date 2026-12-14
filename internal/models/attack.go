// File: internal/models/attack.go
package models

import "time"

// AttackMapping maps an event to a MITRE ATT&CK technique
type AttackMapping struct {
	ID            string    `json:"id" db:"id"`                         // UUID
	EventID       string    `json:"event_id" db:"event_id"`             // Source event ID
	TacticID      string    `json:"tactic_id" db:"tactic_id"`           // e.g., "TA0006"
	TacticName    string    `json:"tactic_name" db:"tactic_name"`       // VD: "Credential Access"
	TechniqueID   string    `json:"technique_id" db:"technique_id"`     // e.g., "T1110.001"
	TechniqueName string    `json:"technique_name" db:"technique_name"` // VD: "Brute Force: Password Guessing"
	Confidence    string    `json:"confidence" db:"confidence"`         // "high", "medium", "low"
	DetectedAt    time.Time `json:"detected_at" db:"detected_at"`       // Detection timestamp
}

