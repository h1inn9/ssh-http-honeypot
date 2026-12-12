// File: internal/models/attack.go
package models

import "time"

// AttackMapping ánh xạ một event sang technique MITRE ATT&CK
type AttackMapping struct {
	ID            string    `json:"id" db:"id"`                         // UUID
	EventID       string    `json:"event_id" db:"event_id"`             // Event gốc
	TacticID      string    `json:"tactic_id" db:"tactic_id"`           // VD: "TA0006"
	TacticName    string    `json:"tactic_name" db:"tactic_name"`       // VD: "Credential Access"
	TechniqueID   string    `json:"technique_id" db:"technique_id"`     // VD: "T1110.001"
	TechniqueName string    `json:"technique_name" db:"technique_name"` // VD: "Brute Force: Password Guessing"
	Confidence    string    `json:"confidence" db:"confidence"`         // "high", "medium", "low"
	DetectedAt    time.Time `json:"detected_at" db:"detected_at"`       // Thời điểm phát hiện
}

