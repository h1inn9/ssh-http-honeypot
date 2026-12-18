// File: internal/models/ip_profile.go
package models

import "time"

// CredAttempt represents a single username/password attempt observed from an IP
type CredAttempt struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Accepted bool   `json:"accepted"`
}

// IPActivity summarizes connection-level credential attempts, commands, and adaptive tracking state
type IPActivity struct {
	SourceIP      string        `json:"source_ip"`
	Timestamp     time.Time     `json:"timestamp"`
	RejectedAuths int           `json:"rejected_auths"`
	Commands      []string      `json:"commands,omitempty"`
	BehaviorLabel string        `json:"behavior_label,omitempty"`
	DenyAllUntil  *time.Time    `json:"deny_all_until,omitempty"`
	Credentials   []CredAttempt `json:"credentials,omitempty"`
}

// IPProfile represents the persistent behavioral profile of a source IP across SSH and HTTP
type IPProfile struct {
	SourceIP       string     `json:"source_ip"`
	FirstSeen      time.Time  `json:"first_seen"`
	LastSeen       time.Time  `json:"last_seen"`
	PersistenceSec int64      `json:"persistence_sec"`
	TotalEvents    int        `json:"total_events"`
	SSHEvents      int        `json:"ssh_events"`
	HTTPEvents     int        `json:"http_events"`
	RejectedAuths  int        `json:"rejected_auths"`
	UniqueCreds    int        `json:"unique_creds"`
	CommandsSeen   string     `json:"commands_seen"`
	BehaviorLabel  string     `json:"behavior_label"`
	DenyAllUntil   *time.Time `json:"deny_all_until,omitempty"`
}

// IPCredential stores deduplicated username:password pairs tried by a source IP
type IPCredential struct {
	SourceIP     string    `json:"source_ip"`
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	AttemptCount int       `json:"attempt_count"`
	Accepted     bool      `json:"accepted"`
}
