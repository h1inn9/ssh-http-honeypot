// File: internal/analysis/mitre_mapper.go
package analysis

import (
	"strings"

	"github.com/google/uuid"

	"honeypot-network/internal/models"
)

// rule represents a MITRE ATT&CK attack behavior detection rule
type rule struct {
	Match         func(event models.Event) bool
	TacticID      string
	TacticName    string
	TechniqueID   string
	TechniqueName string
	Confidence    string
}

// MITREMapper matches collected events against MITRE ATT&CK techniques
type MITREMapper struct {
	rules []rule
}

// NewMITREMapper initializes MITREMapper and loads 11 detection rules
func NewMITREMapper() *MITREMapper {
	mapper := &MITREMapper{}
	sshRules := mapper.initSSHRules()
	httpRules := mapper.initHTTPRules()
	mapper.rules = append(sshRules, httpRules...)
	return mapper
}

// initSSHRules defines 5 detection rules for the SSH service
func (m *MITREMapper) initSSHRules() []rule {
	return []rule{
		{
			// Rule 1: SSH login attempt (Brute Force)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && e.SSHUser != "" && e.SSHPassword != ""
			},
			TacticID: "TA0006", TacticName: "Credential Access",
			TechniqueID: "T1110.001", TechniqueName: "Brute Force: Password Guessing",
			Confidence: "high",
		},
		{
			// Rule 2: Command execution in fake shell
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && strings.TrimSpace(e.SSHCommands) != ""
			},
			TacticID: "TA0002", TacticName: "Execution",
			TechniqueID: "T1059.004", TechniqueName: "Command and Scripting Interpreter: Unix Shell",
			Confidence: "high",
		},
		{
			// Rule 3: Local account discovery via /etc/passwd, /etc/shadow, /etc/group, /home/
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && isSSHAccountDiscovery(e.SSHCommands)
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1087.001", TechniqueName: "Account Discovery: Local Account",
			Confidence: "medium",
		},
		{
			// Rule 4: OS information discovery (uname, whoami, id, hostname, uptime, ps, ip)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && isSSHSystemDiscovery(e.SSHCommands)
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1082", TechniqueName: "System Information Discovery",
			Confidence: "medium",
		},
		{
			// Rule 5: Malicious tool download (wget, curl, tftp, scp, fetch)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && isSSHToolTransfer(e.SSHCommands)
			},
			TacticID: "TA0011", TacticName: "Command and Control",
			TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer",
			Confidence: "high",
		},
	}
}

// initHTTPRules defines 6 detection rules for the HTTP service
func (m *MITREMapper) initHTTPRules() []rule {
	return []rule{
		{
			// Rule 6: Web login form brute force
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP &&
					strings.EqualFold(e.HTTPMethod, "POST") &&
					containsAny(normalizeInput(e.HTTPPath), []string{"login", "wp-login"})
			},
			TacticID: "TA0006", TacticName: "Credential Access",
			TechniqueID: "T1110.001", TechniqueName: "Brute Force: Password Guessing",
			Confidence: "high",
		},
		{
			// Rule 7: SQL Injection attack against web application
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (isSQLi(e.HTTPBody) || isSQLi(e.HTTPPath))
			},
			TacticID: "TA0001", TacticName: "Initial Access",
			TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application",
			Confidence: "high",
		},
		{
			// Rule 8: Cross-Site Scripting (XSS) attack
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (isXSS(e.HTTPBody) || isXSS(e.HTTPPath))
			},
			TacticID: "TA0001", TacticName: "Initial Access",
			TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application",
			Confidence: "medium",
		},
		{
			// Rule 9: Path traversal and unauthorized file read
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (isPathTraversal(e.HTTPPath) || isPathTraversal(e.HTTPBody))
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1083", TechniqueName: "File and Directory Discovery",
			Confidence: "high",
		},
		{
			// Rule 10: Command Injection over HTTP
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (isCmdInjection(e.HTTPBody) || isCmdInjection(e.HTTPPath))
			},
			TacticID: "TA0002", TacticName: "Execution",
			TechniqueID: "T1059.004", TechniqueName: "Command and Scripting Interpreter: Unix Shell",
			Confidence: "high",
		},
		{
			// Rule 11: Vulnerability scanning / probing via sensitive paths or scanner User-Agent
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (isScanPath(e.HTTPPath) || isScannerUA(e.HTTPUserAgent))
			},
			TacticID: "TA0043", TacticName: "Reconnaissance",
			TechniqueID: "T1595.002", TechniqueName: "Active Scanning: Vulnerability Scanning",
			Confidence: "medium",
		},
	}
}

// Map evaluates all rules and emits at most one AttackMapping per TechniqueID per event
func (m *MITREMapper) Map(event models.Event) []models.AttackMapping {
	var mappings []models.AttackMapping
	seen := make(map[string]bool)

	for _, r := range m.rules {
		if seen[r.TechniqueID] {
			continue
		}
		if r.Match(event) {
			seen[r.TechniqueID] = true
			mappings = append(mappings, models.AttackMapping{
				ID:            uuid.New().String(),
				EventID:       event.ID,
				TacticID:      r.TacticID,
				TacticName:    r.TacticName,
				TechniqueID:   r.TechniqueID,
				TechniqueName: r.TechniqueName,
				Confidence:    r.Confidence,
				DetectedAt:    event.Timestamp,
			})
		}
	}

	return mappings
}
