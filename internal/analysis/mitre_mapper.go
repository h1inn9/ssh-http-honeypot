// File: internal/analysis/mitre_mapper.go
package analysis

import (
	"strings"

	"github.com/google/uuid"

	"honeypot-network/internal/models"
)

// rule đại diện cho một quy tắc nhận diện hành vi tấn công MITRE ATT&CK
type rule struct {
	Match         func(event models.Event) bool
	TacticID      string
	TacticName    string
	TechniqueID   string
	TechniqueName string
	Confidence    string
}

// MITREMapper thực hiện đối sánh sự kiện thu thập được với các kỹ thuật MITRE ATT&CK
type MITREMapper struct {
	rules []rule
}

// NewMITREMapper khởi tạo MITREMapper và nạp 11 quy tắc nhận diện
func NewMITREMapper() *MITREMapper {
	mapper := &MITREMapper{}
	sshRules := mapper.initSSHRules()
	httpRules := mapper.initHTTPRules()
	mapper.rules = append(sshRules, httpRules...)
	return mapper
}

// matchAny kiểm tra xem chuỗi s có chứa bất kỳ pattern nào trong patterns hay không (case-insensitive)
func matchAny(s string, patterns []string) bool {
	lower := strings.ToLower(s)
	for _, p := range patterns {
		if strings.Contains(lower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// matchCmdInjection kiểm tra pattern command injection với dấu chấm phẩy
func matchCmdInjection(s string) bool {
	lower := strings.ToLower(s)
	if !strings.Contains(lower, ";") {
		return false
	}
	cmds := []string{"ls", "cat", "rm", "wget", "id", "whoami"}
	for _, cmd := range cmds {
		if strings.Contains(lower, ";"+cmd) || strings.Contains(lower, "; "+cmd) {
			return true
		}
	}
	return false
}

// initSSHRules định nghĩa 5 quy tắc phát hiện cho dịch vụ SSH
func (m *MITREMapper) initSSHRules() []rule {
	return []rule{
		{
			// Rule 1: Thử đăng nhập SSH (Brute Force)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && e.SSHUser != "" && e.SSHPassword != ""
			},
			TacticID: "TA0006", TacticName: "Credential Access",
			TechniqueID: "T1110.001", TechniqueName: "Brute Force: Password Guessing",
			Confidence: "high",
		},
		{
			// Rule 2: Thực thi lệnh trong shell giả
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && strings.TrimSpace(e.SSHCommands) != ""
			},
			TacticID: "TA0002", TacticName: "Execution",
			TechniqueID: "T1059.004", TechniqueName: "Command and Scripting Interpreter: Unix Shell",
			Confidence: "high",
		},
		{
			// Rule 3: Dò tìm tài khoản cục bộ qua /etc/passwd, shadow, /home/
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && matchAny(e.SSHCommands, []string{"cat /etc/passwd", "cat /etc/shadow", "/home/"})
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1087.001", TechniqueName: "Account Discovery: Local Account",
			Confidence: "medium",
		},
		{
			// Rule 4: Thu thập thông tin hệ điều hành (uname, whoami, id, hostname)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && matchAny(e.SSHCommands, []string{"uname", "whoami", "id", "hostname"})
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1082", TechniqueName: "System Information Discovery",
			Confidence: "medium",
		},
		{
			// Rule 5: Tải công cụ độc hại (wget, curl, tftp)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeSSH && matchAny(e.SSHCommands, []string{"wget", "curl", "tftp"})
			},
			TacticID: "TA0011", TacticName: "Command and Control",
			TechniqueID: "T1105", TechniqueName: "Ingress Tool Transfer",
			Confidence: "high",
		},
	}
}

// initHTTPRules định nghĩa 6 quy tắc phát hiện cho dịch vụ HTTP
func (m *MITREMapper) initHTTPRules() []rule {
	return []rule{
		{
			// Rule 6: Brute force form đăng nhập web
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && e.HTTPMethod == "POST" && matchAny(e.HTTPPath, []string{"login", "wp-login"})
			},
			TacticID: "TA0006", TacticName: "Credential Access",
			TechniqueID: "T1110.001", TechniqueName: "Brute Force: Password Guessing",
			Confidence: "high",
		},
		{
			// Rule 7: Tấn công SQL Injection vào ứng dụng web
			Match: func(e models.Event) bool {
				sqli := []string{"'", "SELECT", "UNION", "OR 1=1", "DROP"}
				return e.Type == models.EventTypeHTTP && (matchAny(e.HTTPBody, sqli) || matchAny(e.HTTPPath, sqli))
			},
			TacticID: "TA0001", TacticName: "Initial Access",
			TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application",
			Confidence: "high",
		},
		{
			// Rule 8: Tấn công Cross-Site Scripting (XSS)
			Match: func(e models.Event) bool {
				xss := []string{"<script>", "javascript:", "onerror="}
				return e.Type == models.EventTypeHTTP && (matchAny(e.HTTPBody, xss) || matchAny(e.HTTPPath, xss))
			},
			TacticID: "TA0001", TacticName: "Initial Access",
			TechniqueID: "T1190", TechniqueName: "Exploit Public-Facing Application",
			Confidence: "medium",
		},
		{
			// Rule 9: Dò đường dẫn và đọc file trái phép (Path Traversal)
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && matchAny(e.HTTPPath, []string{"../", "..%2f", "/etc/passwd"})
			},
			TacticID: "TA0007", TacticName: "Discovery",
			TechniqueID: "T1083", TechniqueName: "File and Directory Discovery",
			Confidence: "high",
		},
		{
			// Rule 10: Command Injection qua HTTP
			Match: func(e models.Event) bool {
				return e.Type == models.EventTypeHTTP && (matchCmdInjection(e.HTTPBody) || matchCmdInjection(e.HTTPPath))
			},
			TacticID: "TA0002", TacticName: "Execution",
			TechniqueID: "T1059.004", TechniqueName: "Command and Scripting Interpreter: Unix Shell",
			Confidence: "high",
		},
		{
			// Rule 11: Quét thăm dò lỗ hổng (Vulnerability Scanning)
			Match: func(e models.Event) bool {
				scanPaths := []string{"/admin", "/manager", "/phpmyadmin", "/.env", "/wp-admin"}
				return e.Type == models.EventTypeHTTP && matchAny(e.HTTPPath, scanPaths)
			},
			TacticID: "TA0043", TacticName: "Reconnaissance",
			TechniqueID: "T1595.002", TechniqueName: "Active Scanning: Vulnerability Scanning",
			Confidence: "medium",
		},
	}
}

// Map duyệt qua 11 quy tắc và tạo danh sách AttackMapping cho mọi quy tắc khớp
func (m *MITREMapper) Map(event models.Event) []models.AttackMapping {
	var mappings []models.AttackMapping

	for _, r := range m.rules {
		if r.Match(event) {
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
