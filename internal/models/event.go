// File: internal/models/event.go
package models

import "time"

// EventType phân loại loại honeypot tạo ra event
type EventType string

const (
	EventTypeSSH  EventType = "ssh"
	EventTypeHTTP EventType = "http"
)

// Event là struct trung tâm, mọi honeypot đều tạo ra Event trước khi gửi về backend.
// Các field SSH* chỉ có giá trị khi Type == "ssh".
// Các field HTTP* chỉ có giá trị khi Type == "http".
type Event struct {
	ID         string    `json:"id" db:"id"`                   // UUID, backend tự sinh
	Type       EventType `json:"type" db:"type"`               // "ssh" hoặc "http"
	Timestamp  time.Time `json:"timestamp" db:"timestamp"`     // Thời điểm ghi nhận
	SourceIP   string    `json:"source_ip" db:"source_ip"`     // IP kẻ tấn công
	SourcePort int       `json:"source_port" db:"source_port"` // Port nguồn
	DestPort   int       `json:"dest_port" db:"dest_port"`     // Port đích (22 hoặc 80)
	Protocol   string    `json:"protocol" db:"protocol"`       // "tcp"

	// --- Dữ liệu SSH ---
	SSHUser      string `json:"ssh_user,omitempty" db:"ssh_user"`             // Username thử đăng nhập
	SSHPassword  string `json:"ssh_password,omitempty" db:"ssh_password"`     // Password thử đăng nhập
	SSHClientVer string `json:"ssh_client_ver,omitempty" db:"ssh_client_ver"` // SSH client version string
	SSHCommands  string `json:"ssh_commands,omitempty" db:"ssh_commands"`     // Chuỗi lệnh gõ, phân tách bằng "\n"

	// --- Dữ liệu HTTP ---
	HTTPMethod    string `json:"http_method,omitempty" db:"http_method"`         // GET, POST, PUT...
	HTTPPath      string `json:"http_path,omitempty" db:"http_path"`             // URI path
	HTTPUserAgent string `json:"http_user_agent,omitempty" db:"http_user_agent"` // User-Agent header
	HTTPHeaders   string `json:"http_headers,omitempty" db:"http_headers"`       // Headers quan trọng, JSON string
	HTTPBody      string `json:"http_body,omitempty" db:"http_body"`             // Body/payload (nếu có)
}
