// File: internal/models/ioc.go
package models

import "time"

// IOCType phân loại loại chỉ báo
type IOCType string

const (
	IOCTypeIP         IOCType = "ip"         // IP tấn công
	IOCTypeCredential IOCType = "credential" // Cặp username:password bị thử
	IOCTypePayload    IOCType = "payload"    // Payload độc hại (SQLi, XSS, cmd injection)
	IOCTypeUserAgent  IOCType = "user_agent" // User-Agent đáng ngờ
)

// IOC là một chỉ báo xâm nhập đã trích xuất từ Event
type IOC struct {
	ID        string    `json:"id" db:"id"`                 // UUID
	EventID   string    `json:"event_id" db:"event_id"`     // Event gốc tạo ra IOC này
	Type      IOCType   `json:"type" db:"type"`             // Loại IOC
	Value     string    `json:"value" db:"value"`           // Giá trị IOC (IP, credential string, payload...)
	FirstSeen time.Time `json:"first_seen" db:"first_seen"` // Lần đầu xuất hiện
	LastSeen  time.Time `json:"last_seen" db:"last_seen"`   // Lần cuối xuất hiện
	Count     int       `json:"count" db:"count"`           // Số lần xuất hiện
}
