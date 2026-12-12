// File: internal/pipeline/normalizer.go
package pipeline

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"honeypot-network/internal/models"
)

// Normalizer chịu trách nhiệm validate và chuẩn hóa raw JSON thành Event struct
type Normalizer struct{}

// NewNormalizer khởi tạo một instance Normalizer mới
func NewNormalizer() *Normalizer {
	return &Normalizer{}
}

// Normalize parse JSON thô, sinh ID UUID và gán timestamp mặc định nếu thiếu
func (n *Normalizer) Normalize(raw json.RawMessage) (models.Event, error) {
	var event models.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return models.Event{}, fmt.Errorf("lỗi unmarshal JSON raw: %w", err)
	}

	// Validate loại sự kiện hợp lệ
	if event.Type != models.EventTypeSSH && event.Type != models.EventTypeHTTP {
		return models.Event{}, fmt.Errorf("loại sự kiện không hợp lệ: %s (chỉ hỗ trợ ssh hoặc http)", event.Type)
	}

	// Tự sinh UUID duy nhất cho event
	event.ID = uuid.New().String()

	// Gán thời gian hiện tại nếu request không truyền timestamp
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	// Mặc định giao thức mạng là tcp
	if event.Protocol == "" {
		event.Protocol = "tcp"
	}

	return event, nil
}

