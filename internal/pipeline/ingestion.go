// File: internal/pipeline/ingestion.go
package pipeline

import (
	"encoding/json"
	"fmt"
	"log"

	"honeypot-network/internal/models"
)

// Ingester tiếp nhận sự kiện thô, chuẩn hóa và đưa vào buffered channel
type Ingester struct {
	eventCh    chan models.Event
	normalizer *Normalizer
}

// NewIngester khởi tạo Ingester với kích thước buffer cấu hình trước
func NewIngester(bufferSize int, normalizer *Normalizer) *Ingester {
	return &Ingester{
		eventCh:    make(chan models.Event, bufferSize),
		normalizer: normalizer,
	}
}

// Ingest chuẩn hóa dữ liệu thô và đẩy vào channel (non-blocking để tránh treo honeypot)
func (i *Ingester) Ingest(raw json.RawMessage) (string, error) {
	event, err := i.normalizer.Normalize(raw)
	if err != nil {
		return "", fmt.Errorf("lỗi chuẩn hóa event: %w", err)
	}

	// chống nghẽn, channel có sức chứa mặc định là 1000, nếu không thể đẩy thêm -> trả luôn lỗi về handlePostEvent
	select {
	case i.eventCh <- event:
		return event.ID, nil
	default:
		log.Printf("[PIPELINE] Cảnh báo: Channel đầy (%d), bỏ qua event ID %s từ IP %s", cap(i.eventCh), event.ID, event.SourceIP)
		return event.ID, fmt.Errorf("pipeline channel đầy, event bị hủy")
	}
}

// Events cung cấp read-only channel để worker phía sau consume dữ liệu
func (i *Ingester) Events() <-chan models.Event {
	return i.eventCh
}
