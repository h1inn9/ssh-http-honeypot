// File: internal/api/event_handler.go
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"

	"honeypot-network/internal/pipeline"
)

// handlePostEvent tiếp nhận event qua POST /api/events và đẩy vào pipeline
func handlePostEvent(ingester *pipeline.Ingester) http.HandlerFunc {
	// hàm lấy 1 ingester trả về 1 hàm handler
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error":"chỉ hỗ trợ method POST"}`))
			return
		}

		// limit 1MB
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			log.Printf("[API] Lỗi đọc body request: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"lỗi đọc body request"}`))
			return
		}
		defer r.Body.Close()

		// ingest lỗi
		id, err := ingester.Ingest(body)
		if err != nil {
			log.Printf("[API] Lỗi ingest event: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(fmt.Appendf(nil, `{"error":"%s"}`, err.Error()))
			return
		}

		// response trả về loại json, id được trả từ ingestion
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		resp := map[string]string{
			"id":     id,
			"status": "ok",
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			log.Printf("[API] Lỗi ghi response: %v", err)
		}
	}
}
