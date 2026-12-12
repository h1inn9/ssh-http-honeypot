// File: internal/api/query_handler.go
package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"honeypot-network/internal/pipeline"
)

// writeJSON ghi mã HTTP status và serialize dữ liệu sang định dạng JSON
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("[API] Lỗi encode JSON response: %v", err)
	}
}

// parseEventFilter trích xuất các tham số bộ lọc từ URL query
func parseEventFilter(r *http.Request) pipeline.EventFilter {
	q := r.URL.Query()
	limit := 100
	if l, err := strconv.Atoi(q.Get("limit")); err == nil && l > 0 {
		limit = l
	}

	var fromTime, toTime time.Time
	if f := q.Get("from"); f != "" {
		if t, err := time.Parse(time.RFC3339, f); err == nil {
			fromTime = t
		}
	}
	if to := q.Get("to"); to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			toTime = t
		}
	}

	return pipeline.EventFilter{
		Type:     q.Get("type"),
		SourceIP: q.Get("source_ip"),
		FromTime: fromTime,
		ToTime:   toTime,
		Limit:    limit,
	}
}

// handleGetEvents xử lý GET /api/events với hỗ trợ lọc theo type, source_ip, thời gian và limit
func handleGetEvents(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := parseEventFilter(r)
		events, err := storage.QueryEvents(r.Context(), filter)
		if err != nil {
			log.Printf("[API] Lỗi truy vấn events: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lỗi truy vấn cơ sở dữ liệu"})
			return
		}
		writeJSON(w, http.StatusOK, events)
	}
}

// handleGetIOCs xử lý GET /api/iocs trả về danh sách chỉ báo xâm nhập
func handleGetIOCs(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		iocs, err := storage.QueryIOCs(r.Context())
		if err != nil {
			log.Printf("[API] Lỗi truy vấn iocs: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lỗi truy vấn cơ sở dữ liệu"})
			return
		}
		writeJSON(w, http.StatusOK, iocs)
	}
}

// handleGetAttacks xử lý GET /api/attacks trả về danh sách phân loại kỹ thuật MITRE ATT&CK
func handleGetAttacks(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		attacks, err := storage.QueryAttackMappings(r.Context())
		if err != nil {
			log.Printf("[API] Lỗi truy vấn attack_mappings: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lỗi truy vấn cơ sở dữ liệu"})
			return
		}
		writeJSON(w, http.StatusOK, attacks)
	}
}

// handleGetStats xử lý GET /api/stats tổng hợp số liệu cho biểu đồ và dashboard
func handleGetStats(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		stats, err := storage.QueryStats(r.Context())
		if err != nil {
			log.Printf("[API] Lỗi truy vấn thống kê: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "lỗi truy vấn số liệu thống kê"})
			return
		}
		writeJSON(w, http.StatusOK, stats)
	}
}

