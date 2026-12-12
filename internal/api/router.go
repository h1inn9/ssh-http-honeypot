// File: internal/api/router.go
package api

import (
	"net/http"

	"honeypot-network/internal/pipeline"
)

// handleEventsMultiplexer phân luồng GET và POST trên endpoint /api/events
func handleEventsMultiplexer(ingester *pipeline.Ingester, storage *pipeline.Storage) http.HandlerFunc {
	postHandler := handlePostEvent(ingester)
	getHandler := handleGetEvents(storage)

	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			postHandler(w, r)
		case http.MethodGet:
			getHandler(w, r)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(`{"error":"phương thức không được hỗ trợ"}`))
		}
	}
}

// NewRouter khởi tạo ServeMux và đăng ký tất cả các endpoint API và giao diện
func NewRouter(ingester *pipeline.Ingester, storage *pipeline.Storage, dashboard *DashboardHandler) http.Handler {
	mux := http.NewServeMux()

	// Đăng ký các route giao diện người dùng nếu có dashboard handler
	if dashboard != nil {
		mux.HandleFunc("/", dashboard.HandleIndex)
		mux.HandleFunc("/events", dashboard.HandleEvents)
		mux.HandleFunc("/iocs", dashboard.HandleIOCs)
		mux.HandleFunc("/attacks", dashboard.HandleAttacks)
	}

	// Endpoints quản lý và truy vấn sự kiện, IOC và ATT&CK
	mux.HandleFunc("/api/events", handleEventsMultiplexer(ingester, storage))
	mux.HandleFunc("/api/iocs", handleGetIOCs(storage))
	mux.HandleFunc("/api/attacks", handleGetAttacks(storage))
	mux.HandleFunc("/api/stats", handleGetStats(storage))

	return mux
}
