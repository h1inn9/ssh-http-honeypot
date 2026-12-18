// File: internal/api/router.go
package api

import (
	"net/http"

	"honeypot-network/internal/pipeline"
)

// securityHeadersMiddleware applies baseline HTTP security headers to all responses
func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// handleEventsMultiplexer dispatches GET and POST requests on /api/events
func handleEventsMultiplexer(ingester *pipeline.Ingester, storage *pipeline.Storage, apiKey string) http.HandlerFunc {
	postHandler := handlePostEvent(ingester, apiKey)
	getHandler := handleGetEvents(storage)

	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			postHandler(w, r)
		case http.MethodGet:
			getHandler(w, r)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	}
}

// NewRouter initializes ServeMux and registers all API and UI endpoints
func NewRouter(ingester *pipeline.Ingester, storage *pipeline.Storage, dashboard *DashboardHandler, apiKey string) http.Handler {
	mux := http.NewServeMux()

	// Register UI routes if dashboard handler is provided
	if dashboard != nil {
		mux.HandleFunc("/", dashboard.HandleIndex)
		mux.HandleFunc("/events", dashboard.HandleEvents)
		mux.HandleFunc("/iocs", dashboard.HandleIOCs)
		mux.HandleFunc("/attacks", dashboard.HandleAttacks)
	}

	// Endpoints for managing and querying events, IOCs, ATT&CK mappings, and IP profiles
	mux.HandleFunc("/api/events", handleEventsMultiplexer(ingester, storage, apiKey))
	mux.HandleFunc("/api/ip-activity", handlePostIPActivity(storage, apiKey))
	mux.HandleFunc("/api/ips", handleGetIPProfiles(storage))
	mux.HandleFunc("/api/ips/creds", handleGetIPCredentials(storage))
	mux.HandleFunc("/api/iocs", handleGetIOCs(storage))
	mux.HandleFunc("/api/attacks", handleGetAttacks(storage))
	mux.HandleFunc("/api/stats", handleGetStats(storage))

	return securityHeadersMiddleware(mux)
}
