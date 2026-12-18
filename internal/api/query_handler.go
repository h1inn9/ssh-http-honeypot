// File: internal/api/query_handler.go
package api

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"honeypot-network/internal/pipeline"
)

// writeJSON writes the HTTP status code and serializes data to JSON format
func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("[API] Failed to encode JSON response: %v", err)
	}
}

// parseLimit extracts a bounded limit query parameter with default and max caps
func parseLimit(r *http.Request, defaultLimit, maxLimit int) int {
	limit := defaultLimit
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 {
		limit = l
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}

// parseEventFilter extracts filter parameters from the URL query string
func parseEventFilter(r *http.Request) pipeline.EventFilter {
	q := r.URL.Query()
	limit := parseLimit(r, 100, 1000)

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

	var excludeIPs []string
	if ex := q.Get("exclude_ip"); ex != "" {
		for _, part := range strings.Split(ex, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				excludeIPs = append(excludeIPs, trimmed)
			}
		}
	}
	hasCmdsRaw := strings.ToLower(strings.TrimSpace(q.Get("has_commands")))
	hasCommands := hasCmdsRaw == "true" || hasCmdsRaw == "1"

	return pipeline.EventFilter{
		Type:        q.Get("type"),
		SourceIP:    q.Get("source_ip"),
		ExcludeIPs:  excludeIPs,
		HasCommands: hasCommands,
		FromTime:    fromTime,
		ToTime:      toTime,
		Limit:       limit,
	}
}

// handleGetEvents handles GET /api/events with filtering by type, source_ip, time range, and limit
func handleGetEvents(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		filter := parseEventFilter(r)
		events, err := storage.QueryEvents(r.Context(), filter)
		if err != nil {
			log.Printf("[API] Failed to query events: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database query error"})
			return
		}
		writeJSON(w, http.StatusOK, events)
	}
}

// handleGetIOCs handles GET /api/iocs and returns the list of indicators of compromise
func handleGetIOCs(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := parseLimit(r, 200, 1000)
		iocs, err := storage.QueryIOCs(r.Context(), limit)
		if err != nil {
			log.Printf("[API] Failed to query iocs: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database query error"})
			return
		}
		writeJSON(w, http.StatusOK, iocs)
	}
}

// handleGetAttacks handles GET /api/attacks and returns the list of MITRE ATT&CK technique classifications
func handleGetAttacks(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := parseLimit(r, 200, 1000)
		attacks, err := storage.QueryAttackMappings(r.Context(), limit)
		if err != nil {
			log.Printf("[API] Failed to query attack_mappings: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database query error"})
			return
		}
		writeJSON(w, http.StatusOK, attacks)
	}
}

// handleGetStats handles GET /api/stats and aggregates metrics for charts and the dashboard
func handleGetStats(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		stats, err := storage.QueryStats(r.Context())
		if err != nil {
			log.Printf("[API] Failed to query stats: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "statistics query error"})
			return
		}
		writeJSON(w, http.StatusOK, stats)
	}
}

// handleGetIPProfiles handles GET /api/ips and returns persistent per-IP behavioral profiles
func handleGetIPProfiles(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := parseLimit(r, 100, 1000)
		profiles, err := storage.QueryIPProfiles(r.Context(), limit)
		if err != nil {
			log.Printf("[API] Failed to query ip_profiles: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database query error"})
			return
		}
		writeJSON(w, http.StatusOK, profiles)
	}
}

// handleGetIPCredentials handles GET /api/ips/creds and returns harvested username/password wordlists
func handleGetIPCredentials(storage *pipeline.Storage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit := parseLimit(r, 200, 1000)
		sourceIP := strings.TrimSpace(r.URL.Query().Get("source_ip"))
		creds, err := storage.QueryIPCredentials(r.Context(), sourceIP, limit)
		if err != nil {
			log.Printf("[API] Failed to query ip_credentials: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database query error"})
			return
		}
		writeJSON(w, http.StatusOK, creds)
	}
}

