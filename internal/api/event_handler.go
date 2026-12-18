// File: internal/api/event_handler.go
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"

	"honeypot-network/internal/models"
	"honeypot-network/internal/pipeline"
)

// isAuthorizedAPIKey verifies X-API-Key in constant time when an API key is configured
func isAuthorizedAPIKey(r *http.Request, apiKey string) bool {
	if apiKey == "" {
		return true
	}
	provided := r.Header.Get("X-API-Key")
	return subtle.ConstantTimeCompare([]byte(provided), []byte(apiKey)) == 1
}

// handlePostEvent receives events via POST /api/events and pushes them into the pipeline
func handlePostEvent(ingester *pipeline.Ingester, apiKey string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "only POST method is supported"})
			return
		}
		if !isAuthorizedAPIKey(r, apiKey) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		// limit to 1MB
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			log.Printf("[API] Failed to read request body: %v", err)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
			return
		}

		id, err := ingester.Ingest(body)
		if err != nil {
			log.Printf("[API] Failed to ingest event: %v", err)
			if errors.Is(err, pipeline.ErrPipelineFull) || errors.Is(err, pipeline.ErrPipelineClosed) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{
			"id":     id,
			"status": "ok",
		})
	}
}

// handlePostIPActivity persists per-IP credential wordlists and adaptive behavioral state without flooding events
func handlePostIPActivity(storage *pipeline.Storage, apiKey string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "only POST method is supported"})
			return
		}
		if !isAuthorizedAPIKey(r, apiKey) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if storage == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "storage unavailable"})
			return
		}

		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
			return
		}

		var act models.IPActivity
		if err := json.Unmarshal(body, &act); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
			return
		}
		if strings.TrimSpace(act.SourceIP) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source_ip is required"})
			return
		}

		if err := storage.RecordIPActivity(r.Context(), act); err != nil {
			log.Printf("[API] Failed to record IP activity for %s: %v", act.SourceIP, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "database write error"})
			return
		}

		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}
