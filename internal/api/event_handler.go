// File: internal/api/event_handler.go
package api

import (
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net/http"

	"honeypot-network/internal/pipeline"
)

// handlePostEvent receives events via POST /api/events and pushes them into the pipeline
func handlePostEvent(ingester *pipeline.Ingester, apiKey string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "only POST method is supported"})
			return
		}

		if apiKey != "" {
			provided := r.Header.Get("X-API-Key")
			if subtle.ConstantTimeCompare([]byte(provided), []byte(apiKey)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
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
