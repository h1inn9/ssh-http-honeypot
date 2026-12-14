// File: internal/httppot/handler.go
package httppot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"honeypot-network/internal/models"
)

// statusResponseWriter wraps http.ResponseWriter to capture the HTTP status code sent to the client
type statusResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

// WriteHeader records the status code on first invocation and forwards it to the underlying writer
func (w *statusResponseWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.statusCode = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

// Write ensures implicit 200 OK status is tracked before writing response bytes
func (w *statusResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.statusCode = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// extractHeaders extracts key HTTP headers as a JSON string
func extractHeaders(r *http.Request) string {
	hdrs := map[string]string{
		"Content-Type":    r.Header.Get("Content-Type"),
		"Referer":         r.Header.Get("Referer"),
		"X-Forwarded-For": r.Header.Get("X-Forwarded-For"),
		"Host":            r.Host,
	}
	raw, err := json.Marshal(hdrs)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// readBodyWithLimit reads up to 10KB from the request body and restores the body stream
func readBodyWithLimit(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 10*1024))
	if err != nil {
		log.Printf("[HTTP] Failed to read body: %v", err)
		return nil
	}
	// Restore request body so downstream handlers can still read it
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	return bodyBytes
}

// buildHTTPEvent packages HTTP request metadata, body, exposed destination port, and response status into an Event
func buildHTTPEvent(r *http.Request, body []byte, destPort int, statusCode int) models.Event {
	if destPort <= 0 {
		destPort = 4488
	}
	host, portStr, err := net.SplitHostPort(r.RemoteAddr)
	port := 0
	if err == nil {
		port, _ = strconv.Atoi(portStr)
	} else {
		host = r.RemoteAddr
	}

	return models.Event{
		Type:          models.EventTypeHTTP,
		Timestamp:     time.Now().UTC(),
		SourceIP:      host,
		SourcePort:    port,
		DestPort:      destPort,
		Protocol:      "tcp",
		HTTPMethod:    r.Method,
		HTTPPath:      r.URL.RequestURI(),
		HTTPUserAgent: r.UserAgent(),
		HTTPHeaders:   extractHeaders(r),
		HTTPBody:      string(body),
		HTTPStatus:    statusCode,
	}
}

// sendHTTPEvent serializes an Event to JSON and POSTs it to the backend API with timeout and optional API key
func sendHTTPEvent(ctx context.Context, client *http.Client, backendURL, apiKey string, event models.Event) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal HTTP event: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	apiURL := fmt.Sprintf("%s/api/events", backendURL)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, apiURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to build HTTP request %s: %w", apiURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send HTTP event to %s: %w", apiURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend returned status %d", resp.StatusCode)
	}
	log.Printf("[HTTP] Logged request: %s %s from %s (status=%d)", event.HTTPMethod, event.HTTPPath, event.SourceIP, event.HTTPStatus)
	return nil
}
