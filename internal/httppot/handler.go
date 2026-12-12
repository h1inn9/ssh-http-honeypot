// File: internal/httppot/handler.go
package httppot

import (
	"bytes"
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

// extractHeaders trích xuất các header mạng quan trọng sang dạng JSON string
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

// readBodyWithLimit đọc tối đa 10KB từ request body và phục hồi lại body stream
func readBodyWithLimit(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 10*1024))
	if err != nil {
		log.Printf("[HTTP] Lỗi đọc body: %v", err)
		return nil
	}
	// Phục hồi lại request body để các handler phía sau vẫn có thể đọc
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	return bodyBytes
}

// handleRequest đóng gói toàn bộ metadata và payload của HTTP request thành Event gửi về backend
func handleRequest(r *http.Request, backendURL string) error {
	host, portStr, err := net.SplitHostPort(r.RemoteAddr)
	port := 0
	if err == nil {
		port, _ = strconv.Atoi(portStr)
	} else {
		host = r.RemoteAddr
	}

	body := readBodyWithLimit(r)
	event := models.Event{
		Type:          models.EventTypeHTTP,
		Timestamp:     time.Now().UTC(),
		SourceIP:      host,
		SourcePort:    port,
		DestPort:      8080,
		Protocol:      "tcp",
		HTTPMethod:    r.Method,
		HTTPPath:      r.URL.RequestURI(),
		HTTPUserAgent: r.UserAgent(),
		HTTPHeaders:   extractHeaders(r),
		HTTPBody:      string(body),
	}

	payload, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("lỗi marshal HTTP event: %w", err)
	}

	apiURL := fmt.Sprintf("%s/api/events", backendURL)
	resp, err := http.Post(apiURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("lỗi gửi event HTTP tới %s: %w", apiURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend trả về status %d", resp.StatusCode)
	}
	log.Printf("[HTTP] Đã log request: %s %s từ %s", r.Method, r.URL.RequestURI(), host)
	return nil
}
