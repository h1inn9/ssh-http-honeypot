// File: internal/api/api_test.go
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"honeypot-network/internal/pipeline"
)

func newTestRouter(t *testing.T, bufSize int, apiKey string) (http.Handler, *pipeline.Ingester) {
	t.Helper()
	dashboard, err := NewDashboardHandler(filepath.Join("..", "dashboard", "templates"))
	if err != nil {
		t.Fatalf("NewDashboardHandler failed: %v", err)
	}
	ingester := pipeline.NewIngester(bufSize, pipeline.NewNormalizer())
	router := NewRouter(ingester, nil, dashboard, apiKey)
	return router, ingester
}

func TestPostEventsAuthValidationAndHeaders(t *testing.T) {
	router, ingester := newTestRouter(t, 2, "secret-test-key")
	defer ingester.Close()

	validBody := []byte(`{"type":"ssh","source_ip":"198.51.100.1","source_port":1234,"dest_port":2222,"ssh_user":"root","ssh_password":"123"}`)

	t.Run("missing API key returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(validBody))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON error body: %v", err)
		}
	})

	t.Run("wrong API key returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(validBody))
		req.Header.Set("X-API-Key", "wrong-key")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("valid API key and payload returns 200 and security headers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(validBody))
		req.Header.Set("X-API-Key", "secret-test-key")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("missing nosniff header")
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("missing X-Frame-Options: DENY")
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("missing Referrer-Policy: no-referrer")
		}

		var resp map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("invalid JSON success body: %v", err)
		}
		if resp["status"] != "ok" || resp["id"] == "" {
			t.Errorf("unexpected response payload: %+v", resp)
		}
		ev := <-ingester.Events()
		if ev.ID != resp["id"] {
			t.Errorf("ingested ID = %q, response ID = %q", ev.ID, resp["id"])
		}
	})

	t.Run("malformed JSON with quotes/newlines returns valid JSON 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewBufferString("{\"type\":\"broken\"\n\"quote"))
		req.Header.Set("X-API-Key", "secret-test-key")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		var errResp map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
			t.Fatalf("error response is not valid JSON: %v (raw: %s)", err, rec.Body.String())
		}
		if errResp["error"] == "" {
			t.Errorf("expected non-empty error field")
		}
	})

	t.Run("unsupported method returns 405", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/events", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
	})

	t.Run("full pipeline channel returns 503", func(t *testing.T) {
		// Fill buffer (capacity 2) without consuming
		for i := 0; i < 2; i++ {
			req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(validBody))
			req.Header.Set("X-API-Key", "secret-test-key")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("fill request %d status = %d, want 200", i, rec.Code)
			}
		}

		req := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewReader(validBody))
		req.Header.Set("X-API-Key", "secret-test-key")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("overflow status = %d, want 503", rec.Code)
		}
	})
}

func TestDashboardRoutesAndParseLimit(t *testing.T) {
	router, ingester := newTestRouter(t, 4, "")
	defer ingester.Close()

	for _, path := range []string{"/", "/events", "/iocs", "/attacks"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", path, rec.Code)
		}
	}

	limitTests := []struct {
		query string
		want  int
	}{
		{"", 200},
		{"?limit=50", 50},
		{"?limit=-10", 200},
		{"?limit=abc", 200},
		{"?limit=9999", 1000},
	}
	for _, tc := range limitTests {
		req := httptest.NewRequest(http.MethodGet, "/api/iocs"+tc.query, nil)
		if got := parseLimit(req, 200, 1000); got != tc.want {
			t.Errorf("parseLimit(%q) = %d, want %d", tc.query, got, tc.want)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/events?type=ssh&exclude_ip=1.1.1.1,%202.2.2.2&has_commands=true", nil)
	filter := parseEventFilter(req)
	if filter.Type != "ssh" || !filter.HasCommands || len(filter.ExcludeIPs) != 2 || filter.ExcludeIPs[0] != "1.1.1.1" || filter.ExcludeIPs[1] != "2.2.2.2" {
		t.Errorf("unexpected parseEventFilter result: %+v", filter)
	}
}

func TestPostIPActivityAuthAndValidation(t *testing.T) {
	router, ingester := newTestRouter(t, 2, "secret-test-key")
	defer ingester.Close()

	// Missing API key -> 401
	req := httptest.NewRequest(http.MethodPost, "/api/ip-activity", bytes.NewBufferString(`{"source_ip":"198.51.100.1"}`))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing API key status = %d, want 401", rec.Code)
	}

	// Storage unavailable in unit router -> 503 after auth passes
	req2 := httptest.NewRequest(http.MethodPost, "/api/ip-activity", bytes.NewBufferString(`{"source_ip":"198.51.100.1"}`))
	req2.Header.Set("X-API-Key", "secret-test-key")
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil storage status = %d, want 503", rec2.Code)
	}
}
