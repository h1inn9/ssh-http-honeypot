// File: internal/httppot/httppot_test.go
package httppot

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"honeypot-network/internal/models"
)

func TestHTTPServerLogsStatusAndIsNonBlocking(t *testing.T) {
	t.Run("captures exact status codes, DestPort, and X-API-Key", func(t *testing.T) {
		var mu sync.Mutex
		var received []models.Event
		var badKeyCount int

		mockBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-API-Key") != "http-key" {
				mu.Lock()
				badKeyCount++
				mu.Unlock()
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var ev models.Event
			if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			received = append(received, ev)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"1","status":"ok"}`))
		}))
		defer mockBackend.Close()

		srv, err := NewHTTPServer("127.0.0.1:0", mockBackend.URL, "templates", ServerOptions{
			DestPort:   4488,
			APIKey:     "http-key",
			BufferSize: 50,
			Workers:    2,
		})
		if err != nil {
			t.Fatalf("NewHTTPServer failed: %v", err)
		}

		workerCtx, cancelWorkers := context.WithCancel(context.Background())
		defer cancelWorkers()
		srv.StartWorkers(workerCtx)

		honeySrv := httptest.NewServer(srv.Handler())
		defer honeySrv.Close()

		client := &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		// 1. GET / -> 302
		resp, err := client.Get(honeySrv.URL + "/")
		if err != nil {
			t.Fatalf("GET / failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Errorf("GET / status = %d, want 302", resp.StatusCode)
		}

		// 2. GET /login -> 200
		resp, err = client.Get(honeySrv.URL + "/login")
		if err != nil {
			t.Fatalf("GET /login failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET /login status = %d, want 200", resp.StatusCode)
		}

		// 3. POST /wp-login.php -> 200
		resp, err = client.Post(honeySrv.URL+"/wp-login.php", "application/x-www-form-urlencoded", strings.NewReader("log=admin&pwd=123"))
		if err != nil {
			t.Fatalf("POST /wp-login.php failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("POST /wp-login.php status = %d, want 200", resp.StatusCode)
		}

		// 4. GET /.env -> 200 without FakeHoney fingerprint
		resp, err = client.Get(honeySrv.URL + "/.env")
		if err != nil {
			t.Fatalf("GET /.env failed: %v", err)
		}
		envBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET /.env status = %d, want 200", resp.StatusCode)
		}
		if strings.Contains(string(envBody), "FakeHoney") {
			t.Errorf("/.env leaked FakeHoney fingerprint: %s", string(envBody))
		}

		// 5. GET /does-not-exist -> 404
		resp, err = client.Get(honeySrv.URL + "/does-not-exist")
		if err != nil {
			t.Fatalf("GET /does-not-exist failed: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET /does-not-exist status = %d, want 404", resp.StatusCode)
		}

		srv.ShutdownWorkers(3 * time.Second)

		mu.Lock()
		defer mu.Unlock()
		if badKeyCount != 0 {
			t.Fatalf("expected 0 unauthorized calls, got %d", badKeyCount)
		}
		if len(received) != 5 {
			t.Fatalf("received %d events, want 5", len(received))
		}

		gotStatus := make(map[string]int)
		for _, ev := range received {
			if ev.DestPort != 4488 {
				t.Errorf("event %s DestPort = %d, want 4488", ev.HTTPPath, ev.DestPort)
			}
			gotStatus[ev.HTTPPath] = ev.HTTPStatus
		}

		wantStatuses := map[string]int{
			"/":               http.StatusFound,
			"/login":          http.StatusOK,
			"/wp-login.php":   http.StatusOK,
			"/.env":           http.StatusOK,
			"/does-not-exist": http.StatusNotFound,
		}
		for path, want := range wantStatuses {
			if gotStatus[path] != want {
				t.Errorf("path %s recorded HTTPStatus = %d, want %d", path, gotStatus[path], want)
			}
		}
	})

	t.Run("slow backend never stalls HTTP honeypot response", func(t *testing.T) {
		slowBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(400 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		defer slowBackend.Close()

		srv, err := NewHTTPServer("127.0.0.1:0", slowBackend.URL, "templates", ServerOptions{
			DestPort:   4488,
			BufferSize: 10,
			Workers:    1,
		})
		if err != nil {
			t.Fatalf("NewHTTPServer failed: %v", err)
		}

		workerCtx, cancelWorkers := context.WithCancel(context.Background())
		defer cancelWorkers()
		srv.StartWorkers(workerCtx)
		defer srv.ShutdownWorkers(2 * time.Second)

		honeySrv := httptest.NewServer(srv.Handler())
		defer honeySrv.Close()

		start := time.Now()
		resp, err := http.Get(honeySrv.URL + "/login")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("GET /login failed: %v", err)
		}
		resp.Body.Close()

		if elapsed >= 150*time.Millisecond {
			t.Errorf("honeypot response took %v with slow backend, expected < 150ms", elapsed)
		}
	})
}
