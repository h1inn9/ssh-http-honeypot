// File: internal/httppot/server.go
package httppot

import (
	"context"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"honeypot-network/internal/models"
)

// ServerOptions configures exposed port metadata, backend auth, and async logging workers for HTTPServer
type ServerOptions struct {
	DestPort   int
	APIKey     string
	BufferSize int
	Workers    int
}

// HTTPServer simulates a web server with common vulnerabilities (WordPress, phpMyAdmin, config leak)
type HTTPServer struct {
	listenAddr string
	backendURL string
	apiKey     string
	destPort   int
	templates  *template.Template
	httpClient *http.Client
	eventCh    chan models.Event
	workers    int
	workerWG   sync.WaitGroup
	closeOnce  sync.Once
	startOnce  sync.Once
}

// NewHTTPServer initializes the HTTP honeypot server, parses HTML templates, and prepares async event workers
func NewHTTPServer(listenAddr, backendURL, templateDir string, opts ServerOptions) (*HTTPServer, error) {
	tmpl, err := template.ParseGlob(filepath.Join(templateDir, "*.html"))
	if err != nil {
		return nil, fmt.Errorf("failed to read templates at %s: %w", templateDir, err)
	}

	if opts.DestPort <= 0 {
		opts.DestPort = 4488
	}
	if opts.BufferSize <= 0 {
		opts.BufferSize = 1000
	}
	if opts.Workers <= 0 {
		opts.Workers = 2
	}

	return &HTTPServer{
		listenAddr: listenAddr,
		backendURL: backendURL,
		apiKey:     opts.APIKey,
		destPort:   opts.DestPort,
		templates:  tmpl,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		eventCh:    make(chan models.Event, opts.BufferSize),
		workers:    opts.Workers,
	}, nil
}

// loggingMiddleware captures request metadata and response status without blocking on backend I/O
func (s *HTTPServer) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := readBodyWithLimit(r)
		rec := &statusResponseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
		}

		next.ServeHTTP(rec, r)

		event := buildHTTPEvent(r, body, s.destPort, rec.statusCode)
		select {
		case s.eventCh <- event:
		default:
			log.Printf("[HTTP] Warning: event buffer full (%d), dropping %s %s from %s", cap(s.eventCh), event.HTTPMethod, event.HTTPPath, event.SourceIP)
		}
	})
}

// handleLogin handles both GET and POST for /login and /wp-login.php (always returns invalid credentials)
func (s *HTTPServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	if r.Method == http.MethodPost {
		data["Error"] = "Invalid username or password."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.templates.ExecuteTemplate(w, "login.html", data)
}

// handleAdmin handles the fake admin pages /admin and /wp-admin
func (s *HTTPServer) handleAdmin(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	if r.Method == http.MethodPost {
		data["Result"] = "Diagnostic execution completed: System kernel 5.15.0-91-generic [Access Restricted]"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.templates.ExecuteTemplate(w, "admin.html", data)
}

// registerRoutes registers all simulated honeypot routes
func (s *HTTPServer) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/wp-login.php", s.handleLogin)
	mux.HandleFunc("/admin", s.handleAdmin)
	mux.HandleFunc("/wp-admin", s.handleAdmin)

	mux.HandleFunc("/phpmyadmin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>phpMyAdmin</title></head><body><h1>phpMyAdmin 5.2.1</h1><p>Access Denied: Authentication required.</p></body></html>"))
	})

	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("APP_NAME=WordPress\nAPP_ENV=production\nAPP_KEY=base64:dGhpcy1pcy1hLXJlYWxpc3RpYy1hcHAta2V5LTIwMjY=\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=wp_database\nDB_USERNAME=root\nDB_PASSWORD=root_secret_pass\n"))
	})

	mux.HandleFunc("/config.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-httpd-php")
		_, _ = w.Write([]byte("<?php\ndefine('DB_NAME', 'wp_database');\ndefine('DB_USER', 'root');\ndefine('DB_PASSWORD', 'root_secret_pass');\ndefine('DB_HOST', 'localhost');\n"))
	})

	// fallback
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
}

// Handler returns the complete HTTP handler chain with logging middleware applied
func (s *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerRoutes(mux)
	return s.loggingMiddleware(mux)
}

// StartWorkers launches background goroutines that flush buffered HTTP events to the backend
func (s *HTTPServer) StartWorkers(ctx context.Context) {
	s.startOnce.Do(func() {
		for i := 0; i < s.workers; i++ {
			s.workerWG.Add(1)
			go func() {
				defer s.workerWG.Done()
				for event := range s.eventCh {
					if err := sendHTTPEvent(ctx, s.httpClient, s.backendURL, s.apiKey, event); err != nil {
						log.Printf("[HTTP] Warning: failed to log request: %v", err)
					}
				}
			}()
		}
	})
}

// ShutdownWorkers closes the event buffer and waits up to timeout for workers to drain remaining events
func (s *HTTPServer) ShutdownWorkers(timeout time.Duration) {
	s.closeOnce.Do(func() {
		close(s.eventCh)
	})

	done := make(chan struct{})
	go func() {
		s.workerWG.Wait()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
		log.Println("[HTTP] Timeout waiting for async event workers to drain")
	}
}

// Start launches the HTTP server with timeouts and manages graceful shutdown and worker draining
func (s *HTTPServer) Start(ctx context.Context) error {
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()
	s.StartWorkers(workerCtx)

	server := &http.Server{
		Addr:              s.listenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[HTTP] HTTP honeypot listening on %s", s.listenAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("HTTP honeypot runtime error: %w", err)
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		s.ShutdownWorkers(5 * time.Second)
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		s.ShutdownWorkers(5 * time.Second)
		return <-errCh
	}
}
