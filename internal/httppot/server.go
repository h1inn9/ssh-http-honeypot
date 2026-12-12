// File: internal/httppot/server.go
package httppot

import (
	"context"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"path/filepath"
	"time"
)

// HTTPServer mô phỏng web server với các lỗ hổng phổ biến (WordPress, phpMyAdmin, config leak)
type HTTPServer struct {
	listenAddr string
	backendURL string
	templates  *template.Template
}

// NewHTTPServer khởi tạo HTTP honeypot server và parse templates HTML
func NewHTTPServer(listenAddr, backendURL, templateDir string) (*HTTPServer, error) {
	tmpl, err := template.ParseGlob(filepath.Join(templateDir, "*.html"))
	if err != nil {
		return nil, fmt.Errorf("lỗi đọc templates tại %s: %w", templateDir, err)
	}

	return &HTTPServer{
		listenAddr: listenAddr,
		backendURL: backendURL,
		templates:  tmpl,
	}, nil
}

// loggingMiddleware đảm bảo 100% request (kể cả 404, probe, traversal) đều được log trước khi trả response
func (s *HTTPServer) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := handleRequest(r, s.backendURL); err != nil {
			log.Printf("[HTTP] Cảnh báo lỗi log request: %v", err)
		}
		next.ServeHTTP(w, r)
	})
}

// handleLogin xử lý cả GET và POST cho /login và /wp-login.php (luôn báo sai mật khẩu)
func (s *HTTPServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	if r.Method == http.MethodPost {
		data["Error"] = "Invalid username or password."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.templates.ExecuteTemplate(w, "login.html", data)
}

// handleAdmin xử lý trang quản trị giả /admin và /wp-admin
func (s *HTTPServer) handleAdmin(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{}
	if r.Method == http.MethodPost {
		data["Result"] = "Diagnostic execution completed: System kernel 5.15.0-91-generic [Access Restricted]"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.templates.ExecuteTemplate(w, "admin.html", data)
}

// registerRoutes đăng ký tất cả các route honeypot mô phỏng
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
		_, _ = w.Write([]byte("APP_NAME=WordPress\nAPP_ENV=production\nAPP_KEY=base64:FakeHoneyKey1234567890=\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=wp_database\nDB_USERNAME=root\nDB_PASSWORD=root_secret_pass\n"))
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

// Start khởi chạy HTTP server và quản lý graceful shutdown
func (s *HTTPServer) Start(ctx context.Context) error {
	mux := http.NewServeMux()
	s.registerRoutes(mux)

	server := &http.Server{
		Addr:    s.listenAddr,
		Handler: s.loggingMiddleware(mux),
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("[HTTP] HTTP honeypot đang lắng nghe tại %s", s.listenAddr)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("lỗi chạy HTTP honeypot: %w", err)
	}
	return nil
}
