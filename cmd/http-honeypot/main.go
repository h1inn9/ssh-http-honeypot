// File: cmd/http-honeypot/main.go
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"honeypot-network/internal/config"
	"honeypot-network/internal/httppot"
)

// resolveTemplateDir xác định đường dẫn thư mục templates trong container hoặc môi trường local
func resolveTemplateDir() string {
	candidates := []string{
		"/app/internal/httppot/templates",
		"internal/httppot/templates",
		"../internal/httppot/templates",
	}
	for _, dir := range candidates {
		if stat, err := os.Stat(dir); err == nil && stat.IsDir() {
			return dir
		}
	}
	return "internal/httppot/templates"
}

// main khởi động dịch vụ HTTP honeypot mô phỏng ứng dụng web có lỗ hổng
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	tmplDir := resolveTemplateDir()
	server, err := httppot.NewHTTPServer(cfg.HTTPListenAddr, cfg.BackendAPIURL, tmplDir)
	if err != nil {
		log.Fatalf("[HTTP] Lỗi khởi tạo HTTP honeypot: %v", err)
	}

	if err := server.Start(ctx); err != nil {
		log.Fatalf("[HTTP] Lỗi vận hành HTTP honeypot: %v", err)
	}
}
