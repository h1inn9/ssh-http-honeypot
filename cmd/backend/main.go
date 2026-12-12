// File: cmd/backend/main.go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"honeypot-network/internal/analysis"
	"honeypot-network/internal/api"
	"honeypot-network/internal/config"
	"honeypot-network/internal/pipeline"
)

// initDBPool khởi tạo kết nối pgxpool với PostgreSQL và kiểm tra ping
func initDBPool(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	dsn := fmt.Sprintf("postgres://%s:%s@%s:%s/%s?sslmode=disable",
		cfg.DBUser, cfg.DBPassword, cfg.DBHost, cfg.DBPort, cfg.DBName)

	var pool *pgxpool.Pool
	var err error

	// Thử kết nối tối đa 10 lần với giãn cách 2 giây
	for i := 1; i <= 10; i++ {
		pool, err = pgxpool.New(ctx, dsn)
		if err == nil {
			if pingErr := pool.Ping(ctx); pingErr == nil {
				log.Printf("[BACKEND] Kết nối PostgreSQL thành công (%s:%s)", cfg.DBHost, cfg.DBPort)
				return pool, nil
			}
		}
		log.Printf("[BACKEND] Đang đợi PostgreSQL sẵn sàng (lần thử %d/10)...", i)
		time.Sleep(2 * time.Second)
	}
	return nil, fmt.Errorf("không thể kết nối PostgreSQL sau 10 lần thử: %w", err)
}

// resolveTemplateDir xác định đường dẫn thư mục chứa template dashboard
func resolveTemplateDir() string {
	if dir := os.Getenv("TEMPLATE_DIR"); dir != "" {
		return dir
	}
	candidates := []string{
		"internal/dashboard/templates",
		"/app/internal/dashboard/templates",
	}
	for _, dir := range candidates {
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
	}
	return "internal/dashboard/templates"
}

// main khởi động pipeline xử lý sự kiện và HTTP server
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	pool, err := initDBPool(ctx, cfg)
	if err != nil {
		log.Fatalf("[BACKEND] Lỗi kết nối DB: %v", err)
	}
	defer pool.Close()

	normalizer := pipeline.NewNormalizer()
	ingester := pipeline.NewIngester(cfg.ChannelBufferSize, normalizer)
	storage := pipeline.NewStorage(pool)
	if err := storage.EnsureIOCUniqueIndex(ctx); err != nil {
		log.Fatalf("[BACKEND] Lỗi chuẩn hóa ràng buộc unique bảng iocs: %v", err)
	}
	storage.SetIOCExtractor(analysis.NewIOCExtractor())
	storage.SetMITREMapper(analysis.NewMITREMapper())

	// Chạy storage worker ngầm để xử lý channel bất đồng bộ
	go storage.Run(ctx, ingester.Events())

	// Khởi tạo DashboardHandler phục vụ giao diện HTML
	dashboardDir := resolveTemplateDir()
	dashboard, err := api.NewDashboardHandler(dashboardDir)
	if err != nil {
		log.Fatalf("[BACKEND] Lỗi khởi tạo dashboard: %v", err)
	}

	router := api.NewRouter(ingester, storage, dashboard)
	server := &http.Server{
		Addr:    cfg.BackendAddr,
		Handler: router,
	}

	go func() {
		log.Printf("[BACKEND] Khởi động HTTP server lắng nghe tại %s", cfg.BackendAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[BACKEND] Lỗi HTTP server: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[BACKEND] Đang dừng server gracefully...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("[BACKEND] Lỗi dừng server: %v", err)
	}
}
