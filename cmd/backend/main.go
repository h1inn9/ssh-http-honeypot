// File: cmd/backend/main.go
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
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

// initDBPool initializes a pgxpool connection pool with PostgreSQL and checks ping
func initDBPool(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	dsn := (&url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(cfg.DBUser, cfg.DBPassword),
		Host:     net.JoinHostPort(cfg.DBHost, cfg.DBPort),
		Path:     "/" + cfg.DBName,
		RawQuery: "sslmode=disable",
	}).String()

	var pool *pgxpool.Pool
	var err error

	// Retry connecting up to 10 times with 2-second intervals
	for i := 1; i <= 10; i++ {
		pool, err = pgxpool.New(ctx, dsn)
		if err == nil {
			if pingErr := pool.Ping(ctx); pingErr == nil {
				log.Printf("[BACKEND] Connected to PostgreSQL successfully (%s:%s)", cfg.DBHost, cfg.DBPort)
				return pool, nil
			} else {
				pool.Close()
				err = pingErr
			}
		}
		log.Printf("[BACKEND] Waiting for PostgreSQL to be ready (attempt %d/10)...", i)
		time.Sleep(2 * time.Second)
	}
	return nil, fmt.Errorf("failed to connect to PostgreSQL after 10 attempts: %w", err)
}

// resolveTemplateDir determines the directory path containing dashboard templates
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

// main starts the event processing pipeline and HTTP server
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	pool, err := initDBPool(ctx, cfg)
	if err != nil {
		log.Fatalf("[BACKEND] Database connection error: %v", err)
	}
	defer pool.Close()

	normalizer := pipeline.NewNormalizer()
	ingester := pipeline.NewIngester(cfg.ChannelBufferSize, normalizer)
	storage := pipeline.NewStorage(pool)
	if err := storage.EnsureSchema(ctx); err != nil {
		log.Fatalf("[BACKEND] Failed to ensure database schema: %v", err)
	}
	storage.SetIOCExtractor(analysis.NewIOCExtractor())
	storage.SetMITREMapper(analysis.NewMITREMapper())

	if cfg.APIKey == "" {
		log.Println("[BACKEND] Cảnh báo: API_KEY chưa được cấu hình, POST /api/events đang mở không cần xác thực")
	}

	// Separate worker context so buffered events can drain during graceful shutdown
	workerCtx, workerCancel := context.WithCancel(context.Background())
	defer workerCancel()
	storageDone := make(chan struct{})
	go func() {
		defer close(storageDone)
		storage.Run(workerCtx, ingester.Events())
	}()

	// Initialize DashboardHandler to serve HTML UI pages
	dashboardDir := resolveTemplateDir()
	dashboard, err := api.NewDashboardHandler(dashboardDir)
	if err != nil {
		log.Fatalf("[BACKEND] Failed to initialize dashboard: %v", err)
	}

	router := api.NewRouter(ingester, storage, dashboard, cfg.APIKey)
	server := &http.Server{
		Addr:              cfg.BackendAddr,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	go func() {
		log.Printf("[BACKEND] Starting HTTP server listening on %s", cfg.BackendAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[BACKEND] HTTP server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[BACKEND] Stopping server gracefully...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("[BACKEND] Error shutting down server: %v", err)
	}

	ingester.Close()
	select {
	case <-storageDone:
		log.Println("[BACKEND] Storage worker drained all buffered events")
	case <-time.After(5 * time.Second):
		log.Println("[BACKEND] Timeout waiting for storage worker drain, cancelling")
	}
	workerCancel()
}
