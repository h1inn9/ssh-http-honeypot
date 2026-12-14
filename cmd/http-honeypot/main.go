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

// resolveTemplateDir determines the templates directory path in a container or local environment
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

// main starts the HTTP honeypot service simulating a vulnerable web application
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	tmplDir := resolveTemplateDir()
	server, err := httppot.NewHTTPServer(cfg.HTTPListenAddr, cfg.BackendAPIURL, tmplDir, httppot.ServerOptions{
		DestPort: cfg.HTTPExposedPort,
		APIKey:   cfg.APIKey,
	})
	if err != nil {
		log.Fatalf("[HTTP] Failed to initialize HTTP honeypot: %v", err)
	}

	if err := server.Start(ctx); err != nil {
		log.Fatalf("[HTTP] HTTP honeypot runtime error: %v", err)
	}
}
