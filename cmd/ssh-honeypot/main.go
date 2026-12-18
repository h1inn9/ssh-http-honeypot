// File: cmd/ssh-honeypot/main.go
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"honeypot-network/internal/config"
	"honeypot-network/internal/sshpot"
)

// ensureHostKey checks the host key file and automatically generates a new 2048-bit RSA key if missing
func ensureHostKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("failed to generate RSA key: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("failed to create key file: %w", err)
	}
	defer f.Close()

	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	if err := pem.Encode(f, pemBlock); err != nil {
		return fmt.Errorf("failed to write PEM: %w", err)
	}
	log.Printf("[SSH] Automatically generated new host key at %s", path)
	return nil
}

// main starts the simulated SSH honeypot service
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := ensureHostKey(cfg.SSHHostKeyPath); err != nil {
		log.Fatalf("[SSH] Failed to prepare host key at %s: %v", cfg.SSHHostKeyPath, err)
	}

	server, err := sshpot.NewSSHServer(cfg.SSHListenAddr, cfg.SSHHostKeyPath, cfg.BackendAPIURL, sshpot.ServerOptions{
		DestPort:         cfg.SSHExposedPort,
		APIKey:           cfg.APIKey,
		MaxConnsPerIP:    cfg.SSHMaxConnsPerIP,
		RejectAuthCount:  cfg.SSHRejectAuthCount,
		MaxStaleAttempts: cfg.SSHMaxStaleAttempts,
		DenyAllDuration:  cfg.SSHDenyAllDuration,
		TrackerStatePath: cfg.SSHTrackerPath,
	})
	if err != nil {
		log.Fatalf("[SSH] Failed to initialize SSH server: %v", err)
	}

	if err := server.Start(ctx); err != nil {
		log.Fatalf("[SSH] SSH server runtime error: %v", err)
	}
}
