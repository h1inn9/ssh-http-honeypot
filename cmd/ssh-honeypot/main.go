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

// ensureHostKey kiểm tra file host key, nếu chưa có sẽ tự động tạo mới RSA 2048-bit
func ensureHostKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("lỗi tạo thư mục %s: %w", dir, err)
		}
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("lỗi sinh RSA key: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("lỗi tạo file key: %w", err)
	}
	defer f.Close()

	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	if err := pem.Encode(f, pemBlock); err != nil {
		return fmt.Errorf("lỗi ghi pem: %w", err)
	}
	log.Printf("[SSH] Đã tự động tạo host key mới tại %s", path)
	return nil
}

// main khởi động dịch vụ SSH honeypot mô phỏng
func main() {
	cfg := config.Load()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := ensureHostKey(cfg.SSHHostKeyPath); err != nil {
		log.Fatalf("[SSH] Lỗi chuẩn bị host key tại %s: %v", cfg.SSHHostKeyPath, err)
	}

	server, err := sshpot.NewSSHServer(cfg.SSHListenAddr, cfg.SSHHostKeyPath, cfg.BackendAPIURL)
	if err != nil {
		log.Fatalf("[SSH] Lỗi khởi tạo SSH server: %v", err)
	}

	if err := server.Start(ctx); err != nil {
		log.Fatalf("[SSH] Lỗi vận hành SSH server: %v", err)
	}
}
