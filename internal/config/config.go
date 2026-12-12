// File: internal/config/config.go
package config

import (
	"log"
	"os"
	"strconv"
)

// Config chứa toàn bộ cấu hình hệ thống, đọc từ biến môi trường
type Config struct {
	// Database
	DBHost     string // default: "postgres"
	DBPort     string // default: "5432"
	DBUser     string // default: "honeypot"
	DBPassword string // default: "honeypot_pass"
	DBName     string // default: "honeypot_db"

	// SSH Honeypot
	SSHListenAddr  string // default: "0.0.0.0:2222"
	SSHHostKeyPath string // default: "/app/hostkey"

	// HTTP Honeypot
	HTTPListenAddr string // default: "0.0.0.0:8080"

	// Backend
	BackendAddr   string // default: "0.0.0.0:9090"
	BackendAPIURL string // default: "http://backend:9090" (dùng bởi honeypot để gửi event)

	// Pipeline
	ChannelBufferSize int // default: 1000
}

// Load đọc cấu hình từ biến môi trường với fallback mặc định
func Load() Config {
	bufferSize := 1000
	if bufStr := os.Getenv("CHANNEL_BUFFER_SIZE"); bufStr != "" {
		parsed, err := strconv.Atoi(bufStr)
		if err != nil {
			log.Printf("[CONFIG] Lỗi parse CHANNEL_BUFFER_SIZE (%s), dùng mặc định %d: %v", bufStr, bufferSize, err)
		} else {
			bufferSize = parsed
		}
	}

	return Config{
		DBHost:            getEnv("DB_HOST", "postgres"),
		DBPort:            getEnv("DB_PORT", "5432"),
		DBUser:            getEnv("DB_USER", "honeypot"),
		DBPassword:        getEnv("DB_PASSWORD", "honeypot_pass"),
		DBName:            getEnv("DB_NAME", "honeypot_db"),
		SSHListenAddr:     getEnv("SSH_LISTEN_ADDR", "0.0.0.0:2222"),
		SSHHostKeyPath:    getEnv("SSH_HOST_KEY_PATH", "/app/hostkey"),
		HTTPListenAddr:    getEnv("HTTP_LISTEN_ADDR", "0.0.0.0:8080"),
		BackendAddr:       getEnv("BACKEND_ADDR", "0.0.0.0:9090"),
		BackendAPIURL:     getEnv("BACKEND_API_URL", "http://backend:9090"),
		ChannelBufferSize: bufferSize,
	}
}

// getEnv lấy giá trị biến môi trường hoặc trả về giá trị fallback nếu chưa cấu hình
func getEnv(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

