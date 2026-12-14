// File: internal/config/config.go
package config

import (
	"log"
	"os"
	"strconv"
)

// Config holds all system configuration loaded from environment variables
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
	SSHExposedPort int    // default: 2222

	// HTTP Honeypot
	HTTPListenAddr  string // default: "0.0.0.0:8080"
	HTTPExposedPort int    // default: 4488

	// Backend
	BackendAddr   string // default: "0.0.0.0:9090"
	BackendAPIURL string // default: "http://backend:9090" (used by honeypots to send events)
	APIKey        string // shared secret for POST /api/events

	// Pipeline
	ChannelBufferSize int // default: 1000
}

// Load reads configuration from environment variables with default fallbacks
func Load() Config {
	return Config{
		DBHost:            getEnv("DB_HOST", "postgres"),
		DBPort:            getEnv("DB_PORT", "5432"),
		DBUser:            getEnv("DB_USER", "honeypot"),
		DBPassword:        getEnv("DB_PASSWORD", "honeypot_pass"),
		DBName:            getEnv("DB_NAME", "honeypot_db"),
		SSHListenAddr:     getEnv("SSH_LISTEN_ADDR", "0.0.0.0:2222"),
		SSHHostKeyPath:    getEnv("SSH_HOST_KEY_PATH", "/app/hostkey"),
		SSHExposedPort:    getEnvInt("SSH_EXPOSED_PORT", 2222),
		HTTPListenAddr:    getEnv("HTTP_LISTEN_ADDR", "0.0.0.0:8080"),
		HTTPExposedPort:   getEnvInt("HTTP_EXPOSED_PORT", 4488),
		BackendAddr:       getEnv("BACKEND_ADDR", "0.0.0.0:9090"),
		BackendAPIURL:     getEnv("BACKEND_API_URL", "http://backend:9090"),
		APIKey:            os.Getenv("API_KEY"),
		ChannelBufferSize: getEnvInt("CHANNEL_BUFFER_SIZE", 1000),
	}
}

// getEnvInt reads a positive integer environment variable or falls back to default
func getEnvInt(key string, fallback int) int {
	valStr := os.Getenv(key)
	if valStr == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(valStr)
	if err != nil || parsed <= 0 {
		log.Printf("[CONFIG] Failed to parse %s (%q), using default %d", key, valStr, fallback)
		return fallback
	}
	return parsed
}

// getEnv returns the environment variable value or the fallback value if unset
func getEnv(key, fallback string) string {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	return val
}

