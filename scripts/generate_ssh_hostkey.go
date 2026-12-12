// File: scripts/generate_ssh_hostkey.go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
)

// main sinh RSA private key 2048-bit và lưu thành file hostkey dạng PEM cho SSH honeypot
func main() {
	keyPath := "hostkey"
	if len(os.Args) > 1 {
		keyPath = os.Args[1]
	}

	// Tạo private key RSA 2048-bit
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("[SCRIPTS] Lỗi sinh RSA key: %v", err)
	}

	// Encode private key sang PKCS#1 DER format
	derBytes := x509.MarshalPKCS1PrivateKey(privateKey)

	// Tạo PEM block
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: derBytes,
	}

	// Ghi file với quyền 0600 (chỉ owner đọc ghi được)
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		log.Fatalf("[SCRIPTS] Lỗi mở file %s: %v", keyPath, err)
	}
	defer keyFile.Close()

	if err := pem.Encode(keyFile, pemBlock); err != nil {
		log.Fatalf("[SCRIPTS] Lỗi mã hóa PEM ra file %s: %v", keyPath, err)
	}

	log.Printf("[SCRIPTS] Đã tạo thành công SSH host key tại %s", keyPath)
}

