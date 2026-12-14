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

// main generates a 2048-bit RSA private key and saves it as a PEM hostkey file for the SSH honeypot
func main() {
	keyPath := "hostkey"
	if len(os.Args) > 1 {
		keyPath = os.Args[1]
	}

	// Generate 2048-bit RSA private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("[SCRIPTS] Failed to generate RSA key: %v", err)
	}

	// Encode private key to PKCS#1 DER format
	derBytes := x509.MarshalPKCS1PrivateKey(privateKey)

	// Create PEM block
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: derBytes,
	}

	// Write file with 0600 permissions (owner read/write only)
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		log.Fatalf("[SCRIPTS] Failed to open file %s: %v", keyPath, err)
	}
	defer keyFile.Close()

	if err := pem.Encode(keyFile, pemBlock); err != nil {
		log.Fatalf("[SCRIPTS] Failed to encode PEM to file %s: %v", keyPath, err)
	}

	log.Printf("[SCRIPTS] Successfully generated SSH host key at %s", keyPath)
}

