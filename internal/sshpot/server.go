// File: internal/sshpot/server.go
package sshpot

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"

	"golang.org/x/crypto/ssh"
)

// SSHServer quản lý socket TCP và xử lý các kết nối SSH từ kẻ tấn công
type SSHServer struct {
	config     *ssh.ServerConfig
	listenAddr string
	backendURL string
}

// NewSSHServer khởi tạo SSHServer với host key và PasswordCallback cho phép mọi đăng nhập
func NewSSHServer(listenAddr, hostKeyPath, backendURL string) (*SSHServer, error) {
	keyBytes, err := os.ReadFile(hostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("lỗi đọc SSH host key tại %s: %w", hostKeyPath, err)
	}

	privateKey, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("lỗi parse host key: %w", err)
	}

	serverConfig := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			log.Printf("[SSH] Thử đăng nhập từ %s (user: %q, pass: %q)", c.RemoteAddr(), c.User(), string(pass))
			return &ssh.Permissions{
				Extensions: map[string]string{
					"password": string(pass),
				},
			}, nil
			// returning error = nil always -> accept all login requests
		},
	}
	serverConfig.AddHostKey(privateKey)

	return &SSHServer{
		config:     serverConfig,
		listenAddr: listenAddr,
		backendURL: backendURL,
	}, nil
}

// Start khởi động listener TCP và phân luồng tiếp nhận từng kết nối vào goroutine
func (s *SSHServer) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("lỗi lắng nghe tại %s: %w", s.listenAddr, err)
	}
	defer listener.Close()

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	log.Printf("[SSH] SSH honeypot đang lắng nghe tại %s", s.listenAddr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				log.Printf("[SSH] Lỗi accept connection: %v", err)
				continue
			}
		}
		go s.handleConnection(conn)
	}
}

// handleConnection xác thực phiên SSH, phân tách kênh session và chuyển giao cho SessionHandler
func (s *SSHServer) handleConnection(netConn net.Conn) {
	defer netConn.Close()

	conn, chans, reqs, err := ssh.NewServerConn(netConn, s.config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)

	host, portStr, _ := net.SplitHostPort(netConn.RemoteAddr().String())
	port, _ := strconv.Atoi(portStr)
	password := ""
	if conn.Permissions != nil && conn.Permissions.Extensions != nil {
		password = conn.Permissions.Extensions["password"]
	}

	handler := NewSessionHandler(s.backendURL, host, port, conn.User(), password, string(conn.ClientVersion()))
	hasSession := false

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "kênh không hỗ trợ")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("[SSH] Lỗi accept channel: %v", err)
			continue
		}
		hasSession = true
		go handler.HandleSession(channel, requests)
	}

	if !hasSession {
		handler.logSessionEvent("")
	}
}
