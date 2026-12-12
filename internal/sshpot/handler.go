// File: internal/sshpot/handler.go
package sshpot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-network/internal/models"
)

// SessionHandler xử lý một phiên làm việc SSH của kẻ tấn công
type SessionHandler struct {
	backendURL    string
	sourceIP      string
	sourcePort    int
	username      string
	password      string
	clientVersion string
}

// NewSessionHandler khởi tạo SessionHandler với thông tin kết nối và xác thực
func NewSessionHandler(backendURL, sourceIP string, sourcePort int, user, pass, clientVer string) *SessionHandler {
	return &SessionHandler{
		backendURL:    backendURL,
		sourceIP:      sourceIP,
		sourcePort:    sourcePort,
		username:      user,
		password:      pass,
		clientVersion: clientVer,
	}
}

// HandleSession lắng nghe các request trên channel và quản lý lifecycle của phiên shell giả
func (h *SessionHandler) HandleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	fakeShell := NewFakeShell()

	for req := range requests {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			fakeShell.Run(channel)
			_ = channel.Close()
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			fakeShell.AddCommand(payload.Command)
			_ = req.Reply(true, nil)
			output, _ := fakeShell.executeCommand(payload.Command)
			_, _ = channel.Write([]byte(output))
			_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			_ = channel.Close()
		default:
			_ = req.Reply(false, nil)
		}
	}

	h.logSessionEvent(fakeShell.GetCommands())
}

// logSessionEvent đóng gói dữ liệu phiên làm việc thành Event và gửi về backend
func (h *SessionHandler) logSessionEvent(commands string) {
	event := models.Event{
		Type:         models.EventTypeSSH,
		Timestamp:    time.Now().UTC(),
		SourceIP:     h.sourceIP,
		SourcePort:   h.sourcePort,
		DestPort:     2222,
		Protocol:     "tcp",
		SSHUser:      h.username,
		SSHPassword:  h.password,
		SSHClientVer: h.clientVersion,
		SSHCommands:  commands,
	}

	if err := h.sendEvent(event); err != nil {
		log.Printf("[SSH] Lỗi gửi event về backend: %v", err)
	} else {
		log.Printf("[SSH] Đã gửi event đăng nhập từ %s:%d (user: %s, cmds: %q)", h.sourceIP, h.sourcePort, h.username, commands)
	}
}

// sendEvent chuyển Event thành JSON và POST đến backend API
func (h *SessionHandler) sendEvent(event models.Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("lỗi marshal SSH event: %w", err)
	}

	apiURL := fmt.Sprintf("%s/api/events", h.backendURL)
	resp, err := http.Post(apiURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("lỗi gọi HTTP POST %s: %w", apiURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend trả về HTTP status %d", resp.StatusCode)
	}
	return nil
}

