// File: internal/sshpot/handler.go
package sshpot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-network/internal/models"
)

// SessionHandler handles an attacker's SSH session and reports events/IP activity to backend
type SessionHandler struct {
	backendURL    string
	apiKey        string
	destPort      int
	sourceIP      string
	sourcePort    int
	username      string
	password      string
	clientVersion string
	startTime     time.Time
	httpClient    *http.Client
	onActivity    func()
	onCommands    func(string)
}

// NewSessionHandler initializes a SessionHandler with connection, auth, and backend reporting details
func NewSessionHandler(
	backendURL, apiKey string,
	destPort int,
	sourceIP string,
	sourcePort int,
	user, pass, clientVer string,
	client *http.Client,
	startTime time.Time,
	onActivity func(),
) *SessionHandler {
	if destPort <= 0 {
		destPort = 2222
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	if startTime.IsZero() {
		startTime = time.Now()
	}

	return &SessionHandler{
		backendURL:    backendURL,
		apiKey:        apiKey,
		destPort:      destPort,
		sourceIP:      sourceIP,
		sourcePort:    sourcePort,
		username:      user,
		password:      pass,
		clientVersion: clientVer,
		startTime:     startTime,
		httpClient:    client,
		onActivity:    onActivity,
	}
}

// HandleSession listens for requests on the channel and manages the fake shell lifecycle
func (h *SessionHandler) HandleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	fakeShell := NewFakeShell()
	defer func() {
		_ = channel.Close()
		cmds := fakeShell.GetCommands()
		if h.onCommands != nil {
			h.onCommands(cmds)
		} else {
			h.logSessionEvent(cmds)
		}
	}()

	for req := range requests {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			fakeShell.RunWithActivity(channel, h.onActivity)
			return
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)
			output, _ := fakeShell.executeCommand(payload.Command)
			_, _ = channel.Write([]byte(output))
			_, _ = channel.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// logSessionEvent packages session data into an Event and sends it to the backend
func (h *SessionHandler) logSessionEvent(commands string) {
	durationMs := time.Since(h.startTime).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}

	event := models.Event{
		Type:         models.EventTypeSSH,
		Timestamp:    time.Now().UTC(),
		SourceIP:     h.sourceIP,
		SourcePort:   h.sourcePort,
		DestPort:     h.destPort,
		Protocol:     "tcp",
		SSHUser:      h.username,
		SSHPassword:  h.password,
		SSHClientVer: h.clientVersion,
		SSHCommands:  commands,
		DurationMs:   durationMs,
	}

	if err := h.sendEvent(event); err != nil {
		log.Printf("[SSH] Failed to send event to backend: %v", err)
	} else {
		log.Printf("[SSH] Sent login event from %s:%d (user: %s, duration: %dms, cmds: %q)", h.sourceIP, h.sourcePort, h.username, durationMs, commands)
	}
}

// postJSON sends a JSON payload to a backend API path with timeout and optional X-API-Key
func (h *SessionHandler) postJSON(path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON payload: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	apiURL := fmt.Sprintf("%s%s", h.backendURL, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to build HTTP request %s: %w", apiURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if h.apiKey != "" {
		req.Header.Set("X-API-Key", h.apiKey)
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to call HTTP POST %s: %w", apiURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("backend returned HTTP status %d", resp.StatusCode)
	}
	return nil
}

// sendEvent serializes an Event to JSON and POSTs it to /api/events
func (h *SessionHandler) sendEvent(event models.Event) error {
	return h.postJSON("/api/events", event)
}

// sendIPActivity sends per-IP credential wordlists and adaptive behavior metadata to /api/ip-activity
func (h *SessionHandler) sendIPActivity(act models.IPActivity) error {
	return h.postJSON("/api/ip-activity", act)
}
