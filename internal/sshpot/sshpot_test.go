// File: internal/sshpot/sshpot_test.go
package sshpot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-network/internal/models"
)

func TestFakeShellUnitAndCaps(t *testing.T) {
	t.Run("executeCommand outputs and anti-fingerprinting", func(t *testing.T) {
		sh := NewFakeShell()

		cases := []struct {
			cmd        string
			wantSubstr string
			wantExit   bool
		}{
			{"whoami", "root", false},
			{"id", "uid=0(root)", false},
			{"uname -a", "ubuntu-srv-01", false},
			{"hostname", "ubuntu-srv-01", false},
			{"cat /etc/passwd", "root:x:0:0:root:/root:/bin/bash", false},
			{"wget http://example.com/a.sh", "Temporary failure in name resolution", false},
			{"exit", "logout", true},
		}

		for _, tc := range cases {
			out, shouldExit := sh.executeCommand(tc.cmd)
			if shouldExit != tc.wantExit {
				t.Errorf("cmd %q exit = %v, want %v", tc.cmd, shouldExit, tc.wantExit)
			}
			if !strings.Contains(out, tc.wantSubstr) {
				t.Errorf("cmd %q output = %q, want substr %q", tc.cmd, out, tc.wantSubstr)
			}
			if strings.Contains(strings.ToLower(out), "honeypot") {
				t.Errorf("cmd %q leaked 'honeypot' in output: %q", tc.cmd, out)
			}
		}
	})

	t.Run("interactive Run handles CRLF, backspace, Ctrl+C, and exit", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()

		sh := NewFakeShell()
		done := make(chan struct{})
		go func() {
			defer close(done)
			sh.Run(serverConn)
		}()

		var outBuf strings.Builder
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			buf := make([]byte, 1024)
			for {
				n, err := clientConn.Read(buf)
				if n > 0 {
					outBuf.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		}()

		// Send "whoamx\x7fi\r\n" -> executes "whoami"
		// Send "bad\x03" -> Ctrl+C cancels line
		// Send "exit\r" -> exits shell
		_, _ = io.WriteString(clientConn, "whoamx\x7fi\r\nbad\x03exit\r")
		<-done
		_ = clientConn.Close()
		<-readDone

		gotCmds := sh.GetCommands()
		if gotCmds != "whoami\nexit" {
			t.Errorf("recorded commands = %q, want %q", gotCmds, "whoami\\nexit")
		}
		if strings.Contains(strings.ToLower(outBuf.String()), "honeypot") {
			t.Errorf("interactive prompt leaked 'honeypot': %q", outBuf.String())
		}
	})

	t.Run("enforces line length and command count caps", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()

		sh := NewFakeShell()
		done := make(chan struct{})
		go func() {
			defer close(done)
			sh.Run(serverConn)
		}()

		go func() {
			_, _ = io.Copy(io.Discard, clientConn)
		}()

		oversized := strings.Repeat("a", maxLineLen+250)
		_, _ = io.WriteString(clientConn, oversized+"\rexit\r")
		<-done

		cmds := strings.Split(sh.GetCommands(), "\n")
		if len(cmds) != 2 || len(cmds[0]) != maxLineLen {
			t.Fatalf("expected capped line len %d, got len=%d (cmds=%d)", maxLineLen, len(cmds[0]), len(cmds))
		}

		sh2 := NewFakeShell()
		for i := 0; i < maxCommands+25; i++ {
			sh2.AddCommand(fmt.Sprintf("cmd-%d", i))
		}
		if len(sh2.commands) != maxCommands {
			t.Errorf("recorded %d commands, want cap %d", len(sh2.commands), maxCommands)
		}
	})
}

func writeTempHostKey(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "hostkey")
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := os.WriteFile(path, pemBytes, 0600); err != nil {
		t.Fatalf("WriteFile hostkey failed: %v", err)
	}
	return path
}

func startTestSSHServerWithActivity(t *testing.T, opts ServerOptions) (string, *[]models.Event, *[]models.IPActivity, *sync.Mutex, context.CancelFunc) {
	t.Helper()
	var mu sync.Mutex
	var events []models.Event
	var activities []models.IPActivity

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if opts.APIKey != "" && r.Header.Get("X-API-Key") != opts.APIKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/ip-activity" {
			var act models.IPActivity
			if err := json.NewDecoder(r.Body).Decode(&act); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			activities = append(activities, act)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}

		var ev models.Event
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"ok","status":"ok"}`))
	}))
	t.Cleanup(backend.Close)

	keyPath := writeTempHostKey(t)
	srv, err := NewSSHServer("127.0.0.1:0", keyPath, backend.URL, opts)
	if err != nil {
		t.Fatalf("NewSSHServer failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		<-serveDone
	})

	return ln.Addr().String(), &events, &activities, &mu, cancel
}

func startTestSSHServer(t *testing.T, opts ServerOptions) (string, *[]models.Event, *sync.Mutex, context.CancelFunc) {
	t.Helper()
	addr, events, _, mu, cancel := startTestSSHServerWithActivity(t, opts)
	return addr, events, mu, cancel
}

func waitForEvents(t *testing.T, mu *sync.Mutex, events *[]models.Event, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(*events)
		mu.Unlock()
		if n >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	got := len(*events)
	mu.Unlock()
	t.Fatalf("timed out waiting for %d events, got %d", want, got)
}

func TestSSHServerExecKeyboardInteractiveAndLimits(t *testing.T) {
	t.Run("exec logs command once, sets DestPort, DurationMs, and X-API-Key", func(t *testing.T) {
		addr, events, mu, _ := startTestSSHServer(t, ServerOptions{
			DestPort: 2222,
			APIKey:   "ssh-secret",
		})

		cfg := &ssh.ClientConfig{
			User:            "root",
			Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         3 * time.Second,
		}
		client, err := ssh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("ssh.Dial failed: %v", err)
		}
		session, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession failed: %v", err)
		}
		out, err := session.CombinedOutput("uname -a")
		if err != nil {
			t.Fatalf("CombinedOutput failed: %v", err)
		}
		_ = session.Close()
		_ = client.Close()

		if !strings.Contains(string(out), "ubuntu-srv-01") || strings.Contains(strings.ToLower(string(out)), "honeypot") {
			t.Errorf("unexpected uname output: %q", string(out))
		}

		waitForEvents(t, mu, events, 1)
		mu.Lock()
		ev := (*events)[0]
		mu.Unlock()

		if ev.SSHCommands != "uname -a" {
			t.Errorf("SSHCommands = %q, want %q (duplicate exec regression)", ev.SSHCommands, "uname -a")
		}
		if ev.DestPort != 2222 || ev.SSHUser != "root" || ev.SSHPassword != "hunter2" {
			t.Errorf("unexpected event metadata: %+v", ev)
		}
		if ev.DurationMs < 0 {
			t.Errorf("DurationMs = %d, want >= 0", ev.DurationMs)
		}
	})

	t.Run("keyboard-interactive captures password and runs exec", func(t *testing.T) {
		addr, events, mu, _ := startTestSSHServer(t, ServerOptions{
			DestPort: 2222,
			APIKey:   "ssh-secret",
		})

		cfg := &ssh.ClientConfig{
			User: "admin",
			Auth: []ssh.AuthMethod{
				ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
					return []string{"kbdpass123"}, nil
				}),
			},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         3 * time.Second,
		}
		client, err := ssh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("ssh.Dial keyboard-interactive failed: %v", err)
		}
		session, err := client.NewSession()
		if err != nil {
			t.Fatalf("NewSession failed: %v", err)
		}
		out, err := session.CombinedOutput("id")
		if err != nil {
			t.Fatalf("CombinedOutput failed: %v", err)
		}
		_ = session.Close()
		_ = client.Close()

		if !strings.Contains(string(out), "uid=0(root)") {
			t.Errorf("unexpected id output: %q", string(out))
		}

		waitForEvents(t, mu, events, 1)
		mu.Lock()
		ev := (*events)[0]
		mu.Unlock()
		if ev.SSHUser != "admin" || ev.SSHPassword != "kbdpass123" || ev.SSHCommands != "id" {
			t.Errorf("unexpected event: %+v", ev)
		}
	})

	t.Run("connection limit rejects excess sockets and recovers after handshake timeout", func(t *testing.T) {
		addr, events, mu, _ := startTestSSHServer(t, ServerOptions{
			DestPort:         2222,
			MaxConnections:   2,
			MaxConnsPerIP:    10,
			HandshakeTimeout: 300 * time.Millisecond,
		})

		c1, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("c1 dial failed: %v", err)
		}
		defer c1.Close()

		c2, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("c2 dial failed: %v", err)
		}
		defer c2.Close()

		// Wait briefly so both connections occupy the 2 semaphore slots
		time.Sleep(50 * time.Millisecond)

		c3, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			defer c3.Close()
			_ = c3.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 32)
			_, readErr := c3.Read(buf)
			if readErr == nil {
				t.Errorf("expected 3rd connection to be rejected/closed immediately when MaxConnections=2")
			}
		}

		// Wait past HandshakeTimeout so c1 & c2 time out and release slots
		time.Sleep(450 * time.Millisecond)

		cfg := &ssh.ClientConfig{
			User:            "ubuntu",
			Auth:            []ssh.AuthMethod{ssh.Password("recover")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         2 * time.Second,
		}
		client, err := ssh.Dial("tcp", addr, cfg)
		if err != nil {
			t.Fatalf("fresh SSH connection after timeout recovery failed: %v", err)
		}
		_ = client.Close()

		waitForEvents(t, mu, events, 1)
	})
}

func TestIPTrackerRejectAndDenyAllMode(t *testing.T) {
	now := time.Now().UTC()
	tr := NewIPTracker(3, 2, 3, 24*time.Hour, "")
	ip := "203.0.113.77"

	// 1. First 3 password attempts are rejected; repeating an old credential does not mark isNewCred
	allow, isNew, inDeny := tr.EvaluateAuth(ip, "root", "pass1", now)
	if allow || !isNew || inDeny {
		t.Fatalf("attempt 1 got allow=%v isNew=%v inDeny=%v", allow, isNew, inDeny)
	}
	shouldLog, _, _ := tr.RecordOutcome(ip, nil, false, isNew, now)
	if !shouldLog {
		t.Error("expected new credential in Phase 1 to emit event")
	}

	allow, isNew, _ = tr.EvaluateAuth(ip, "root", "pass1", now.Add(time.Second))
	if allow || isNew {
		t.Fatalf("repeat cred got allow=%v isNew=%v, want false/false", allow, isNew)
	}
	shouldLog, _, _ = tr.RecordOutcome(ip, nil, false, isNew, now.Add(time.Second))
	if shouldLog {
		t.Error("expected repeated old credential in Phase 1 NOT to spam events")
	}

	allow, isNew, _ = tr.EvaluateAuth(ip, "root", "pass2", now.Add(2*time.Second))
	if allow || !isNew {
		t.Fatalf("attempt 3 got allow=%v isNew=%v, want false/true", allow, isNew)
	}
	_, _, _ = tr.RecordOutcome(ip, nil, false, isNew, now.Add(2*time.Second))

	// 2. Attempt 4 (after 3 rejections) is accepted
	allow, _, inDeny = tr.EvaluateAuth(ip, "root", "pass3", now.Add(3*time.Second))
	if !allow || inDeny {
		t.Fatalf("attempt 4 got allow=%v inDeny=%v, want true/false", allow, inDeny)
	}
	// New command resets stale counter
	shouldLog, label, _ := tr.RecordOutcome(ip, []string{"uname -a"}, true, true, now.Add(3*time.Second))
	if !shouldLog || label != "recon_bot" {
		t.Errorf("got shouldLog=%v label=%q, want true/recon_bot", shouldLog, label)
	}

	// 3. Two stale sessions (same old cred & old command) escalate to 24h deny-all mode
	allow, isNew, _ = tr.EvaluateAuth(ip, "root", "pass3", now.Add(4*time.Second))
	if !allow || isNew {
		t.Fatalf("stale 1 got allow=%v isNew=%v", allow, isNew)
	}
	_, _, denyUntil := tr.RecordOutcome(ip, []string{"uname -a"}, true, false, now.Add(4*time.Second))
	if denyUntil != nil {
		t.Error("expected no denyUntil after 1st stale session")
	}

	allow, isNew, _ = tr.EvaluateAuth(ip, "root", "pass3", now.Add(5*time.Second))
	if !allow || isNew {
		t.Fatalf("stale 2 got allow=%v isNew=%v", allow, isNew)
	}
	_, label, denyUntil = tr.RecordOutcome(ip, []string{"uname -a"}, true, false, now.Add(5*time.Second))
	if denyUntil == nil || !tr.IsInDenyAll(ip, now.Add(6*time.Second)) {
		t.Fatalf("expected IP to enter 24h deny-all mode after 2 stale sessions (label=%q)", label)
	}

	// 4. In deny-all mode, new passwords are rejected AND harvested without spamming events
	allow, isNew, inDeny = tr.EvaluateAuth(ip, "admin", "harvested-pass", now.Add(10*time.Second))
	if allow || !isNew || !inDeny {
		t.Fatalf("deny-all auth got allow=%v isNew=%v inDeny=%v, want false/true/true", allow, isNew, inDeny)
	}
	shouldLog, _, _ = tr.RecordOutcome(ip, nil, false, isNew, now.Add(10*time.Second))
	if shouldLog {
		t.Error("expected deny-all mode NOT to emit events")
	}
}

func TestIPTrackerPersistence(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "ip_tracker.json")
	now := time.Now().UTC()

	tr1 := NewIPTracker(10, 5, 3, 24*time.Hour, statePath)
	tr1.EvaluateAuth("198.51.100.99", "root", "pw1", now)
	tr1.RecordOutcome("198.51.100.99", []string{"wget http://evil/x"}, true, true, now)
	if err := tr1.Save(); err != nil {
		t.Fatalf("Save() failed: %v", err)
	}

	tr2 := NewIPTracker(10, 5, 3, 24*time.Hour, statePath)
	st, ok := tr2.states["198.51.100.99"]
	if !ok {
		t.Fatal("expected persisted state for 198.51.100.99")
	}
	if st.RejectedAuths != 1 || st.BehaviorTag != "malware_dropper" {
		t.Errorf("loaded state mismatch: %+v", st)
	}
}

func TestSSHServerAdaptiveRejectAndDenyAll(t *testing.T) {
	addr, events, activities, mu, _ := startTestSSHServerWithActivity(t, ServerOptions{
		DestPort:         22,
		APIKey:           "adaptive-key",
		RejectAuthCount:  3,
		MaxStaleAttempts: 2,
		MaxConnsPerIP:    5,
		DenyAllDuration:  24 * time.Hour,
		DenyAllTarpit:    time.Millisecond,
	})

	dialPassword := func(user, pass string) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User:            user,
			Auth:            []ssh.AuthMethod{ssh.Password(pass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         2 * time.Second,
		})
	}

	// 1-2: First two unique passwords are rejected and logged as events
	if c, err := dialPassword("root", "p1"); err == nil {
		_ = c.Close()
		t.Fatal("expected p1 to be rejected")
	}
	if c, err := dialPassword("root", "p2"); err == nil {
		_ = c.Close()
		t.Fatal("expected p2 to be rejected")
	}
	// Repeat p2 -> rejected (3rd rejection), NOT logged as duplicate event
	if c, err := dialPassword("root", "p2"); err == nil {
		_ = c.Close()
		t.Fatal("expected repeat p2 to be rejected")
	}

	waitForEvents(t, mu, events, 2)
	mu.Lock()
	if len(*events) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 events after 2 unique + 1 repeat rejection, got %d", len(*events))
	}
	mu.Unlock()

	// 4: Accepted after 3 rejections, executes uname -a
	c, err := dialPassword("root", "p3")
	if err != nil {
		t.Fatalf("expected 4th attempt to succeed, got %v", err)
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("NewSession failed: %v", err)
	}
	_, _ = sess.CombinedOutput("uname -a")
	_ = sess.Close()
	_ = c.Close()

	waitForEvents(t, mu, events, 3)

	// 5-6: Two stale sessions with same cred and old command -> triggers deny-all
	for i := 0; i < 2; i++ {
		sc, sErr := dialPassword("root", "p3")
		if sErr != nil {
			t.Fatalf("stale session %d dial failed: %v", i+1, sErr)
		}
		ss, _ := sc.NewSession()
		_, _ = ss.CombinedOutput("uname -a")
		_ = ss.Close()
		_ = sc.Close()
	}

	// Wait briefly for activities to flush
	time.Sleep(150 * time.Millisecond)

	// 7: Now in deny-all mode; brand-new password must be REJECTED and harvested via /api/ip-activity without adding to events
	if cDenied, err := dialPassword("oracle", "harvested999"); err == nil {
		_ = cDenied.Close()
		t.Fatal("expected deny-all mode to reject oracle:harvested999")
	}

	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	evCount := len(*events)
	var sawHarvested bool
	for _, act := range *activities {
		for _, cr := range act.Credentials {
			if cr.Username == "oracle" && cr.Password == "harvested999" && !cr.Accepted {
				sawHarvested = true
			}
		}
	}
	mu.Unlock()

	if evCount != 3 {
		t.Errorf("events count = %d, want 3 (stale repeats & deny-all must not flood events)", evCount)
	}
	if !sawHarvested {
		t.Errorf("expected harvested credential oracle:harvested999 in /api/ip-activity")
	}
}
