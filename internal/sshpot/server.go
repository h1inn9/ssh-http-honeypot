// File: internal/sshpot/server.go
package sshpot

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"honeypot-network/internal/models"
)

const (
	maxChannelsPerConn = 5
	defaultTarpitDelay = 300 * time.Millisecond
)

// ServerOptions configures listening behavior, security limits, adaptive anti-spam, and backend reporting
type ServerOptions struct {
	DestPort           int
	APIKey             string
	MaxConnections     int
	MaxConnsPerIP      int
	HandshakeTimeout   time.Duration
	IdleTimeout        time.Duration
	MaxSessionDuration time.Duration
	RejectAuthCount    int
	MaxStaleAttempts   int
	DenyAllDuration    time.Duration
	DenyAllTarpit      time.Duration
	TrackerStatePath   string
}

type trackedAttempt struct {
	user  string
	pass  string
	isNew bool
}

// SSHServer manages the TCP socket and handles SSH connections from attackers
type SSHServer struct {
	hostKey            ssh.Signer
	listenAddr         string
	backendURL         string
	apiKey             string
	destPort           int
	handshakeTimeout   time.Duration
	idleTimeout        time.Duration
	maxSessionDuration time.Duration
	denyAllTarpit      time.Duration
	connSem            chan struct{}
	httpClient         *http.Client
	tracker            *IPTracker
}

// NewSSHServer initializes SSHServer with a host key, connection limits, timeouts, and IPTracker
func NewSSHServer(listenAddr, hostKeyPath, backendURL string, opts ServerOptions) (*SSHServer, error) {
	keyBytes, err := os.ReadFile(hostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read SSH host key at %s: %w", hostKeyPath, err)
	}

	privateKey, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse host key: %w", err)
	}

	if opts.DestPort <= 0 {
		opts.DestPort = 2222
	}
	if opts.MaxConnections <= 0 {
		opts.MaxConnections = 50
	}
	if opts.MaxConnsPerIP <= 0 {
		opts.MaxConnsPerIP = 3
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Second
	}
	if opts.MaxSessionDuration <= 0 {
		opts.MaxSessionDuration = 2 * time.Minute
	}
	if opts.DenyAllDuration <= 0 {
		opts.DenyAllDuration = 24 * time.Hour
	}

	tarpit := defaultTarpitDelay
	if opts.DenyAllTarpit > 0 {
		tarpit = opts.DenyAllTarpit
	} else if opts.DenyAllTarpit < 0 {
		tarpit = 0
	}

	tracker := NewIPTracker(
		opts.RejectAuthCount,
		opts.MaxStaleAttempts,
		opts.MaxConnsPerIP,
		opts.DenyAllDuration,
		opts.TrackerStatePath,
	)

	return &SSHServer{
		hostKey:            privateKey,
		listenAddr:         listenAddr,
		backendURL:         backendURL,
		apiKey:             opts.APIKey,
		destPort:           opts.DestPort,
		handshakeTimeout:   opts.HandshakeTimeout,
		idleTimeout:        opts.IdleTimeout,
		maxSessionDuration: opts.MaxSessionDuration,
		denyAllTarpit:      tarpit,
		connSem:            make(chan struct{}, opts.MaxConnections),
		httpClient:         &http.Client{Timeout: 5 * time.Second},
		tracker:            tracker,
	}, nil
}

// buildConnConfig builds an isolated per-connection SSH server config without sharing mutable state
func (s *SSHServer) buildConnConfig(
	onAuth func(user, pass, clientVer string) bool,
	onPreAuth func(user, clientVer string),
) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
		MaxAuthTries:  12,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			passStr := string(pass)
			if !onAuth(c.User(), passStr, string(c.ClientVersion())) {
				return nil, errors.New("permission denied")
			}
			log.Printf("[SSH] Accepted login from %s (user: %q, pass: %q)", c.RemoteAddr(), c.User(), passStr)
			return &ssh.Permissions{
				Extensions: map[string]string{
					"password": passStr,
				},
			}, nil
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			passStr := ""
			if len(answers) > 0 {
				passStr = answers[0]
			}
			if !onAuth(c.User(), passStr, string(c.ClientVersion())) {
				return nil, errors.New("permission denied")
			}
			log.Printf("[SSH] Accepted keyboard-interactive login from %s (user: %q, pass: %q)", c.RemoteAddr(), c.User(), passStr)
			return &ssh.Permissions{
				Extensions: map[string]string{
					"password": passStr,
				},
			}, nil
		},
		AuthLogCallback: func(c ssh.ConnMetadata, method string, err error) {
			if onPreAuth != nil {
				onPreAuth(c.User(), string(c.ClientVersion()))
			}
		},
	}
	cfg.AddHostKey(s.hostKey)
	return cfg
}

// Start opens a TCP listener on listenAddr and serves incoming SSH connections
func (s *SSHServer) Start(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.listenAddr, err)
	}
	return s.Serve(ctx, listener)
}

// Serve accepts incoming connections on listener with concurrency bounds until ctx is canceled
func (s *SSHServer) Serve(ctx context.Context, listener net.Listener) error {
	defer listener.Close()
	defer func() {
		if err := s.tracker.Save(); err != nil {
			log.Printf("[SSH] Warning: failed to save IP tracker state on shutdown: %v", err)
		}
	}()

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	log.Printf("[SSH] SSH honeypot listening on %s", listener.Addr())
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				log.Printf("[SSH] Failed to accept connection: %v", err)
				continue
			}
		}

		select {
		case s.connSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-s.connSem }()
				s.handleConnection(c)
			}(conn)
		default:
			log.Printf("[SSH] Connection limit (%d) reached, rejecting %s", cap(s.connSem), conn.RemoteAddr())
			_ = conn.Close()
		}
	}
}

// handleConnection authenticates the SSH session, enforces per-IP limits/adaptive anti-spam, and dispatches channels
func (s *SSHServer) handleConnection(netConn net.Conn) {
	defer netConn.Close()
	startTime := time.Now()

	host, portStr, err := net.SplitHostPort(netConn.RemoteAddr().String())
	port := 0
	if err == nil {
		port, _ = strconv.Atoi(portStr)
	} else {
		host = netConn.RemoteAddr().String()
	}

	if !s.tracker.AcquireIPSlot(host) {
		log.Printf("[SSH] Per-IP connection limit reached for %s, dropping", host)
		return
	}
	defer s.tracker.ReleaseIPSlot(host)

	_ = netConn.SetDeadline(startTime.Add(s.handshakeTimeout))

	var preMu sync.Mutex
	var preAuthUser, preAuthClientVer string
	var attempts []trackedAttempt
	var rejectedInConn int
	var hadNewCred bool

	connCfg := s.buildConnConfig(
		func(user, pass, clientVer string) bool {
			allow, isNewCred, inDenyAll := s.tracker.EvaluateAuth(host, user, pass, time.Now().UTC())
			preMu.Lock()
			preAuthUser = user
			if clientVer != "" {
				preAuthClientVer = clientVer
			}
			attempts = append(attempts, trackedAttempt{user: user, pass: pass, isNew: isNewCred})
			if isNewCred {
				hadNewCred = true
			}
			if !allow {
				rejectedInConn++
			}
			preMu.Unlock()

			if !allow && inDenyAll && s.denyAllTarpit > 0 {
				time.Sleep(s.denyAllTarpit)
			}
			return allow
		},
		func(user, clientVer string) {
			preMu.Lock()
			if user != "" {
				preAuthUser = user
			}
			if clientVer != "" {
				preAuthClientVer = clientVer
			}
			preMu.Unlock()
		},
	)

	conn, chans, reqs, err := ssh.NewServerConn(netConn, connCfg)
	if err != nil {
		preMu.Lock()
		user := preAuthUser
		clientVer := preAuthClientVer
		localAttempts := append([]trackedAttempt(nil), attempts...)
		rejCount := rejectedInConn
		newCred := hadNewCred
		preMu.Unlock()

		if len(localAttempts) > 0 || user != "" || clientVer != "" {
			now := time.Now().UTC()
			shouldLog, label, denyUntil := s.tracker.RecordOutcome(host, nil, false, newCred, now)

			reporter := NewSessionHandler(s.backendURL, s.apiKey, s.destPort, host, port, user, "", clientVer, s.httpClient, startTime, nil)

			if len(localAttempts) > 0 || rejCount > 0 {
				credList := make([]models.CredAttempt, 0, len(localAttempts))
				for _, att := range localAttempts {
					credList = append(credList, models.CredAttempt{
						Username: att.user,
						Password: att.pass,
						Accepted: false,
					})
				}
				if actErr := reporter.sendIPActivity(models.IPActivity{
					SourceIP:      host,
					Timestamp:     now,
					RejectedAuths: rejCount,
					BehaviorLabel: label,
					DenyAllUntil:  denyUntil,
					Credentials:   credList,
				}); actErr != nil {
					log.Printf("[SSH] Failed to send IP activity for %s: %v", host, actErr)
				}
			}

			if shouldLog {
				loggedAnyNew := false
				for _, att := range localAttempts {
					if !att.isNew {
						continue
					}
					loggedAnyNew = true
					evHandler := NewSessionHandler(s.backendURL, s.apiKey, s.destPort, host, port, att.user, att.pass, clientVer, s.httpClient, startTime, nil)
					evHandler.logSessionEvent("")
				}
				if !loggedAnyNew && len(localAttempts) == 0 {
					reporter.logSessionEvent("")
				}
			}
		} else {
			log.Printf("[SSH] Closed pre-handshake connection from %s: %v", netConn.RemoteAddr(), err)
		}
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)

	maxDeadline := startTime.Add(s.maxSessionDuration)
	extendDeadline := func() {
		next := time.Now().Add(s.idleTimeout)
		if next.After(maxDeadline) {
			next = maxDeadline
		}
		_ = netConn.SetReadDeadline(next)
	}
	extendDeadline()
	_ = netConn.SetWriteDeadline(maxDeadline)

	password := ""
	if conn.Permissions != nil && conn.Permissions.Extensions != nil {
		password = conn.Permissions.Extensions["password"]
	}

	var cmdMu sync.Mutex
	var collectedCmds []string

	handler := NewSessionHandler(
		s.backendURL, s.apiKey, s.destPort,
		host, port, conn.User(), password, string(conn.ClientVersion()),
		s.httpClient, startTime, extendDeadline,
	)
	handler.onCommands = func(cmds string) {
		if strings.TrimSpace(cmds) == "" {
			return
		}
		cmdMu.Lock()
		collectedCmds = append(collectedCmds, cmds)
		cmdMu.Unlock()
	}

	var wg sync.WaitGroup
	sessionCount := 0

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		if sessionCount >= maxChannelsPerConn {
			_ = newChannel.Reject(ssh.ResourceShortage, "too many open sessions")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Printf("[SSH] Failed to accept channel: %v", err)
			continue
		}
		sessionCount++
		wg.Add(1)
		go func(ch ssh.Channel, reqCh <-chan *ssh.Request) {
			defer wg.Done()
			handler.HandleSession(ch, reqCh)
		}(channel, requests)
	}

	wg.Wait()

	now := time.Now().UTC()
	preMu.Lock()
	localAttempts := append([]trackedAttempt(nil), attempts...)
	rejCount := rejectedInConn
	newCred := hadNewCred
	clientVer := preAuthClientVer
	preMu.Unlock()

	cmdMu.Lock()
	joinedCmds := strings.Join(collectedCmds, "\n")
	cmdList := append([]string(nil), collectedCmds...)
	cmdMu.Unlock()

	shouldLog, label, denyUntil := s.tracker.RecordOutcome(host, cmdList, true, newCred, now)

	credList := make([]models.CredAttempt, 0, len(localAttempts))
	for idx, att := range localAttempts {
		// Last attempt in an accepted connection is the one that succeeded
		acceptedAtt := idx == len(localAttempts)-1
		credList = append(credList, models.CredAttempt{
			Username: att.user,
			Password: att.pass,
			Accepted: acceptedAtt,
		})
	}
	if len(credList) == 0 && conn.User() != "" {
		credList = append(credList, models.CredAttempt{
			Username: conn.User(),
			Password: password,
			Accepted: true,
		})
	}

	if actErr := handler.sendIPActivity(models.IPActivity{
		SourceIP:      host,
		Timestamp:     now,
		RejectedAuths: rejCount,
		Commands:      cmdList,
		BehaviorLabel: label,
		DenyAllUntil:  denyUntil,
		Credentials:   credList,
	}); actErr != nil {
		log.Printf("[SSH] Failed to send IP activity for %s: %v", host, actErr)
	}

	if shouldLog {
		// Log any prior rejected new credentials inside this same connection, plus the accepted session
		for idx, att := range localAttempts {
			if idx < len(localAttempts)-1 && att.isNew {
				rejHandler := NewSessionHandler(s.backendURL, s.apiKey, s.destPort, host, port, att.user, att.pass, clientVer, s.httpClient, startTime, nil)
				rejHandler.logSessionEvent("")
			}
		}
		handler.logSessionEvent(joinedCmds)
	}
}
