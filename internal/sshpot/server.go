// File: internal/sshpot/server.go
package sshpot

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const maxChannelsPerConn = 5

// ServerOptions configures listening behavior, security limits, and backend reporting for SSHServer
type ServerOptions struct {
	DestPort           int
	APIKey             string
	MaxConnections     int
	HandshakeTimeout   time.Duration
	IdleTimeout        time.Duration
	MaxSessionDuration time.Duration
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
	connSem            chan struct{}
	httpClient         *http.Client
}

// NewSSHServer initializes SSHServer with a host key, connection limits, and timeouts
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
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = 10 * time.Second
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 30 * time.Second
	}
	if opts.MaxSessionDuration <= 0 {
		opts.MaxSessionDuration = 2 * time.Minute
	}

	return &SSHServer{
		hostKey:            privateKey,
		listenAddr:         listenAddr,
		backendURL:         backendURL,
		apiKey:             opts.APIKey,
		destPort:           opts.DestPort,
		handshakeTimeout:   opts.HandshakeTimeout,
		idleTimeout:        opts.IdleTimeout,
		maxSessionDuration: opts.MaxSessionDuration,
		connSem:            make(chan struct{}, opts.MaxConnections),
		httpClient:         &http.Client{Timeout: 5 * time.Second},
	}, nil
}

// buildConnConfig builds an isolated per-connection SSH server config without sharing mutable state
func (s *SSHServer) buildConnConfig(onPreAuth func(user, clientVer string)) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
		MaxAuthTries:  6,
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			log.Printf("[SSH] Login attempt from %s (user: %q, pass: %q)", c.RemoteAddr(), c.User(), string(pass))
			return &ssh.Permissions{
				Extensions: map[string]string{
					"password": string(pass),
				},
			}, nil
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			pass := ""
			if len(answers) > 0 {
				pass = answers[0]
			}
			log.Printf("[SSH] Keyboard-interactive login attempt from %s (user: %q, pass: %q)", c.RemoteAddr(), c.User(), pass)
			return &ssh.Permissions{
				Extensions: map[string]string{
					"password": pass,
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

// handleConnection authenticates the SSH session, enforces deadlines, and dispatches session channels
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

	_ = netConn.SetDeadline(startTime.Add(s.handshakeTimeout))

	var preMu sync.Mutex
	var preAuthUser, preAuthClientVer string
	connCfg := s.buildConnConfig(func(user, clientVer string) {
		preMu.Lock()
		preAuthUser = user
		preAuthClientVer = clientVer
		preMu.Unlock()
	})

	conn, chans, reqs, err := ssh.NewServerConn(netConn, connCfg)
	if err != nil {
		preMu.Lock()
		user := preAuthUser
		clientVer := preAuthClientVer
		preMu.Unlock()

		if user != "" || clientVer != "" {
			preHandler := NewSessionHandler(s.backendURL, s.apiKey, s.destPort, host, port, user, "", clientVer, s.httpClient, startTime, nil)
			preHandler.logSessionEvent("")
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

	handler := NewSessionHandler(
		s.backendURL, s.apiKey, s.destPort,
		host, port, conn.User(), password, string(conn.ClientVersion()),
		s.httpClient, startTime, extendDeadline,
	)

	var wg sync.WaitGroup
	hasSession := false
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
		hasSession = true
		wg.Add(1)
		go func(ch ssh.Channel, reqCh <-chan *ssh.Request) {
			defer wg.Done()
			handler.HandleSession(ch, reqCh)
		}(channel, requests)
	}

	wg.Wait()
	if !hasSession {
		handler.logSessionEvent("")
	}
}
