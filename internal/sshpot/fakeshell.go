// File: internal/sshpot/fakeshell.go
package sshpot

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	defaultHostname  = "ubuntu-srv-01"
	defaultPrompt    = "root@ubuntu-srv-01:~# "
	maxLineLen       = 1024
	maxCommands      = 200
	maxTotalCmdBytes = 16384
)

// FakeShell simulates an interactive bash environment and records typed commands
type FakeShell struct {
	commands      []string
	totalCmdBytes int
}

// NewFakeShell initializes a new simulated shell instance
func NewFakeShell() *FakeShell {
	return &FakeShell{
		commands: make([]string, 0),
	}
}

// executeCommand handles hardcoded commands and returns simulated output along with an exit flag
func (s *FakeShell) executeCommand(rawCmd string) (string, bool) {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" {
		return "", false
	}
	s.AddCommand(cmd)

	switch {
	case cmd == "exit" || cmd == "logout":
		return "logout\r\n", true
	case cmd == "whoami":
		return "root\r\n", false
	case cmd == "id":
		return "uid=0(root) gid=0(root) groups=0(root)\r\n", false
	case strings.HasPrefix(cmd, "uname"):
		return "Linux " + defaultHostname + " 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n", false
	case cmd == "hostname":
		return defaultHostname + "\r\n", false
	case cmd == "pwd":
		return "/root\r\n", false
	case strings.HasPrefix(cmd, "ls"):
		return "Desktop Documents Downloads\r\n", false
	case cmd == "cat /etc/passwd":
		out := "root:x:0:0:root:/root:/bin/bash\r\n" +
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n" +
			"bin:x:2:2:bin:/bin:/usr/sbin/nologin\r\n" +
			"sys:x:3:3:sys:/dev:/usr/sbin/nologin\r\n" +
			"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\r\n"
		return out, false
	case cmd == "cat /etc/issue":
		return "Ubuntu 22.04.3 LTS \\n \\l\r\n", false
	case cmd == "cat /etc/os-release":
		return "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\r\nNAME=\"Ubuntu\"\r\nVERSION_ID=\"22.04\"\r\n", false
	case cmd == "w" || cmd == "who":
		return "root     pts/0        2026-12-14 08:12 (10.0.2.2)\r\n", false
	case cmd == "uptime":
		return " 08:15:22 up 14 days,  3:21,  1 user,  load average: 0.08, 0.03, 0.01\r\n", false
	case cmd == "nproc":
		return "2\r\n", false
	case cmd == "ps" || strings.HasPrefix(cmd, "ps "):
		return "  PID TTY          TIME CMD\r\n    1 ?        00:00:02 systemd\r\n  412 ?        00:00:00 sshd\r\n  984 pts/0    00:00:00 bash\r\n", false
	case cmd == "ifconfig" || strings.HasPrefix(cmd, "ip "):
		return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n" +
			"        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\r\n" +
			"lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\r\n" +
			"        inet 127.0.0.1  netmask 255.0.0.0\r\n", false
	case cmd == "cd" || strings.HasPrefix(cmd, "cd "):
		return "", false
	case strings.HasPrefix(cmd, "echo "):
		return strings.TrimPrefix(cmd, "echo ") + "\r\n", false
	case strings.HasPrefix(cmd, "wget "):
		return "--2026-12-14 08:15:22--  Resolving host... failed: Temporary failure in name resolution.\r\n", false
	case strings.HasPrefix(cmd, "curl "):
		return "curl: (6) Could not resolve host\r\n", false
	default:
		return fmt.Sprintf("bash: %s: command not found\r\n", cmd), false
	}
}

// Run listens for character input from the SSH channel without an activity callback
func (s *FakeShell) Run(rw io.ReadWriter) {
	s.RunWithActivity(rw, nil)
}

// RunWithActivity listens for character input from rw, extends deadlines via onActivity, and responds to commands
func (s *FakeShell) RunWithActivity(rw io.ReadWriter, onActivity func()) {
	_, _ = rw.Write([]byte("Welcome to Ubuntu 22.04.3 LTS\r\n\r\n" + defaultPrompt))
	reader := bufio.NewReader(rw)
	var line []rune
	var lastWasCR bool

	for {
		r, _, err := reader.ReadRune()
		if err != nil {
			break
		}
		if onActivity != nil {
			onActivity()
		}
		if r == utf8.RuneError {
			continue
		}

		if r == '\n' && lastWasCR {
			// If client sends CRLF (\r\n), skip the \n immediately following \r to avoid triggering Enter twice
			lastWasCR = false
			continue
		}
		lastWasCR = (r == '\r')

		if r == '\r' || r == '\n' {
			_, _ = rw.Write([]byte("\r\n"))
			output, shouldExit := s.executeCommand(string(line))
			if output != "" {
				_, _ = rw.Write([]byte(output))
			}
			if shouldExit {
				break
			}
			line = nil
			_, _ = rw.Write([]byte(defaultPrompt))
		} else if r == 127 || r == '\b' {
			if len(line) > 0 {
				line = line[:len(line)-1]
				_, _ = rw.Write([]byte("\b \b"))
			}
		} else if r == 3 { // Ctrl+C
			line = nil
			_, _ = rw.Write([]byte("^C\r\n" + defaultPrompt))
		} else if r == 4 { // Ctrl+D
			if len(line) == 0 {
				break
			}
		} else if r >= 32 {
			if len(line) < maxLineLen {
				line = append(line, r)
				_, _ = rw.Write([]byte(string(r)))
			}
		}
	}
}

// AddCommand appends a command to the list while enforcing per-session command count and byte caps
func (s *FakeShell) AddCommand(cmd string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || len(s.commands) >= maxCommands {
		return
	}
	remaining := maxTotalCmdBytes - s.totalCmdBytes
	if remaining <= 0 {
		return
	}
	if len(trimmed) > remaining {
		cut := remaining
		for cut > 0 && !utf8.RuneStart(trimmed[cut]) {
			cut--
		}
		trimmed = trimmed[:cut]
		if trimmed == "" {
			return
		}
	}
	s.commands = append(s.commands, trimmed)
	s.totalCmdBytes += len(trimmed)
}

// GetCommands returns the recorded commands joined by newlines
func (s *FakeShell) GetCommands() string {
	return strings.Join(s.commands, "\n")
}
