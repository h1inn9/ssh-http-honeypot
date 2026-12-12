// File: internal/sshpot/fakeshell.go
package sshpot

import (
	"bufio"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// FakeShell mô phỏng môi trường bash tương tác và ghi nhận các lệnh được gõ
type FakeShell struct {
	commands []string
}

// NewFakeShell khởi tạo phiên bản shell giả lập mới
func NewFakeShell() *FakeShell {
	return &FakeShell{
		commands: make([]string, 0),
	}
}

// executeCommand xử lý lệnh hardcoded và trả về kết quả giả định cùng cờ báo thoát
func (s *FakeShell) executeCommand(rawCmd string) (string, bool) {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" {
		return "", false
	}
	s.commands = append(s.commands, cmd)

	switch {
	case cmd == "exit":
		return "logout\r\n", true
	case cmd == "whoami":
		return "root\r\n", false
	case cmd == "id":
		return "uid=0(root) gid=0(root) groups=0(root)\r\n", false
	case strings.HasPrefix(cmd, "uname"):
		return "Linux honeypot 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n", false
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
	case cmd == "hostname":
		return "honeypot\r\n", false
	default:
		return fmt.Sprintf("bash: %s: command not found\r\n", cmd), false
	}
}

// Run lắng nghe tương tác ký tự từ channel SSH, gửi prompt và phản hồi lệnh
func (s *FakeShell) Run(channel ssh.Channel) {
	_, _ = channel.Write([]byte("Welcome to Ubuntu 22.04.3 LTS\r\n\r\nroot@honeypot:~# "))
	reader := bufio.NewReader(channel)
	var line []rune
	var lastWasCR bool

	for {
		r, _, err := reader.ReadRune()
		if err != nil {
			break
		}
		if r == utf8.RuneError {
			continue
		}

		if r == '\n' && lastWasCR {
			// Nếu client gửi CRLF (\r\n), bỏ qua ký tự \n ngay sau \r để tránh kích hoạt Enter 2 lần
			lastWasCR = false
			continue
		}
		lastWasCR = (r == '\r')

		if r == '\r' || r == '\n' {
			_, _ = channel.Write([]byte("\r\n"))
			output, shouldExit := s.executeCommand(string(line))
			if output != "" {
				_, _ = channel.Write([]byte(output))
			}
			if shouldExit {
				break
			}
			line = nil
			_, _ = channel.Write([]byte("root@honeypot:~# "))
		} else if r == 127 || r == '\b' {
			if len(line) > 0 {
				line = line[:len(line)-1]
				_, _ = channel.Write([]byte("\b \b"))
			}
		} else if r == 3 { // Ctrl+C
			line = nil
			_, _ = channel.Write([]byte("^C\r\nroot@honeypot:~# "))
		} else if r == 4 { // Ctrl+D
			if len(line) == 0 {
				break
			}
		} else if r >= 32 {
			line = append(line, r)
			_, _ = channel.Write([]byte(string(r)))
		}
	}
}

// AddCommand bổ sung một lệnh vào danh sách (dùng cho lệnh exec trực tiếp)
func (s *FakeShell) AddCommand(cmd string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed != "" {
		s.commands = append(s.commands, trimmed)
	}
}

// GetCommands trả về danh sách các lệnh được nối với nhau bằng ký tự xuống dòng
func (s *FakeShell) GetCommands() string {
	return strings.Join(s.commands, "\n")
}
