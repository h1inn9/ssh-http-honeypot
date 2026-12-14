// File: internal/analysis/patterns.go
package analysis

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const maxIOCValueBytes = 500

var (
	sqliRegex = regexp.MustCompile(
		`('|"|` + "`" + `)\s*(or|and)\s+[\w'"()]+(\s*=\s*[\w'"()]+|\s+like\s+)` +
			`|\b(or|and)\s+1\s*=\s*1\b` +
			`|'\s*(--|#|;)` +
			`|\bunion\s+(all\s+)?select\b` +
			`|\bselect\b.{1,60}\bfrom\b` +
			`|\b(drop|truncate|alter)\s+(table|database)\b` +
			`|\b(insert\s+into|delete\s+from|update\s+\w+\s+set)\b` +
			`|\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(` +
			`|\binformation_schema\b`,
	)

	xssRegex = regexp.MustCompile(
		`<\s*script\b` +
			`|javascript\s*:` +
			`|\bon(error|load|mouseover|focus|click|input)\s*=` +
			`|<\s*(img|svg|iframe|body)\b[^>]*\bon\w+\s*=` +
			`|document\.(cookie|domain|location)`,
	)

	cmdInjRegex = regexp.MustCompile(
		`(?:;|&&|\|\||\||\$\(|\x60)\s*(?:ls|cat|rm|wget|curl|id|whoami|uname|pwd|sh|bash|nc|python3?|perl|php|chmod|env|ps|ifconfig|ip|echo|sleep)\b`,
	)

	sshSystemDiscoveryRegex = regexp.MustCompile(
		`(?i)\b(uname|whoami|id|hostname|uptime|nproc|ifconfig|ps)\b|/etc/os-release|/etc/issue|/proc/cpuinfo|\bip\s+(a|addr)\b`,
	)

	sshToolTransferRegex = regexp.MustCompile(`(?i)\b(wget|curl|tftp|scp|fetch)\b`)
)

// truncateUTF8 truncates s to at most maxBytes bytes without splitting a multi-byte UTF-8 rune
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// normalizeInput URL-decodes input up to 2 passes and lowercases it for consistent matching
func normalizeInput(s string) string {
	cur := s
	for i := 0; i < 2; i++ {
		decoded, err := url.QueryUnescape(cur)
		if err != nil {
			decoded, err = url.PathUnescape(cur)
			if err != nil {
				break
			}
		}
		if decoded == cur {
			break
		}
		cur = decoded
	}
	return strings.ToLower(cur)
}

// containsAny checks whether s contains any pattern (case-insensitive)
func containsAny(s string, patterns []string) bool {
	lower := strings.ToLower(s)
	for _, p := range patterns {
		if strings.Contains(lower, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

// isSQLi detects genuine SQL injection syntax after URL normalization
func isSQLi(raw string) bool {
	if raw == "" {
		return false
	}
	return sqliRegex.MatchString(normalizeInput(raw))
}

// isXSS detects Cross-Site Scripting payloads after URL normalization
func isXSS(raw string) bool {
	if raw == "" {
		return false
	}
	return xssRegex.MatchString(normalizeInput(raw))
}

// isPathTraversal detects directory traversal and sensitive local file probes
func isPathTraversal(raw string) bool {
	if raw == "" {
		return false
	}
	norm := normalizeInput(raw)
	patterns := []string{"../", "..\\", "/etc/passwd", "/etc/shadow", "/proc/self/environ", "win.ini"}
	for _, p := range patterns {
		if strings.Contains(norm, p) {
			return true
		}
	}
	return false
}

// isCmdInjection detects Unix shell command injection operators and common commands
func isCmdInjection(raw string) bool {
	if raw == "" {
		return false
	}
	return cmdInjRegex.MatchString(normalizeInput(raw))
}

// isMaliciousPayload returns true if raw matches any covered HTTP payload attack class
func isMaliciousPayload(raw string) bool {
	return isSQLi(raw) || isXSS(raw) || isPathTraversal(raw) || isCmdInjection(raw)
}

// isScannerUA checks whether a User-Agent belongs to known vulnerability/port scanners
func isScannerUA(ua string) bool {
	if ua == "" {
		return false
	}
	scanners := []string{
		"sqlmap", "nikto", "nmap", "dirbuster", "gobuster",
		"masscan", "wpscan", "ffuf", "nuclei", "hydra",
		"zgrab", "acunetix", "nessus", "burp",
	}
	return containsAny(ua, scanners)
}

// isScanPath checks whether an HTTP path probes common admin panels or leaked config files
func isScanPath(path string) bool {
	if path == "" {
		return false
	}
	norm := normalizeInput(path)
	scanPaths := []string{
		"/admin", "/manager", "/phpmyadmin", "/.env", "/wp-admin",
		"/config.php", "/wp-config", "/.git", "/xmlrpc.php", "/actuator", "/cgi-bin",
	}
	for _, p := range scanPaths {
		if strings.Contains(norm, p) {
			return true
		}
	}
	return false
}

// isSSHAccountDiscovery checks SSH commands for local account/credential file discovery
func isSSHAccountDiscovery(cmds string) bool {
	if cmds == "" {
		return false
	}
	return containsAny(cmds, []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/home/"})
}

// isSSHSystemDiscovery checks SSH commands for OS/host enumeration using word boundaries
func isSSHSystemDiscovery(cmds string) bool {
	if cmds == "" {
		return false
	}
	return sshSystemDiscoveryRegex.MatchString(cmds)
}

// isSSHToolTransfer checks SSH commands for remote payload/tool download utilities
func isSSHToolTransfer(cmds string) bool {
	if cmds == "" {
		return false
	}
	return sshToolTransferRegex.MatchString(cmds)
}
