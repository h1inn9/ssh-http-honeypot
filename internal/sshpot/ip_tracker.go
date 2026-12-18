// File: internal/sshpot/ip_tracker.go
package sshpot

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxTrackedIPs     = 10000
	maxSeenCredsPerIP = 500
	maxSeenCmdsPerIP  = 200
)

// IPState stores persistent per-IP authentication and behavioral history
type IPState struct {
	FirstSeen      time.Time           `json:"first_seen"`
	LastSeen       time.Time           `json:"last_seen"`
	TotalConns     int                 `json:"total_conns"`
	RejectedAuths  int                 `json:"rejected_auths"`
	AcceptedLogins int                 `json:"accepted_logins"`
	StaleStrikes   int                 `json:"stale_strikes"`
	DenyAllUntil   time.Time           `json:"deny_all_until,omitempty"`
	BehaviorTag    string              `json:"behavior_tag,omitempty"`
	SeenCreds      map[string]struct{} `json:"seen_creds,omitempty"`
	SeenCommands   map[string]struct{} `json:"seen_commands,omitempty"`
}

// IPTracker enforces per-IP concurrency limits, initial password rejection challenges,
// 5-strike stale detection, and 24h deny-all wordlist harvesting
type IPTracker struct {
	mu               sync.Mutex
	states           map[string]*IPState
	activeConns      map[string]int
	rejectAuthCount  int
	maxStaleAttempts int
	denyAllDuration  time.Duration
	maxConnsPerIP    int
	stateFilePath    string
	lastSave         time.Time
}

// NewIPTracker creates an IPTracker and loads persisted state from stateFilePath if present
func NewIPTracker(rejectAuthCount, maxStaleAttempts, maxConnsPerIP int, denyAllDuration time.Duration, stateFilePath string) *IPTracker {
	if maxConnsPerIP <= 0 {
		maxConnsPerIP = 3
	}
	if denyAllDuration <= 0 {
		denyAllDuration = 24 * time.Hour
	}

	tr := &IPTracker{
		states:           make(map[string]*IPState),
		activeConns:      make(map[string]int),
		rejectAuthCount:  rejectAuthCount,
		maxStaleAttempts: maxStaleAttempts,
		denyAllDuration:  denyAllDuration,
		maxConnsPerIP:    maxConnsPerIP,
		stateFilePath:    stateFilePath,
	}
	tr.load()
	return tr
}

func (t *IPTracker) load() {
	if t.stateFilePath == "" {
		return
	}
	raw, err := os.ReadFile(t.stateFilePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("[SSH] Warning: failed to read IP tracker state %s: %v", t.stateFilePath, err)
		}
		return
	}

	var loaded map[string]*IPState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		log.Printf("[SSH] Warning: failed to parse IP tracker state %s: %v", t.stateFilePath, err)
		return
	}
	for ip, st := range loaded {
		if st == nil {
			continue
		}
		if st.SeenCreds == nil {
			st.SeenCreds = make(map[string]struct{})
		}
		if st.SeenCommands == nil {
			st.SeenCommands = make(map[string]struct{})
		}
		t.states[ip] = st
	}
	log.Printf("[SSH] Loaded %d tracked IP profiles from %s", len(t.states), t.stateFilePath)
}

// Save atomically persists the current IP tracker state to disk
func (t *IPTracker) Save() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.saveLocked()
}

func (t *IPTracker) saveLocked() error {
	if t.stateFilePath == "" {
		return nil
	}
	dir := filepath.Dir(t.stateFilePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(t.states)
	if err != nil {
		return err
	}
	tmpPath := t.stateFilePath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, t.stateFilePath); err != nil {
		return err
	}
	t.lastSave = time.Now().UTC()
	return nil
}

// AcquireIPSlot reserves a concurrent connection slot for ip, returning false if ip exceeds maxConnsPerIP
func (t *IPTracker) AcquireIPSlot(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.activeConns[ip] >= t.maxConnsPerIP {
		return false
	}
	t.activeConns[ip]++
	return true
}

// ReleaseIPSlot frees a concurrent connection slot for ip
func (t *IPTracker) ReleaseIPSlot(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur := t.activeConns[ip]; cur <= 1 {
		delete(t.activeConns, ip)
	} else {
		t.activeConns[ip] = cur - 1
	}
}

func (t *IPTracker) getOrCreateStateLocked(ip string, now time.Time) *IPState {
	if st, ok := t.states[ip]; ok {
		if st.SeenCreds == nil {
			st.SeenCreds = make(map[string]struct{})
		}
		if st.SeenCommands == nil {
			st.SeenCommands = make(map[string]struct{})
		}
		if now.After(st.LastSeen) {
			st.LastSeen = now
		}
		return st
	}

	if len(t.states) >= maxTrackedIPs {
		var oldestIP string
		var oldestTime time.Time
		for candIP, candSt := range t.states {
			if oldestIP == "" || candSt.LastSeen.Before(oldestTime) {
				oldestIP = candIP
				oldestTime = candSt.LastSeen
			}
		}
		if oldestIP != "" {
			delete(t.states, oldestIP)
		}
	}

	st := &IPState{
		FirstSeen:    now,
		LastSeen:     now,
		SeenCreds:    make(map[string]struct{}),
		SeenCommands: make(map[string]struct{}),
	}
	t.states[ip] = st
	return st
}

// IsInDenyAll reports whether ip is currently inside its 24h deny-all wordlist-harvesting window
func (t *IPTracker) IsInDenyAll(ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[ip]
	if !ok {
		return false
	}
	return now.Before(st.DenyAllUntil)
}

// EvaluateAuth checks whether a password attempt should be rejected or accepted,
// and whether (user, pass) is brand-new for this IP
func (t *IPTracker) EvaluateAuth(ip, user, pass string, now time.Time) (allow bool, isNewCred bool, inDenyAll bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.getOrCreateStateLocked(ip, now)

	// If a previous deny-all window has expired, reset challenge counters so the IP can be re-evaluated
	if !st.DenyAllUntil.IsZero() && !now.Before(st.DenyAllUntil) {
		st.DenyAllUntil = time.Time{}
		st.StaleStrikes = 0
		st.RejectedAuths = 0
	}

	credKey := user + "\x00" + pass
	if _, exists := st.SeenCreds[credKey]; !exists {
		isNewCred = true
		if len(st.SeenCreds) < maxSeenCredsPerIP {
			st.SeenCreds[credKey] = struct{}{}
		}
	}

	if now.Before(st.DenyAllUntil) {
		st.RejectedAuths++
		return false, isNewCred, true
	}

	if t.rejectAuthCount > 0 && st.RejectedAuths < t.rejectAuthCount {
		st.RejectedAuths++
		return false, isNewCred, false
	}

	st.AcceptedLogins++
	return true, isNewCred, false
}

func classifyBehaviorLocked(st *IPState, now time.Time) string {
	for cmd := range st.SeenCommands {
		lower := strings.ToLower(cmd)
		if strings.Contains(lower, "wget") || strings.Contains(lower, "curl") ||
			strings.Contains(lower, "tftp") || strings.Contains(lower, "scp") || strings.Contains(lower, "fetch") {
			return "malware_dropper"
		}
	}
	for cmd := range st.SeenCommands {
		lower := strings.ToLower(cmd)
		if strings.Contains(lower, "uname") || strings.Contains(lower, "whoami") ||
			strings.Contains(lower, "id") || strings.Contains(lower, "/etc/passwd") ||
			strings.Contains(lower, "hostname") || strings.Contains(lower, "ps") || strings.Contains(lower, "ifconfig") {
			return "recon_bot"
		}
	}
	if now.Before(st.DenyAllUntil) {
		return "deny_all_harvester"
	}
	if st.RejectedAuths > 0 || len(st.SeenCreds) > 0 {
		return "brute_forcer"
	}
	return "scanner"
}

// RecordOutcome records session commands, manages the 5-strike stale counter, and decides
// whether this connection should emit a full Event into the events table
func (t *IPTracker) RecordOutcome(ip string, cmds []string, accepted bool, hadNewCred bool, now time.Time) (shouldLogEvent bool, behaviorLabel string, denyAllUntil *time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()

	st := t.getOrCreateStateLocked(ip, now)
	st.TotalConns++

	hasNewCmd := false
	for _, raw := range cmds {
		for _, line := range strings.Split(raw, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			if _, exists := st.SeenCommands[trimmed]; !exists {
				hasNewCmd = true
				if len(st.SeenCommands) < maxSeenCmdsPerIP {
					st.SeenCommands[trimmed] = struct{}{}
				}
			}
		}
	}

	switch {
	case now.Before(st.DenyAllUntil):
		// Already in 24h deny-all wordlist harvesting mode: never flood events table
		shouldLogEvent = false
		du := st.DenyAllUntil
		denyAllUntil = &du
	case hasNewCmd:
		// Attacker showed new post-exploitation behavior -> reset 5-strike counter
		st.StaleStrikes = 0
		shouldLogEvent = true
	case !accepted && hadNewCred:
		// Phase 1 (first 10 rejections) capturing a brand-new credential -> log without penalizing strikes
		shouldLogEvent = true
	default:
		// No new commands (empty login, repeated old commands, or repeated old password)
		if t.maxStaleAttempts > 0 {
			st.StaleStrikes++
			shouldLogEvent = accepted && hadNewCred
			if st.StaleStrikes >= t.maxStaleAttempts {
				st.DenyAllUntil = now.Add(t.denyAllDuration)
				du := st.DenyAllUntil
				denyAllUntil = &du
			}
		} else {
			shouldLogEvent = accepted
		}
	}

	st.BehaviorTag = classifyBehaviorLocked(st, now)

	if t.stateFilePath != "" && now.Sub(t.lastSave) >= 10*time.Second {
		if err := t.saveLocked(); err != nil {
			log.Printf("[SSH] Warning: failed to persist IP tracker state: %v", err)
		}
	}

	return shouldLogEvent, st.BehaviorTag, denyAllUntil
}
