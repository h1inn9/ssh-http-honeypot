// File: internal/pipeline/pipeline_test.go
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"honeypot-network/internal/analysis"
	"honeypot-network/internal/models"
)

func TestNormalizerNormalize(t *testing.T) {
	n := NewNormalizer()

	t.Run("valid SSH event assigns defaults", func(t *testing.T) {
		raw := json.RawMessage(`{"type":"ssh","source_ip":"192.0.2.1","source_port":5555,"dest_port":2222,"ssh_user":"root","ssh_password":"123"}`)
		ev, err := n.Normalize(raw)
		if err != nil {
			t.Fatalf("Normalize() error: %v", err)
		}
		if ev.ID == "" {
			t.Error("expected generated UUID")
		}
		if ev.Timestamp.IsZero() {
			t.Error("expected non-zero UTC timestamp")
		}
		if ev.Protocol != "tcp" {
			t.Errorf("Protocol = %q, want tcp", ev.Protocol)
		}
	})

	t.Run("invalid JSON returns error", func(t *testing.T) {
		if _, err := n.Normalize(json.RawMessage(`{invalid`)); err == nil {
			t.Fatal("expected error for malformed JSON")
		}
	})

	t.Run("unsupported event type returns error", func(t *testing.T) {
		if _, err := n.Normalize(json.RawMessage(`{"type":"ftp"}`)); err == nil {
			t.Fatal("expected error for unsupported event type")
		}
	})

	t.Run("strips NUL bytes, invalid UTF-8, truncates and clamps bounds", func(t *testing.T) {
		longUser := strings.Repeat("é", 200) // 400 bytes
		badUTF8 := string([]byte{'a', 0xff, 'b', 0x00, 'c'})
		payload := map[string]any{
			"type":        "ssh",
			"source_ip":   "198.51.100.1",
			"ssh_user":    longUser,
			"ssh_commands": badUTF8,
			"duration_ms": -50,
			"http_status": 1500,
		}
		raw, _ := json.Marshal(payload)
		ev, err := n.Normalize(raw)
		if err != nil {
			t.Fatalf("Normalize() error: %v", err)
		}
		if strings.ContainsRune(ev.SSHCommands, '\x00') {
			t.Error("expected NUL bytes to be stripped")
		}
		if !utf8.ValidString(ev.SSHCommands) || !utf8.ValidString(ev.SSHUser) {
			t.Error("expected valid UTF-8 strings")
		}
		if len(ev.SSHUser) > 255 {
			t.Errorf("SSHUser length %d exceeds 255", len(ev.SSHUser))
		}
		if ev.DurationMs != 0 {
			t.Errorf("DurationMs = %d, want 0", ev.DurationMs)
		}
		if ev.HTTPStatus != 0 {
			t.Errorf("HTTPStatus = %d, want 0", ev.HTTPStatus)
		}
	})
}

func TestIngesterFlowAndConcurrency(t *testing.T) {
	ing := NewIngester(2, NewNormalizer())

	validRaw := json.RawMessage(`{"type":"http","source_ip":"198.51.100.2","http_method":"GET","http_path":"/"}`)
	if _, err := ing.Ingest(validRaw); err != nil {
		t.Fatalf("1st Ingest failed: %v", err)
	}
	if _, err := ing.Ingest(validRaw); err != nil {
		t.Fatalf("2nd Ingest failed: %v", err)
	}
	if _, err := ing.Ingest(validRaw); !errors.Is(err, ErrPipelineFull) {
		t.Fatalf("3rd Ingest err = %v, want ErrPipelineFull", err)
	}

	// Drain 2 events
	<-ing.Events()
	<-ing.Events()

	// Concurrent Ingest + idempotent Close under -race
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 25; k++ {
				_, _ = ing.Ingest(validRaw)
			}
		}()
	}

	time.Sleep(2 * time.Millisecond)
	ing.Close()
	ing.Close() // idempotent check
	wg.Wait()

	if _, err := ing.Ingest(validRaw); !errors.Is(err, ErrPipelineClosed) {
		t.Fatalf("Ingest after Close err = %v, want ErrPipelineClosed", err)
	}
}

func TestBuildEventQuery(t *testing.T) {
	from := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	q, args := buildEventQuery(EventFilter{
		Type:        "ssh",
		SourceIP:    "203.0.113.5",
		ExcludeIPs:  []string{"77.239.124.209", "93.123.109.183"},
		HasCommands: true,
		FromTime:    from,
		ToTime:      to,
		Limit:       5000, // exceeds 1000 -> clamped to 100
	})

	for _, wantCol := range []string{"duration_ms", "http_status", "type = $1", "source_ip = $2", "source_ip <> ALL($3::text[])", "COALESCE(ssh_commands, '') <> ''", "timestamp >= $4", "timestamp <= $5", "LIMIT $6"} {
		if !strings.Contains(q, wantCol) {
			t.Errorf("query missing %q:\n%s", wantCol, q)
		}
	}
	if len(args) != 6 {
		t.Fatalf("expected 6 args, got %d", len(args))
	}
	if limit, ok := args[5].(int); !ok || limit != 100 {
		t.Errorf("clamped limit arg = %v, want 100", args[5])
	}
}

func TestStorageIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New failed: %v", err)
	}
	defer pool.Close()

	storage := NewStorage(pool)
	if err := storage.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema failed: %v", err)
	}
	storage.SetIOCExtractor(analysis.NewIOCExtractor())
	storage.SetMITREMapper(analysis.NewMITREMapper())

	ev := models.Event{
		ID:         "test-int-" + time.Now().Format("150405.000000"),
		Type:       models.EventTypeSSH,
		Timestamp:  time.Now().UTC(),
		SourceIP:   "203.0.113.250",
		SourcePort: 44444,
		DestPort:   2222,
		Protocol:   "tcp",
		SSHUser:    "root",
		SSHPassword: "testpass",
		SSHCommands: "uname -a",
		DurationMs: 123,
	}
	if err := storage.saveEvent(ctx, ev); err != nil {
		t.Fatalf("saveEvent failed: %v", err)
	}
	storage.processIOCs(ctx, ev)
	storage.processAttackMappings(ctx, ev)

	if err := storage.SaveIOC(ctx, models.IOC{
		ID:        "ioc-long-" + time.Now().Format("150405"),
		EventID:   ev.ID,
		Type:      models.IOCTypeUserAgent,
		Value:     strings.Repeat("x", 800),
		FirstSeen: ev.Timestamp,
		LastSeen:  ev.Timestamp,
		Count:     1,
	}); err != nil {
		t.Fatalf("SaveIOC long value failed: %v", err)
	}

	iocs, err := storage.QueryIOCs(ctx, 10)
	if err != nil || len(iocs) == 0 {
		t.Fatalf("QueryIOCs failed: err=%v len=%d", err, len(iocs))
	}
	attacks, err := storage.QueryAttackMappings(ctx, 10)
	if err != nil || len(attacks) == 0 {
		t.Fatalf("QueryAttackMappings failed: err=%v len=%d", err, len(attacks))
	}
}
