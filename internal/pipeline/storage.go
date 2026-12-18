// File: internal/pipeline/storage.go
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"honeypot-network/internal/analysis"
	"honeypot-network/internal/models"
)

// EventFilter contains filter criteria for querying the events list
type EventFilter struct {
	Type        string
	SourceIP    string
	ExcludeIPs  []string
	HasCommands bool
	FromTime    time.Time
	ToTime      time.Time
	Limit       int
}

// Storage manages database read/write operations with PostgreSQL
type Storage struct {
	// PostgreSQL connection pool (connections created in main.go and kept alive for goroutines to share)
	db           *pgxpool.Pool
	iocExtractor *analysis.IOCExtractor
	mitreMapper  *analysis.MITREMapper
}

// NewStorage initializes a Storage instance with a connection pool
func NewStorage(db *pgxpool.Pool) *Storage {
	// db is the PostgreSQL connection pool passed in via db *pgxpool.Pool
	return &Storage{db: db}
}

// EnsureSchema upgrades existing event columns idempotently and enforces IOC uniqueness
func (s *Storage) EnsureSchema(ctx context.Context) error {
	schemaQueries := []string{
		`ALTER TABLE events ADD COLUMN IF NOT EXISTS duration_ms BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE events ADD COLUMN IF NOT EXISTS http_status INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE events ALTER COLUMN ssh_user TYPE TEXT, ALTER COLUMN ssh_password TYPE TEXT, ALTER COLUMN ssh_client_ver TYPE TEXT, ALTER COLUMN http_method TYPE VARCHAR(32)`,
		`CREATE TABLE IF NOT EXISTS ip_profiles (
			source_ip       VARCHAR(45) PRIMARY KEY,
			first_seen      TIMESTAMPTZ NOT NULL,
			last_seen       TIMESTAMPTZ NOT NULL,
			total_events    INTEGER NOT NULL DEFAULT 0,
			ssh_events      INTEGER NOT NULL DEFAULT 0,
			http_events     INTEGER NOT NULL DEFAULT 0,
			rejected_auths  INTEGER NOT NULL DEFAULT 0,
			unique_creds    INTEGER NOT NULL DEFAULT 0,
			commands_seen   TEXT NOT NULL DEFAULT '',
			behavior_label  VARCHAR(50) NOT NULL DEFAULT '',
			deny_all_until  TIMESTAMPTZ
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ip_profiles_last_seen ON ip_profiles (last_seen DESC)`,
		`CREATE TABLE IF NOT EXISTS ip_credentials (
			source_ip     VARCHAR(45) NOT NULL,
			username      VARCHAR(200) NOT NULL,
			password      VARCHAR(200) NOT NULL,
			first_seen    TIMESTAMPTZ NOT NULL,
			last_seen     TIMESTAMPTZ NOT NULL,
			attempt_count INTEGER NOT NULL DEFAULT 1,
			accepted      BOOLEAN NOT NULL DEFAULT FALSE,
			PRIMARY KEY (source_ip, username, password)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ip_creds_ip_count ON ip_credentials (source_ip, attempt_count DESC)`,
	}
	for _, q := range schemaQueries {
		if _, err := s.db.Exec(ctx, q); err != nil {
			return fmt.Errorf("failed to migrate schema: %w", err)
		}
	}
	return s.EnsureIOCUniqueIndex(ctx)
}

// EnsureIOCUniqueIndex merges existing duplicate IOC rows by (type, value) and ensures the unique index exists
func (s *Storage) EnsureIOCUniqueIndex(ctx context.Context) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin transaction for normalizing iocs table: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	mergeQuery := `
		WITH agg AS (
			SELECT
				type,
				value,
				(ARRAY_AGG(id ORDER BY first_seen ASC, id ASC))[1] AS keep_id,
				MIN(first_seen) AS min_first_seen,
				MAX(last_seen) AS max_last_seen,
				SUM(count) AS total_count
			FROM iocs
			GROUP BY type, value
			HAVING COUNT(*) > 1
		)
		UPDATE iocs i
		SET
			first_seen = agg.min_first_seen,
			last_seen  = agg.max_last_seen,
			count      = agg.total_count
		FROM agg
		WHERE i.id = agg.keep_id
	`
	if _, err := tx.Exec(ctx, mergeQuery); err != nil {
		return fmt.Errorf("failed to merge duplicate IOC rows: %w", err)
	}

	deleteDupQuery := `
		DELETE FROM iocs i
		USING (
			SELECT
				type,
				value,
				(ARRAY_AGG(id ORDER BY first_seen ASC, id ASC))[1] AS keep_id
			FROM iocs
			GROUP BY type, value
			HAVING COUNT(*) > 1
		) agg
		WHERE i.type = agg.type AND i.value = agg.value AND i.id <> agg.keep_id
	`
	if _, err := tx.Exec(ctx, deleteDupQuery); err != nil {
		return fmt.Errorf("failed to delete duplicate IOC rows: %w", err)
	}

	indexQuery := `CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs (type, value)`
	if _, err := tx.Exec(ctx, indexQuery); err != nil {
		return fmt.Errorf("failed to create unique index idx_iocs_type_value: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit transaction for normalizing iocs table: %w", err)
	}
	return nil
}

// SetIOCExtractor configures the IOC extractor module for Storage
func (s *Storage) SetIOCExtractor(extractor *analysis.IOCExtractor) {
	s.iocExtractor = extractor
}

// SetMITREMapper configures the MITRE ATT&CK mapper module for Storage
func (s *Storage) SetMITREMapper(mapper *analysis.MITREMapper) {
	s.mitreMapper = mapper
}

// processIOCs extracts and stores the IOCs associated with an event
func (s *Storage) processIOCs(ctx context.Context, event models.Event) {
	// Return early if storage has no IOC extractor configured
	if s.iocExtractor == nil {
		return
	}
	// Handle error from IOC extractor
	iocs, err := s.iocExtractor.Extract(ctx, event)
	if err != nil {
		log.Printf("[STORAGE] Failed to extract IOCs for event ID %s: %v", event.ID, err)
		return
	}
	for _, ioc := range iocs {
		if err := s.SaveIOC(ctx, ioc); err != nil {
			log.Printf("[STORAGE] Failed to save IOC (%s=%s): %v", ioc.Type, ioc.Value, err)
		} else {
			log.Printf("[STORAGE] Saved IOC (type=%s, value=%q)", ioc.Type, ioc.Value)
		}
	}
}

// processAttackMappings maps event behaviors to MITRE ATT&CK techniques and saves them to the database
func (s *Storage) processAttackMappings(ctx context.Context, event models.Event) {
	if s.mitreMapper == nil {
		return
	}
	mappings := s.mitreMapper.Map(event)
	for _, m := range mappings {
		if err := s.SaveAttackMapping(ctx, m); err != nil {
			log.Printf("[STORAGE] Failed to save AttackMapping (%s - %s): %v", m.TechniqueID, m.TechniqueName, err)
		} else {
			log.Printf("[STORAGE] Saved AttackMapping (%s: %s)", m.TechniqueID, m.TechniqueName)
		}
	}
}

// Run listens for events from the channel and drains all buffered items until the channel closes
func (s *Storage) Run(ctx context.Context, events <-chan models.Event) {
	for event := range events {
		if ctx.Err() != nil {
			log.Println("[STORAGE] Stopping storage worker due to context cancellation")
			return
		}
		if err := s.saveEvent(ctx, event); err != nil {
			log.Printf("[STORAGE] Failed to save event ID %s: %v", event.ID, err)
		} else {
			s.processIOCs(ctx, event)
			s.processAttackMappings(ctx, event)
			if err := s.upsertIPProfileFromEvent(ctx, event); err != nil {
				log.Printf("[STORAGE] Failed to update ip_profile for %s: %v", event.SourceIP, err)
			}
		}
	}
	log.Println("[STORAGE] Event channel closed, stopping storage worker")
}

// saveEvent inserts a single event record into the events table
func (s *Storage) saveEvent(ctx context.Context, event models.Event) error {
	query := `
		INSERT INTO events (
			id, type, timestamp, source_ip, source_port, dest_port, protocol,
			ssh_user, ssh_password, ssh_client_ver, ssh_commands, duration_ms,
			http_method, http_path, http_user_agent, http_headers, http_body, http_status
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`
	_, err := s.db.Exec(ctx, query,
		event.ID, event.Type, event.Timestamp, event.SourceIP, event.SourcePort, event.DestPort, event.Protocol,
		event.SSHUser, event.SSHPassword, event.SSHClientVer, event.SSHCommands, event.DurationMs,
		event.HTTPMethod, event.HTTPPath, event.HTTPUserAgent, event.HTTPHeaders, event.HTTPBody, event.HTTPStatus,
	)
	if err != nil {
		return fmt.Errorf("failed to execute INSERT into events: %w", err)
	}
	log.Printf("[STORAGE] Saved event ID %s (type=%s, IP=%s)", event.ID, event.Type, event.SourceIP)
	return nil
}

// SaveIOC inserts or merges a duplicate indicator of compromise in the iocs table by (type, value)
func (s *Storage) SaveIOC(ctx context.Context, ioc models.IOC) error {
	ioc.Value = sanitizeString(ioc.Value, 500)
	if ioc.Value == "" {
		return nil
	}
	query := `
		INSERT INTO iocs (id, event_id, type, value, first_seen, last_seen, count)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (type, value) DO UPDATE SET
			event_id   = EXCLUDED.event_id,
			first_seen = LEAST(iocs.first_seen, EXCLUDED.first_seen),
			last_seen  = GREATEST(iocs.last_seen, EXCLUDED.last_seen),
			count      = iocs.count + EXCLUDED.count
	`
	_, err := s.db.Exec(ctx, query,
		ioc.ID, ioc.EventID, ioc.Type, ioc.Value, ioc.FirstSeen, ioc.LastSeen, ioc.Count,
	)
	if err != nil {
		return fmt.Errorf("failed to execute upsert into iocs: %w", err)
	}
	return nil
}

// SaveAttackMapping saves a MITRE ATT&CK mapping record into the attack_mappings table
func (s *Storage) SaveAttackMapping(ctx context.Context, m models.AttackMapping) error {
	query := `
		INSERT INTO attack_mappings (
			id, event_id, tactic_id, tactic_name, technique_id, technique_name, confidence, detected_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`
	_, err := s.db.Exec(ctx, query,
		m.ID, m.EventID, m.TacticID, m.TacticName, m.TechniqueID, m.TechniqueName, m.Confidence, m.DetectedAt,
	)
	if err != nil {
		return fmt.Errorf("failed to execute INSERT into attack_mappings: %w", err)
	}
	return nil
}

// buildEventQuery dynamically constructs a SELECT query based on the provided filter
func buildEventQuery(filter EventFilter) (string, []any) {
	q := `SELECT id, type, timestamp, source_ip, source_port, dest_port, protocol,
		COALESCE(ssh_user, ''), COALESCE(ssh_password, ''), COALESCE(ssh_client_ver, ''), COALESCE(ssh_commands, ''), COALESCE(duration_ms, 0),
		COALESCE(http_method, ''), COALESCE(http_path, ''), COALESCE(http_user_agent, ''), COALESCE(http_headers, ''), COALESCE(http_body, ''), COALESCE(http_status, 0)
		FROM events WHERE 1=1`
	var args []any
	idx := 1
	if filter.Type != "" {
		q += fmt.Sprintf(" AND type = $%d", idx)
		args = append(args, filter.Type)
		idx++
	}
	if filter.SourceIP != "" {
		q += fmt.Sprintf(" AND source_ip = $%d", idx)
		args = append(args, filter.SourceIP)
		idx++
	}
	if len(filter.ExcludeIPs) > 0 {
		q += fmt.Sprintf(" AND source_ip <> ALL($%d::text[])", idx)
		args = append(args, filter.ExcludeIPs)
		idx++
	}
	if filter.HasCommands {
		q += " AND COALESCE(ssh_commands, '') <> ''"
	}
	if !filter.FromTime.IsZero() {
		q += fmt.Sprintf(" AND timestamp >= $%d", idx)
		args = append(args, filter.FromTime)
		idx++
	}
	if !filter.ToTime.IsZero() {
		q += fmt.Sprintf(" AND timestamp <= $%d", idx)
		args = append(args, filter.ToTime)
		idx++
	}
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q += fmt.Sprintf(" ORDER BY timestamp DESC LIMIT $%d", idx)
	args = append(args, limit)
	return q, args
}

// QueryEvents queries the list of events matching the filter
func (s *Storage) QueryEvents(ctx context.Context, filter EventFilter) ([]models.Event, error) {
	query, args := buildEventQuery(filter)
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query events: %w", err)
	}
	defer rows.Close()

	var events = make([]models.Event, 0)
	for rows.Next() {
		var e models.Event
		err := rows.Scan(
			&e.ID, &e.Type, &e.Timestamp, &e.SourceIP, &e.SourcePort, &e.DestPort, &e.Protocol,
			&e.SSHUser, &e.SSHPassword, &e.SSHClientVer, &e.SSHCommands, &e.DurationMs,
			&e.HTTPMethod, &e.HTTPPath, &e.HTTPUserAgent, &e.HTTPHeaders, &e.HTTPBody, &e.HTTPStatus,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to scan event row: %w", err)
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// QueryIOCs retrieves IOCs ordered by occurrence count descending with a bounded limit
func (s *Storage) QueryIOCs(ctx context.Context, limit int) ([]models.IOC, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id, event_id, type, value, first_seen, last_seen, count FROM iocs ORDER BY count DESC, last_seen DESC LIMIT $1`
	rows, err := s.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query iocs: %w", err)
	}
	defer rows.Close()

	var iocs = make([]models.IOC, 0)
	for rows.Next() {
		var item models.IOC
		if err := rows.Scan(&item.ID, &item.EventID, &item.Type, &item.Value, &item.FirstSeen, &item.LastSeen, &item.Count); err != nil {
			return nil, fmt.Errorf("failed to scan ioc row: %w", err)
		}
		iocs = append(iocs, item)
	}
	return iocs, rows.Err()
}

// QueryAttackMappings retrieves ATT&CK mappings ordered by most recent detection time with a bounded limit
func (s *Storage) QueryAttackMappings(ctx context.Context, limit int) ([]models.AttackMapping, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `SELECT id, event_id, tactic_id, tactic_name, technique_id, technique_name, confidence, detected_at
		FROM attack_mappings ORDER BY detected_at DESC LIMIT $1`
	rows, err := s.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query attack_mappings: %w", err)
	}
	defer rows.Close()

	var mappings = make([]models.AttackMapping, 0)
	for rows.Next() {
		var m models.AttackMapping
		if err := rows.Scan(&m.ID, &m.EventID, &m.TacticID, &m.TacticName, &m.TechniqueID, &m.TechniqueName, &m.Confidence, &m.DetectedAt); err != nil {
			return nil, fmt.Errorf("failed to scan attack_mapping row: %w", err)
		}
		mappings = append(mappings, m)
	}
	return mappings, rows.Err()
}

// Stats represents aggregated statistics across the entire system
type Stats struct {
	TotalEvents         int         `json:"total_events"`
	TotalSSHEvents      int         `json:"total_ssh_events"`
	TotalHTTPEvents     int         `json:"total_http_events"`
	TotalIOCs           int         `json:"total_iocs"`
	TotalAttackMappings int         `json:"total_attack_mappings"`
	TopSourceIPs        []IPCount   `json:"top_source_ips"`
	EventsPerHour       []HourCount `json:"events_per_hour"`
	TopTechniques       []TechCount `json:"top_techniques"`
}

// IPCount represents attack counts grouped by source IP address
type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// HourCount represents event counts grouped by hour
type HourCount struct {
	Hour  time.Time `json:"hour"`
	Count int       `json:"count"`
}

// TechCount represents occurrence frequency of a MITRE ATT&CK technique
type TechCount struct {
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Count         int    `json:"count"`
}

// queryTopIPs queries the top 10 most frequent source IP addresses
func (s *Storage) queryTopIPs(ctx context.Context) []IPCount {
	top := make([]IPCount, 0)
	rows, err := s.db.Query(ctx, "SELECT source_ip, COUNT(*) as cnt FROM events GROUP BY source_ip ORDER BY cnt DESC LIMIT 10")
	if err != nil {
		return top
	}
	defer rows.Close()
	for rows.Next() {
		var item IPCount
		if err := rows.Scan(&item.IP, &item.Count); err == nil {
			top = append(top, item)
		}
	}
	return top
}

// queryEventsPerHour queries hourly event counts for the last 24 hours
func (s *Storage) queryEventsPerHour(ctx context.Context) []HourCount {
	hours := make([]HourCount, 0)
	rows, err := s.db.Query(ctx, "SELECT date_trunc('hour', timestamp) as hour, COUNT(*) FROM events GROUP BY hour ORDER BY hour DESC LIMIT 24")
	if err != nil {
		return hours
	}
	defer rows.Close()
	for rows.Next() {
		var item HourCount
		if err := rows.Scan(&item.Hour, &item.Count); err == nil {
			hours = append(hours, item)
		}
	}
	return hours
}

// queryTopTechniques queries the top 10 most frequently recorded ATT&CK techniques
func (s *Storage) queryTopTechniques(ctx context.Context) []TechCount {
	techs := make([]TechCount, 0)
	rows, err := s.db.Query(ctx, "SELECT technique_id, technique_name, COUNT(*) as cnt FROM attack_mappings GROUP BY technique_id, technique_name ORDER BY cnt DESC LIMIT 10")
	if err != nil {
		return techs
	}
	defer rows.Close()
	for rows.Next() {
		var item TechCount
		if err := rows.Scan(&item.TechniqueID, &item.TechniqueName, &item.Count); err == nil {
			techs = append(techs, item)
		}
	}
	return techs
}

// QueryStats aggregates all statistical metrics for the dashboard
func (s *Storage) QueryStats(ctx context.Context) (Stats, error) {
	stats := Stats{
		TopSourceIPs:  s.queryTopIPs(ctx),
		EventsPerHour: s.queryEventsPerHour(ctx),
		TopTechniques: s.queryTopTechniques(ctx),
	}
	_ = s.db.QueryRow(ctx, "SELECT COUNT(*) FROM events").Scan(&stats.TotalEvents)
	_ = s.db.QueryRow(ctx, "SELECT COUNT(*) FROM events WHERE type='ssh'").Scan(&stats.TotalSSHEvents)
	_ = s.db.QueryRow(ctx, "SELECT COUNT(*) FROM events WHERE type='http'").Scan(&stats.TotalHTTPEvents)
	_ = s.db.QueryRow(ctx, "SELECT COUNT(*) FROM iocs").Scan(&stats.TotalIOCs)
	_ = s.db.QueryRow(ctx, "SELECT COUNT(*) FROM attack_mappings").Scan(&stats.TotalAttackMappings)
	return stats, nil
}

// upsertIPProfileFromEvent maintains baseline per-IP counters whenever an event is persisted
func (s *Storage) upsertIPProfileFromEvent(ctx context.Context, event models.Event) error {
	if event.SourceIP == "" {
		return nil
	}
	sshInc, httpInc := 0, 0
	if event.Type == models.EventTypeSSH {
		sshInc = 1
	} else if event.Type == models.EventTypeHTTP {
		httpInc = 1
	}
	query := `
		INSERT INTO ip_profiles (source_ip, first_seen, last_seen, total_events, ssh_events, http_events, behavior_label)
		VALUES ($1, $2, $2, 1, $3, $4, 'scanner')
		ON CONFLICT (source_ip) DO UPDATE SET
			first_seen   = LEAST(ip_profiles.first_seen, EXCLUDED.first_seen),
			last_seen    = GREATEST(ip_profiles.last_seen, EXCLUDED.last_seen),
			total_events = ip_profiles.total_events + 1,
			ssh_events   = ip_profiles.ssh_events + EXCLUDED.ssh_events,
			http_events  = ip_profiles.http_events + EXCLUDED.http_events,
			behavior_label = CASE
				WHEN ip_profiles.behavior_label = '' THEN EXCLUDED.behavior_label
				ELSE ip_profiles.behavior_label
			END
	`
	_, err := s.db.Exec(ctx, query, event.SourceIP, event.Timestamp, sshInc, httpInc)
	return err
}

// mergeUniqueCommands appends unseen commands to an existing newline-separated command list
func mergeUniqueCommands(existing string, incoming []string) string {
	seen := make(map[string]struct{})
	var merged []string
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			if _, ok := seen[trimmed]; !ok {
				seen[trimmed] = struct{}{}
				merged = append(merged, trimmed)
			}
		}
	}
	for _, raw := range incoming {
		for _, line := range strings.Split(raw, "\n") {
			trimmed := sanitizeString(strings.TrimSpace(line), 1024)
			if trimmed != "" {
				if _, ok := seen[trimmed]; !ok {
					seen[trimmed] = struct{}{}
					merged = append(merged, trimmed)
				}
			}
		}
	}
	return sanitizeString(strings.Join(merged, "\n"), 16384)
}

// RecordIPActivity updates deduplicated credentials and behavioral profile for an IP without flooding events
func (s *Storage) RecordIPActivity(ctx context.Context, act models.IPActivity) error {
	sourceIP := sanitizeString(strings.TrimSpace(act.SourceIP), 45)
	if sourceIP == "" {
		return fmt.Errorf("source_ip is required")
	}
	ts := act.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	label := sanitizeString(strings.TrimSpace(act.BehaviorLabel), 50)
	rejectedInc := act.RejectedAuths
	if rejectedInc < 0 {
		rejectedInc = 0
	}

	credQuery := `
		INSERT INTO ip_credentials (source_ip, username, password, first_seen, last_seen, attempt_count, accepted)
		VALUES ($1, $2, $3, $4, $4, 1, $5)
		ON CONFLICT (source_ip, username, password) DO UPDATE SET
			last_seen     = GREATEST(ip_credentials.last_seen, EXCLUDED.last_seen),
			attempt_count = ip_credentials.attempt_count + 1,
			accepted      = ip_credentials.accepted OR EXCLUDED.accepted
	`
	for _, cred := range act.Credentials {
		user := sanitizeString(cred.Username, 200)
		pass := sanitizeString(cred.Password, 200)
		if user == "" && pass == "" {
			continue
		}
		if _, err := s.db.Exec(ctx, credQuery, sourceIP, user, pass, ts, cred.Accepted); err != nil {
			return fmt.Errorf("failed to upsert ip_credentials: %w", err)
		}
	}

	var uniqueCreds int
	if err := s.db.QueryRow(ctx, `SELECT COUNT(*) FROM ip_credentials WHERE source_ip = $1`, sourceIP).Scan(&uniqueCreds); err != nil {
		return fmt.Errorf("failed to count unique credentials: %w", err)
	}

	var existingCmds string
	err := s.db.QueryRow(ctx, `SELECT COALESCE(commands_seen, '') FROM ip_profiles WHERE source_ip = $1`, sourceIP).Scan(&existingCmds)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("failed to read existing commands_seen: %w", err)
	}
	mergedCmds := mergeUniqueCommands(existingCmds, act.Commands)

	profileQuery := `
		INSERT INTO ip_profiles (
			source_ip, first_seen, last_seen, rejected_auths, unique_creds, commands_seen, behavior_label, deny_all_until
		) VALUES ($1, $2, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (source_ip) DO UPDATE SET
			first_seen     = LEAST(ip_profiles.first_seen, EXCLUDED.first_seen),
			last_seen      = GREATEST(ip_profiles.last_seen, EXCLUDED.last_seen),
			rejected_auths = ip_profiles.rejected_auths + EXCLUDED.rejected_auths,
			unique_creds   = EXCLUDED.unique_creds,
			commands_seen  = CASE WHEN EXCLUDED.commands_seen <> '' THEN EXCLUDED.commands_seen ELSE ip_profiles.commands_seen END,
			behavior_label = CASE WHEN EXCLUDED.behavior_label <> '' THEN EXCLUDED.behavior_label ELSE ip_profiles.behavior_label END,
			deny_all_until = COALESCE(EXCLUDED.deny_all_until, ip_profiles.deny_all_until)
	`
	if _, err := s.db.Exec(ctx, profileQuery, sourceIP, ts, rejectedInc, uniqueCreds, mergedCmds, label, act.DenyAllUntil); err != nil {
		return fmt.Errorf("failed to upsert ip_profiles: %w", err)
	}
	return nil
}

// QueryIPProfiles returns persistent per-IP behavioral profiles ordered by most recently active
func (s *Storage) QueryIPProfiles(ctx context.Context, limit int) ([]models.IPProfile, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	query := `
		SELECT source_ip, first_seen, last_seen, total_events, ssh_events, http_events,
			rejected_auths, unique_creds, COALESCE(commands_seen, ''), COALESCE(behavior_label, ''), deny_all_until
		FROM ip_profiles
		ORDER BY last_seen DESC, total_events DESC
		LIMIT $1
	`
	rows, err := s.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query ip_profiles: %w", err)
	}
	defer rows.Close()

	profiles := make([]models.IPProfile, 0)
	for rows.Next() {
		var p models.IPProfile
		if err := rows.Scan(
			&p.SourceIP, &p.FirstSeen, &p.LastSeen, &p.TotalEvents, &p.SSHEvents, &p.HTTPEvents,
			&p.RejectedAuths, &p.UniqueCreds, &p.CommandsSeen, &p.BehaviorLabel, &p.DenyAllUntil,
		); err != nil {
			return nil, fmt.Errorf("failed to scan ip_profile row: %w", err)
		}
		durSec := int64(p.LastSeen.Sub(p.FirstSeen).Seconds())
		if durSec < 0 {
			durSec = 0
		}
		p.PersistenceSec = durSec
		profiles = append(profiles, p)
	}
	return profiles, rows.Err()
}

// QueryIPCredentials returns deduplicated username/password wordlists harvested from attackers
func (s *Storage) QueryIPCredentials(ctx context.Context, sourceIP string, limit int) ([]models.IPCredential, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var rows pgx.Rows
	var err error
	if sourceIP != "" {
		rows, err = s.db.Query(ctx, `
			SELECT source_ip, username, password, first_seen, last_seen, attempt_count, accepted
			FROM ip_credentials
			WHERE source_ip = $1
			ORDER BY attempt_count DESC, last_seen DESC
			LIMIT $2
		`, sourceIP, limit)
	} else {
		rows, err = s.db.Query(ctx, `
			SELECT source_ip, username, password, first_seen, last_seen, attempt_count, accepted
			FROM ip_credentials
			ORDER BY attempt_count DESC, last_seen DESC
			LIMIT $1
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query ip_credentials: %w", err)
	}
	defer rows.Close()

	creds := make([]models.IPCredential, 0)
	for rows.Next() {
		var c models.IPCredential
		if err := rows.Scan(&c.SourceIP, &c.Username, &c.Password, &c.FirstSeen, &c.LastSeen, &c.AttemptCount, &c.Accepted); err != nil {
			return nil, fmt.Errorf("failed to scan ip_credential row: %w", err)
		}
		creds = append(creds, c)
	}
	return creds, rows.Err()
}
