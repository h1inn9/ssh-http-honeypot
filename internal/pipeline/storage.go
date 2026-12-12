// File: internal/pipeline/storage.go
package pipeline

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"honeypot-network/internal/analysis"
	"honeypot-network/internal/models"
)

// EventFilter chứa các tiêu chí lọc danh sách sự kiện
type EventFilter struct {
	Type     string
	SourceIP string
	FromTime time.Time
	ToTime   time.Time
	Limit    int
}

// Storage quản lý các thao tác đọc ghi dữ liệu với PostgreSQL
type Storage struct {
	// connection pool của postgresql (list các connection được tạo trong main.go và được giữ sống để các goroutine thay nhau sử dụng)
	db           *pgxpool.Pool
	iocExtractor *analysis.IOCExtractor
	mitreMapper  *analysis.MITREMapper
}

// NewStorage khởi tạo Storage instance với connection pool
func NewStorage(db *pgxpool.Pool) *Storage {
	// second db is the connnection postgresql give through db *pgxpool.Pool
	return &Storage{db: db}
}

// EnsureIOCUniqueIndex gộp các bản ghi IOC trùng lặp (type, value) hiện có và đảm bảo unique index tồn tại
func (s *Storage) EnsureIOCUniqueIndex(ctx context.Context) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("lỗi bắt đầu transaction chuẩn hóa bảng iocs: %w", err)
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
		return fmt.Errorf("lỗi gộp các dòng IOC trùng lặp: %w", err)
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
		return fmt.Errorf("lỗi xóa các dòng IOC trùng lặp: %w", err)
	}

	indexQuery := `CREATE UNIQUE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs (type, value)`
	if _, err := tx.Exec(ctx, indexQuery); err != nil {
		return fmt.Errorf("lỗi tạo unique index idx_iocs_type_value: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("lỗi commit transaction chuẩn hóa bảng iocs: %w", err)
	}
	return nil
}

// SetIOCExtractor thiết lập module trích xuất IOC cho Storage
func (s *Storage) SetIOCExtractor(extractor *analysis.IOCExtractor) {
	s.iocExtractor = extractor
}

// SetMITREMapper thiết lập module ánh xạ MITRE ATT&CK cho Storage
func (s *Storage) SetMITREMapper(mapper *analysis.MITREMapper) {
	s.mitreMapper = mapper
}

// processIOCs trích xuất và lưu danh sách IOC tương ứng của event
func (s *Storage) processIOCs(ctx context.Context, event models.Event) {
	// storage 0 co extractor thi chiu chet
	if s.iocExtractor == nil {
		return
	}
	// loi cua ioc extractor
	iocs, err := s.iocExtractor.Extract(ctx, event)
	if err != nil {
		log.Printf("[STORAGE] Lỗi trích xuất IOC cho event ID %s: %v", event.ID, err)
		return
	}
	for _, ioc := range iocs {
		if err := s.SaveIOC(ctx, ioc); err != nil {
			log.Printf("[STORAGE] Lỗi lưu IOC (%s=%s): %v", ioc.Type, ioc.Value, err)
		} else {
			log.Printf("[STORAGE] Đã lưu IOC (type=%s, value=%q)", ioc.Type, ioc.Value)
		}
	}
}

// processAttackMappings ánh xạ hành vi sự kiện sang kỹ thuật MITRE ATT&CK và lưu vào database
func (s *Storage) processAttackMappings(ctx context.Context, event models.Event) {
	if s.mitreMapper == nil {
		return
	}
	mappings := s.mitreMapper.Map(event)
	for _, m := range mappings {
		if err := s.SaveAttackMapping(ctx, m); err != nil {
			log.Printf("[STORAGE] Lỗi lưu AttackMapping (%s - %s): %v", m.TechniqueID, m.TechniqueName, err)
		} else {
			log.Printf("[STORAGE] Đã lưu AttackMapping (%s: %s)", m.TechniqueID, m.TechniqueName)
		}
	}
}

// Run lắng nghe sự kiện từ channel và thực hiện lưu trữ bất đồng bộ
func (s *Storage) Run(ctx context.Context, events <-chan models.Event) {
	for {
		select {
		case <-ctx.Done():
			log.Println("[STORAGE] Dừng storage worker theo context")
			return
		case event, ok := <-events:
			if !ok {
				log.Println("[STORAGE] Event channel đã đóng, dừng storage worker")
				return
			}
			if err := s.saveEvent(ctx, event); err != nil {
				log.Printf("[STORAGE] Lỗi lưu event ID %s: %v", event.ID, err)
			} else {
				s.processIOCs(ctx, event)
				s.processAttackMappings(ctx, event)
			}
		}
	}
}

// saveEvent thực hiện insert một bản ghi sự kiện vào bảng events
func (s *Storage) saveEvent(ctx context.Context, event models.Event) error {
	query := `
		INSERT INTO events (
			id, type, timestamp, source_ip, source_port, dest_port, protocol,
			ssh_user, ssh_password, ssh_client_ver, ssh_commands,
			http_method, http_path, http_user_agent, http_headers, http_body
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`
	_, err := s.db.Exec(ctx, query,
		event.ID, event.Type, event.Timestamp, event.SourceIP, event.SourcePort, event.DestPort, event.Protocol,
		event.SSHUser, event.SSHPassword, event.SSHClientVer, event.SSHCommands,
		event.HTTPMethod, event.HTTPPath, event.HTTPUserAgent, event.HTTPHeaders, event.HTTPBody,
	)
	if err != nil {
		return fmt.Errorf("lỗi thực thi INSERT events: %w", err)
	}
	log.Printf("[STORAGE] Đã lưu thành công event ID %s (type=%s, IP=%s)", event.ID, event.Type, event.SourceIP)
	return nil
}

// SaveIOC ghi nhận hoặc gộp trùng một chỉ báo xâm nhập vào bảng iocs theo (type, value)
func (s *Storage) SaveIOC(ctx context.Context, ioc models.IOC) error {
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
		return fmt.Errorf("lỗi thực thi upsert iocs: %w", err)
	}
	return nil
}

// SaveAttackMapping ghi nhận kết quả ánh xạ MITRE ATT&CK vào bảng attack_mappings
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
		return fmt.Errorf("lỗi thực thi INSERT attack_mappings: %w", err)
	}
	return nil
}

// buildEventQuery hỗ trợ ráp câu lệnh SELECT động dựa trên bộ lọc
func buildEventQuery(filter EventFilter) (string, []any) {
	q := `SELECT id, type, timestamp, source_ip, source_port, dest_port, protocol,
		COALESCE(ssh_user, ''), COALESCE(ssh_password, ''), COALESCE(ssh_client_ver, ''), COALESCE(ssh_commands, ''),
		COALESCE(http_method, ''), COALESCE(http_path, ''), COALESCE(http_user_agent, ''), COALESCE(http_headers, ''), COALESCE(http_body, '')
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

// QueryEvents truy vấn danh sách sự kiện theo bộ lọc
func (s *Storage) QueryEvents(ctx context.Context, filter EventFilter) ([]models.Event, error) {
	query, args := buildEventQuery(filter)
	rows, err := s.db.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy vấn events: %w", err)
	}
	defer rows.Close()

	var events = make([]models.Event, 0)
	for rows.Next() {
		var e models.Event
		err := rows.Scan(
			&e.ID, &e.Type, &e.Timestamp, &e.SourceIP, &e.SourcePort, &e.DestPort, &e.Protocol,
			&e.SSHUser, &e.SSHPassword, &e.SSHClientVer, &e.SSHCommands,
			&e.HTTPMethod, &e.HTTPPath, &e.HTTPUserAgent, &e.HTTPHeaders, &e.HTTPBody,
		)
		if err != nil {
			return nil, fmt.Errorf("lỗi scan dòng event: %w", err)
		}
		events = append(events, e)
	}
	return events, rows.Err()
}

// QueryIOCs lấy danh sách toàn bộ IOC được sắp xếp theo số lần xuất hiện giảm dần
func (s *Storage) QueryIOCs(ctx context.Context) ([]models.IOC, error) {
	query := `SELECT id, event_id, type, value, first_seen, last_seen, count FROM iocs ORDER BY count DESC, last_seen DESC`
	rows, err := s.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy vấn iocs: %w", err)
	}
	defer rows.Close()

	var iocs = make([]models.IOC, 0)
	for rows.Next() {
		var item models.IOC
		if err := rows.Scan(&item.ID, &item.EventID, &item.Type, &item.Value, &item.FirstSeen, &item.LastSeen, &item.Count); err != nil {
			return nil, fmt.Errorf("lỗi scan ioc: %w", err)
		}
		iocs = append(iocs, item)
	}
	return iocs, rows.Err()
}

// QueryAttackMappings lấy danh sách ánh xạ ATT&CK theo thời gian phát hiện mới nhất
func (s *Storage) QueryAttackMappings(ctx context.Context) ([]models.AttackMapping, error) {
	query := `SELECT id, event_id, tactic_id, tactic_name, technique_id, technique_name, confidence, detected_at
		FROM attack_mappings ORDER BY detected_at DESC`
	rows, err := s.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy vấn attack_mappings: %w", err)
	}
	defer rows.Close()

	var mappings = make([]models.AttackMapping, 0)
	for rows.Next() {
		var m models.AttackMapping
		if err := rows.Scan(&m.ID, &m.EventID, &m.TacticID, &m.TacticName, &m.TechniqueID, &m.TechniqueName, &m.Confidence, &m.DetectedAt); err != nil {
			return nil, fmt.Errorf("lỗi scan attack_mapping: %w", err)
		}
		mappings = append(mappings, m)
	}
	return mappings, rows.Err()
}

// Stats đại diện cho tổng hợp số liệu thống kê của toàn bộ hệ thống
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

// IPCount thống kê số lượng tấn công theo địa chỉ IP nguồn
type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// HourCount thống kê số lượng sự kiện theo từng giờ
type HourCount struct {
	Hour  time.Time `json:"hour"`
	Count int       `json:"count"`
}

// TechCount thống kê tần suất xuất hiện của kỹ thuật MITRE ATT&CK
type TechCount struct {
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Count         int    `json:"count"`
}

// queryTopIPs truy vấn top 10 IP nguồn xuất hiện nhiều nhất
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

// queryEventsPerHour truy vấn số lượng sự kiện phát sinh theo từng giờ trong 24h gần nhất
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

// queryTopTechniques truy vấn top 10 kỹ thuật tấn công ATT&CK được ghi nhận nhiều nhất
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

// QueryStats tổng hợp toàn bộ các chỉ số thống kê phục vụ dashboard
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
