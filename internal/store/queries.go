package store

import (
	"context"
	"database/sql"
	"time"

	"portscanner/internal/scanner"
)

type ScanStatus string

const (
	ScanStatusRunning   ScanStatus = "running"
	ScanStatusCompleted ScanStatus = "completed"
	ScanStatusStopped   ScanStatus = "stopped"
	ScanStatusError     ScanStatus = "error"
)

// ScanSummary is the lightweight row used in scan history listings.
type ScanSummary struct {
	ID          int64      `json:"id"`
	Target      string     `json:"target"`
	ScanType    string     `json:"scan_type"`
	PortSpec    string     `json:"port_spec"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

// PortResultRow is a persisted port result, joined for API responses.
type PortResultRow struct {
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	State     string `json:"state"`
	Service   string `json:"service,omitempty"`
	Banner    string `json:"banner,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

// HostDetail groups all port results found for one resolved host.
type HostDetail struct {
	IP      string          `json:"ip"`
	Ports   []PortResultRow `json:"ports"`
}

// ScanDetail is the full record returned by GET /api/scans/{id}.
type ScanDetail struct {
	ScanSummary
	ErrorMessage string       `json:"error_message,omitempty"`
	Hosts        []HostDetail `json:"hosts"`
}

// InsertScan creates a new scan row in "running" status and returns its id.
func (db *DB) InsertScan(ctx context.Context, target, scanType, portSpec string) (int64, error) {
	res, err := db.conn.ExecContext(ctx,
		`INSERT INTO scans (target, scan_type, port_spec, status, started_at) VALUES (?, ?, ?, ?, ?)`,
		target, scanType, portSpec, ScanStatusRunning, time.Now().UTC(),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateScanStatus transitions a scan to a terminal (or running) status.
// Terminal statuses also stamp completed_at.
func (db *DB) UpdateScanStatus(ctx context.Context, scanID int64, status ScanStatus, errMsg string) error {
	if status == ScanStatusRunning {
		_, err := db.conn.ExecContext(ctx,
			`UPDATE scans SET status = ? WHERE id = ?`, status, scanID)
		return err
	}
	_, err := db.conn.ExecContext(ctx,
		`UPDATE scans SET status = ?, completed_at = ?, error_message = ? WHERE id = ?`,
		status, time.Now().UTC(), nullIfEmpty(errMsg), scanID)
	return err
}

// GetOrCreateHost returns the host row id for (scanID, ip), creating it on
// first use within the scan.
func (db *DB) GetOrCreateHost(ctx context.Context, scanID int64, ip, hostname string) (int64, error) {
	var id int64
	err := db.conn.QueryRowContext(ctx,
		`SELECT id FROM hosts WHERE scan_id = ? AND ip = ?`, scanID, ip,
	).Scan(&id)
	if err == nil {
		return id, nil
	}
	if err != sql.ErrNoRows {
		return 0, err
	}

	res, err := db.conn.ExecContext(ctx,
		`INSERT INTO hosts (scan_id, ip, hostname) VALUES (?, ?, ?)`,
		scanID, ip, nullIfEmpty(hostname))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// InsertPortResult persists a single scanner.PortResult under hostID.
func (db *DB) InsertPortResult(ctx context.Context, hostID int64, r scanner.PortResult) error {
	_, err := db.conn.ExecContext(ctx,
		`INSERT INTO port_results (host_id, port, protocol, state, service, banner, latency_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hostID, r.Port, r.Protocol, string(r.State), nullIfEmpty(r.Service), nullIfEmpty(r.Banner), r.LatencyMS)
	return err
}

// ListScans returns scan history, most recent first.
func (db *DB) ListScans(ctx context.Context) ([]ScanSummary, error) {
	rows, err := db.conn.QueryContext(ctx,
		`SELECT id, target, scan_type, port_spec, status, started_at, completed_at
		 FROM scans ORDER BY started_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ScanSummary
	for rows.Next() {
		var s ScanSummary
		var completedAt sql.NullTime
		if err := rows.Scan(&s.ID, &s.Target, &s.ScanType, &s.PortSpec, &s.Status, &s.StartedAt, &completedAt); err != nil {
			return nil, err
		}
		if completedAt.Valid {
			t := completedAt.Time
			s.CompletedAt = &t
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetScan returns the full detail (hosts + port results) for a scan.
func (db *DB) GetScan(ctx context.Context, id int64) (*ScanDetail, error) {
	var d ScanDetail
	var completedAt sql.NullTime
	var errMsg sql.NullString

	err := db.conn.QueryRowContext(ctx,
		`SELECT id, target, scan_type, port_spec, status, started_at, completed_at, error_message
		 FROM scans WHERE id = ?`, id,
	).Scan(&d.ID, &d.Target, &d.ScanType, &d.PortSpec, &d.Status, &d.StartedAt, &completedAt, &errMsg)
	if err != nil {
		return nil, err
	}
	if completedAt.Valid {
		t := completedAt.Time
		d.CompletedAt = &t
	}
	d.ErrorMessage = errMsg.String

	hostRows, err := db.conn.QueryContext(ctx,
		`SELECT id, ip FROM hosts WHERE scan_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer hostRows.Close()

	type hostRef struct {
		id int64
		ip string
	}
	var hostRefs []hostRef
	for hostRows.Next() {
		var h hostRef
		if err := hostRows.Scan(&h.id, &h.ip); err != nil {
			return nil, err
		}
		hostRefs = append(hostRefs, h)
	}
	if err := hostRows.Err(); err != nil {
		return nil, err
	}

	for _, h := range hostRefs {
		hd := HostDetail{IP: h.ip}

		portRows, err := db.conn.QueryContext(ctx,
			`SELECT port, protocol, state, service, banner, latency_ms
			 FROM port_results WHERE host_id = ? ORDER BY port`, h.id)
		if err != nil {
			return nil, err
		}
		for portRows.Next() {
			var pr PortResultRow
			var service, banner sql.NullString
			if err := portRows.Scan(&pr.Port, &pr.Protocol, &pr.State, &service, &banner, &pr.LatencyMS); err != nil {
				portRows.Close()
				return nil, err
			}
			pr.Service = service.String
			pr.Banner = banner.String
			hd.Ports = append(hd.Ports, pr)
		}
		portRows.Close()

		d.Hosts = append(d.Hosts, hd)
	}

	return &d, nil
}

func nullIfEmpty(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
