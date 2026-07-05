package storage

import (
	"database/sql"
	"fmt"
	"time"

	"the_almighty/internal/logger"
)

// Monitor represents a scheduled recurring scan.
type Monitor struct {
	ID            int64     `json:"id"`
	Target        string    `json:"target"`
	JobType       string    `json:"job_type"`
	IntervalHours int       `json:"interval_hours"`
	LastRun       time.Time `json:"last_run,omitempty"`
	NextRun       time.Time `json:"next_run"`
	Active        bool      `json:"active"`
	CreatedAt     time.Time `json:"created_at"`
}

// monitorStore manages the monitors SQLite table.
type monitorStore struct {
	db *sql.DB
}

var GlobalMonitors *monitorStore

func initMonitors(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS monitors (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		target         TEXT NOT NULL,
		job_type       TEXT NOT NULL DEFAULT 'bounty_subs',
		interval_hours INTEGER NOT NULL DEFAULT 24,
		last_run       TEXT,
		next_run       TEXT NOT NULL,
		active         INTEGER NOT NULL DEFAULT 1,
		created_at     TEXT NOT NULL
	)`)
	if err != nil {
		return fmt.Errorf("monitors table: %w", err)
	}
	GlobalMonitors = &monitorStore{db: db}
	return nil
}

// Create registers a new monitor. Returns the monitor with its assigned ID.
func (s *monitorStore) Create(target, jobType string, intervalHours int) (*Monitor, error) {
	now := time.Now().UTC()
	nextRun := now.Add(time.Duration(intervalHours) * time.Hour)
	res, err := s.db.Exec(
		`INSERT INTO monitors (target, job_type, interval_hours, next_run, created_at)
		 VALUES (?, ?, ?, ?, ?)`,
		target, jobType, intervalHours,
		nextRun.Format(time.RFC3339),
		now.Format(time.RFC3339),
	)
	if err != nil {
		return nil, fmt.Errorf("create monitor: %w", err)
	}
	id, _ := res.LastInsertId()
	return &Monitor{
		ID:            id,
		Target:        target,
		JobType:       jobType,
		IntervalHours: intervalHours,
		NextRun:       nextRun,
		Active:        true,
		CreatedAt:     now,
	}, nil
}

// Due returns all active monitors whose next_run is now or in the past.
func (s *monitorStore) Due() ([]*Monitor, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	rows, err := s.db.Query(
		`SELECT id, target, job_type, interval_hours, last_run, next_run, active, created_at
		 FROM monitors WHERE active = 1 AND next_run <= ?`, now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMonitors(rows)
}

// List returns all monitors.
func (s *monitorStore) List() ([]*Monitor, error) {
	rows, err := s.db.Query(
		`SELECT id, target, job_type, interval_hours, last_run, next_run, active, created_at
		 FROM monitors ORDER BY created_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanMonitors(rows)
}

// MarkRun updates last_run and advances next_run for the given monitor.
func (s *monitorStore) MarkRun(id int64, intervalHours int) error {
	now := time.Now().UTC()
	nextRun := now.Add(time.Duration(intervalHours) * time.Hour)
	_, err := s.db.Exec(
		`UPDATE monitors SET last_run = ?, next_run = ? WHERE id = ?`,
		now.Format(time.RFC3339), nextRun.Format(time.RFC3339), id,
	)
	return err
}

// Delete removes a monitor by ID.
func (s *monitorStore) Delete(id int64) error {
	_, err := s.db.Exec(`DELETE FROM monitors WHERE id = ?`, id)
	return err
}

// Pause/unpause a monitor.
func (s *monitorStore) SetActive(id int64, active bool) error {
	v := 0
	if active {
		v = 1
	}
	_, err := s.db.Exec(`UPDATE monitors SET active = ? WHERE id = ?`, v, id)
	return err
}

func scanMonitors(rows *sql.Rows) ([]*Monitor, error) {
	var monitors []*Monitor
	for rows.Next() {
		var m Monitor
		var lastRunStr, nextRunStr, createdAtStr string
		var lastRunNull sql.NullString
		var activeInt int
		if err := rows.Scan(
			&m.ID, &m.Target, &m.JobType, &m.IntervalHours,
			&lastRunNull, &nextRunStr, &activeInt, &createdAtStr,
		); err != nil {
			continue
		}
		m.Active = activeInt == 1
		if lastRunNull.Valid {
			lastRunStr = lastRunNull.String
			m.LastRun, _ = time.Parse(time.RFC3339, lastRunStr)
		}
		m.NextRun, _ = time.Parse(time.RFC3339, nextRunStr)
		m.CreatedAt, _ = time.Parse(time.RFC3339, createdAtStr)
		monitors = append(monitors, &m)
	}
	return monitors, rows.Err()
}

// RunMonitorLoop starts a background goroutine that ticks every 60 seconds,
// finds due monitors, and enqueues scan jobs via the provided callback.
// The callback receives (target, jobType) and returns (jobID, error).
func RunMonitorLoop(enqueue func(target, jobType string) (string, error)) {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if GlobalMonitors == nil {
				continue
			}
			due, err := GlobalMonitors.Due()
			if err != nil {
				logger.Warn("monitor loop: %v", err)
				continue
			}
			for _, m := range due {
				jobID, err := enqueue(m.Target, m.JobType)
				if err != nil {
					logger.Warn("monitor[%d] enqueue %s: %v", m.ID, m.Target, err)
					continue
				}
				logger.Info("monitor[%d]: triggered %s scan for %s → job %s",
					m.ID, m.JobType, m.Target, jobID)
				_ = GlobalMonitors.MarkRun(m.ID, m.IntervalHours)
			}
		}
	}()
	logger.Info("monitor loop: started — checking every 60s")
}
