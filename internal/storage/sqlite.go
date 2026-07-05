package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"the_almighty/internal/logger"
	"the_almighty/internal/types"
)

type Store interface {
	Create(j types.Job)
	SetStatus(id, status string)
	AppendResults(id string, results []types.ModuleResult)
	SetResults(id string, results []types.ModuleResult)
	Get(id string) (types.JobRecord, bool)
	All() []types.JobRecord
	SaveArtifact(jobID, name string, content []byte) error
	GetArtifacts(jobID string) []types.Artifact
	GetArtifactContent(id int64) ([]byte, string, error)
	SaveObservations(jobID string, obs []types.Observation) error
	GetObservations(jobID string) []types.Observation
}

var Global Store

type SQLiteStore struct {
	db *sql.DB
}

func Initialize(dbPath string) error {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_synchronous=NORMAL")
	if err != nil {
		return err
	}
	if err := createTables(db); err != nil {
		return err
	}
	// Initialize attack surface graph table.
	if err := initGraph(db); err != nil {
		return err
	}
	globalGraph = &attackSurfaceGraph{db: db}
	// Initialize continuous monitor table.
	if err := initMonitors(db); err != nil {
		return err
	}
	Global = &SQLiteStore{db: db}
	return nil
}

func createTables(db *sql.DB) error {
	query := `
	CREATE TABLE IF NOT EXISTS jobs (
		id TEXT PRIMARY KEY,
		target TEXT,
		type TEXT,
		status TEXT,
		created_at DATETIME,
		updated_at DATETIME
	);
	CREATE TABLE IF NOT EXISTS results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_id TEXT,
		module TEXT,
		target TEXT,
		findings JSON,
		FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE
	);
	CREATE TABLE IF NOT EXISTS artifacts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		job_id TEXT,
		name TEXT,
		content BLOB,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE
	);
	CREATE TABLE IF NOT EXISTS observations (
		id TEXT PRIMARY KEY,
		job_id TEXT,
		data JSON,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(job_id) REFERENCES jobs(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_results_job_id ON results(job_id);
	CREATE INDEX IF NOT EXISTS idx_artifacts_job_id ON artifacts(job_id);
	CREATE INDEX IF NOT EXISTS idx_observations_job_id ON observations(job_id);
	`
	_, err := db.Exec(query)
	return err
}

func (s *SQLiteStore) Create(j types.Job) {
	now := time.Now()
	_, err := s.db.Exec(
		"INSERT INTO jobs (id, target, type, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		j.ID, j.Target, j.Type, "queued", now, now,
	)
	if err != nil {
		logger.Error("storage: create job %s failed: %v", j.ID, err)
	}
}

func (s *SQLiteStore) SetStatus(id, status string) {
	_, err := s.db.Exec("UPDATE jobs SET status = ?, updated_at = ? WHERE id = ?", status, time.Now(), id)
	if err != nil {
		logger.Error("storage: set status %s failed: %v", id, err)
	}
}

func (s *SQLiteStore) AppendResults(id string, results []types.ModuleResult) {
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare("INSERT INTO results (job_id, module, target, findings) VALUES (?, ?, ?, ?)")
	if err != nil {
		return
	}
	defer stmt.Close()

	for _, r := range results {
		fJSON, _ := json.Marshal(r.Findings)
		if _, err := stmt.Exec(id, r.Module, r.Target, fJSON); err != nil {
			return
		}
	}
	if err := tx.Commit(); err != nil {
		return
	}
	_, _ = s.db.Exec("UPDATE jobs SET updated_at = ? WHERE id = ?", time.Now(), id)
}

func (s *SQLiteStore) SetResults(id string, results []types.ModuleResult) {
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM results WHERE job_id = ?", id); err != nil {
		return
	}

	stmt, err := tx.Prepare("INSERT INTO results (job_id, module, target, findings) VALUES (?, ?, ?, ?)")
	if err != nil {
		return
	}
	defer stmt.Close()

	for _, r := range results {
		fJSON, _ := json.Marshal(r.Findings)
		if _, err := stmt.Exec(id, r.Module, r.Target, fJSON); err != nil {
			return
		}
	}
	if err := tx.Commit(); err != nil {
		return
	}
	_, _ = s.db.Exec("UPDATE jobs SET updated_at = ? WHERE id = ?", time.Now(), id)
}

func (s *SQLiteStore) Get(id string) (types.JobRecord, bool) {
	var j types.JobRecord
	var target, typ string
	err := s.db.QueryRow("SELECT id, target, type, status, created_at, updated_at FROM jobs WHERE id = ?", id).Scan(
		&j.Job.ID, &target, &typ, &j.Status, &j.CreatedAt, &j.UpdatedAt,
	)
	if err != nil {
		return j, false
	}
	j.Job.Target = target
	j.Job.Type = typ

	rows, err := s.db.Query("SELECT module, target, findings FROM results WHERE job_id = ?", id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var mr types.ModuleResult
			var fJSON []byte
			if rows.Scan(&mr.Module, &mr.Target, &fJSON) == nil {
				_ = json.Unmarshal(fJSON, &mr.Findings)
				j.Results = append(j.Results, mr)
			}
		}
	}

	j.Observations = s.GetObservations(id)
	return j, true
}

func (s *SQLiteStore) All() []types.JobRecord {
	var records []types.JobRecord
	rows, err := s.db.Query("SELECT id FROM jobs ORDER BY created_at ASC")
	if err != nil {
		return records
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	for _, id := range ids {
		if rec, ok := s.Get(id); ok {
			records = append(records, rec)
		}
	}
	return records
}

func (s *SQLiteStore) SaveArtifact(jobID, name string, content []byte) error {
	_, err := s.db.Exec("INSERT INTO artifacts (job_id, name, content) VALUES (?, ?, ?)", jobID, name, content)
	return err
}

func (s *SQLiteStore) GetArtifacts(jobID string) []types.Artifact {
	var artifacts []types.Artifact
	rows, err := s.db.Query("SELECT id, job_id, name, created_at FROM artifacts WHERE job_id = ? ORDER BY created_at DESC", jobID)
	if err != nil {
		return artifacts
	}
	defer rows.Close()
	for rows.Next() {
		var a types.Artifact
		if err := rows.Scan(&a.ID, &a.JobID, &a.Name, &a.CreatedAt); err == nil {
			artifacts = append(artifacts, a)
		}
	}
	return artifacts
}

func (s *SQLiteStore) GetArtifactContent(id int64) ([]byte, string, error) {
	var content []byte
	var name string
	err := s.db.QueryRow("SELECT content, name FROM artifacts WHERE id = ?", id).Scan(&content, &name)
	return content, name, err
}

// SaveObservations persists observations for a job. Replaces existing for same IDs.
func (s *SQLiteStore) SaveObservations(jobID string, obs []types.Observation) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO observations (id, job_id, data, created_at) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, o := range obs {
		data, err := json.Marshal(o)
		if err != nil {
			continue
		}
		if _, err := stmt.Exec(o.ID, jobID, data, o.CreatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetObservations returns all observations for a job, sorted by score descending.
func (s *SQLiteStore) GetObservations(jobID string) []types.Observation {
	rows, err := s.db.Query(
		"SELECT data FROM observations WHERE job_id = ? ORDER BY created_at DESC",
		jobID,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var obs []types.Observation
	for rows.Next() {
		var data []byte
		if rows.Scan(&data) != nil {
			continue
		}
		var o types.Observation
		if json.Unmarshal(data, &o) == nil {
			obs = append(obs, o)
		}
	}
	return obs
}

// ── File persistence ──────────────────────────────────────────────────────────

func SaveResult(jobID, module string, data any) error {
	if Global == nil {
		return fmt.Errorf("storage not initialized")
	}
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s_%d.json", module, time.Now().Unix())
	return Global.SaveArtifact(jobID, name, b)
}

func SaveLines(jobID, filename string, lines []string) error {
	if Global == nil {
		return fmt.Errorf("storage not initialized")
	}
	content := ""
	for _, line := range lines {
		content += line + "\n"
	}
	return Global.SaveArtifact(jobID, filename, []byte(content))
}

func Close() {
	if s, ok := Global.(*SQLiteStore); ok && s.db != nil {
		s.db.Close()
	}
}
