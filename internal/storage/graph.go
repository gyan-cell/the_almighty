// Package storage/graph implements the persistent attack surface graph.
// It maintains a cross-scan knowledge base per domain:
//   - Every endpoint + its parameters seen in each scan
//   - First seen / last seen timestamps
//   - Detected authentication requirement (was it behind a login?)
//
// Between scans, GraphDiff exposes:
//   - Newly appeared endpoints (high priority — never been tested before)
//   - Endpoints that dropped their auth requirement (auth bypass indicator)
//   - Removed endpoints (could indicate removed security controls)
//
// The graph is stored in the same SQLite database as jobs/results.
package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"the_almighty/internal/logger"
)

// SurfaceNode represents a single endpoint in the attack surface graph.
type SurfaceNode struct {
	Domain     string    `json:"domain"`
	URL        string    `json:"url"`
	Method     string    `json:"method"`
	Params     []string  `json:"params,omitempty"`
	StatusCode int       `json:"status_code"`
	AuthReq    bool      `json:"auth_required"`
	Tech       []string  `json:"tech,omitempty"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	ScanCount  int       `json:"scan_count"`
}

// GraphDiffResult contains the delta between the last scan and the current one.
type GraphDiffResult struct {
	Domain     string
	NewURLs    []SurfaceNode // Endpoints that did not exist in any previous scan
	AuthDrop   []SurfaceNode // Endpoints that previously required auth but no longer do
	Removed    []SurfaceNode // Endpoints that used to exist but aren't in the current scan
	NewTotal   int
	TotalKnown int
}

// attackSurfaceGraph manages the persistent attack surface graph DB table.
type attackSurfaceGraph struct {
	db *sql.DB
}

// globalGraph is initialized alongside the global storage.
var globalGraph *attackSurfaceGraph

// initGraph creates the attack_surface_graph table if it doesn't exist.
// Called by the DB initialization path.
func initGraph(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS attack_surface_graph (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		domain    TEXT NOT NULL,
		url       TEXT NOT NULL,
		method    TEXT NOT NULL DEFAULT 'GET',
		params    TEXT,
		status_code INTEGER DEFAULT 200,
		auth_req  INTEGER DEFAULT 0,
		tech      TEXT,
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL,
		scan_count INTEGER DEFAULT 1,
		UNIQUE(domain, url, method)
	)`)
	if err != nil {
		return fmt.Errorf("attack_surface_graph table: %w", err)
	}
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_asg_domain ON attack_surface_graph(domain)`)
	return err
}

// GraphUpdate upserts a batch of endpoints for a domain into the graph.
// Called after the crawl phase of each scan.
func GraphUpdate(domain string, endpoints []SurfaceNode) {
	if globalGraph == nil || globalGraph.db == nil {
		return
	}
	if err := globalGraph.update(domain, endpoints); err != nil {
		logger.Warn("graph: update error: %v", err)
	}
}

// GraphDiff computes the difference between the current endpoint set and the
// persisted graph. It mutates the current endpoints into the graph and returns
// what's new or changed.
func GraphDiff(domain string, current []SurfaceNode) GraphDiffResult {
	result := GraphDiffResult{Domain: domain}
	if globalGraph == nil || globalGraph.db == nil {
		return result
	}
	diff, err := globalGraph.diff(domain, current)
	if err != nil {
		logger.Warn("graph: diff error: %v", err)
		return result
	}
	return diff
}

// GraphExport serializes the full graph for a domain as JSON bytes.
func GraphExport(domain string) ([]byte, error) {
	if globalGraph == nil || globalGraph.db == nil {
		return json.Marshal([]SurfaceNode{})
	}
	nodes, err := globalGraph.all(domain)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(nodes, "", "  ")
}

// ── Internal implementation ────────────────────────────────────────────────────

func (g *attackSurfaceGraph) update(domain string, endpoints []SurfaceNode) error {
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := g.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO attack_surface_graph
			(domain, url, method, params, status_code, auth_req, tech, first_seen, last_seen, scan_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(domain, url, method) DO UPDATE SET
			last_seen   = excluded.last_seen,
			status_code = excluded.status_code,
			auth_req    = excluded.auth_req,
			tech        = excluded.tech,
			params      = COALESCE(excluded.params, attack_surface_graph.params),
			scan_count  = attack_surface_graph.scan_count + 1
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, node := range endpoints {
		if node.URL == "" {
			continue
		}
		method := strings.ToUpper(node.Method)
		if method == "" {
			method = "GET"
		}
		paramsJSON, _ := json.Marshal(node.Params)
		techJSON, _ := json.Marshal(node.Tech)
		authInt := 0
		if node.AuthReq {
			authInt = 1
		}
		if _, err := stmt.Exec(
			domain, node.URL, method,
			string(paramsJSON), node.StatusCode, authInt,
			string(techJSON), now, now,
		); err != nil {
			logger.Warn("graph: insert %s: %v", node.URL, err)
		}
	}
	return tx.Commit()
}

func (g *attackSurfaceGraph) diff(domain string, current []SurfaceNode) (GraphDiffResult, error) {
	result := GraphDiffResult{Domain: domain, TotalKnown: len(current)}

	// Fetch all known endpoints for this domain
	rows, err := g.db.Query(
		`SELECT url, method, auth_req, scan_count FROM attack_surface_graph WHERE domain = ?`, domain,
	)
	if err != nil {
		return result, err
	}
	defer rows.Close()

	type knownRow struct {
		scanCount int
		authReq   bool
	}
	known := map[string]knownRow{}
	for rows.Next() {
		var u, m string
		var authInt, sc int
		if err := rows.Scan(&u, &m, &authInt, &sc); err != nil {
			continue
		}
		known[m+":"+u] = knownRow{scanCount: sc, authReq: authInt == 1}
	}
	rows.Close()

	currentSet := map[string]bool{}
	for _, node := range current {
		method := strings.ToUpper(node.Method)
		if method == "" {
			method = "GET"
		}
		key := method + ":" + node.URL
		currentSet[key] = true

		prev, seen := known[key]
		if !seen {
			// Brand new endpoint — top priority
			result.NewURLs = append(result.NewURLs, node)
		} else if prev.authReq && !node.AuthReq {
			// Previously needed auth, now doesn't — potential auth bypass
			result.AuthDrop = append(result.AuthDrop, node)
		}
	}

	// Find removed endpoints
	for key := range known {
		if !currentSet[key] {
			parts := strings.SplitN(key, ":", 2)
			if len(parts) == 2 {
				result.Removed = append(result.Removed, SurfaceNode{
					Domain: domain, URL: parts[1], Method: parts[0],
				})
			}
		}
	}

	// Update graph with current endpoints
	if err := g.update(domain, current); err != nil {
		return result, err
	}

	result.NewTotal = len(result.NewURLs)
	return result, nil
}

func (g *attackSurfaceGraph) all(domain string) ([]SurfaceNode, error) {
	rows, err := g.db.Query(
		`SELECT domain, url, method, params, status_code, auth_req, tech, first_seen, last_seen, scan_count
		 FROM attack_surface_graph WHERE domain = ? ORDER BY last_seen DESC`,
		domain,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var nodes []SurfaceNode
	for rows.Next() {
		var n SurfaceNode
		var paramsJSON, techJSON, firstSeen, lastSeen string
		var authInt int
		if err := rows.Scan(
			&n.Domain, &n.URL, &n.Method,
			&paramsJSON, &n.StatusCode, &authInt,
			&techJSON, &firstSeen, &lastSeen, &n.ScanCount,
		); err != nil {
			continue
		}
		n.AuthReq = authInt == 1
		json.Unmarshal([]byte(paramsJSON), &n.Params)
		json.Unmarshal([]byte(techJSON), &n.Tech)
		n.FirstSeen, _ = time.Parse(time.RFC3339, firstSeen)
		n.LastSeen, _ = time.Parse(time.RFC3339, lastSeen)
		nodes = append(nodes, n)
	}
	return nodes, nil
}
