// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// Package storage persists server profiles and scan snapshots in local SQLite.
// It stores only SSH aliases/references, never keys or passwords.
package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"vps-logs-viewer/core/internal/model"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

type Server struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Alias string `json:"alias"`
}

type SnapshotMeta struct {
	ID            string    `json:"id"`
	Server        string    `json:"server"`
	CollectedAt   time.Time `json:"collected_at"`
	Status        string    `json:"status"`
	Partial       bool      `json:"partial"`
	DurationMS    int64     `json:"duration_ms"`
	FindingsCount int       `json:"findings_count"`
}

// DefaultPath returns the per-user database path in the OS config directory.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("user config dir: %w", err)
	}
	return filepath.Join(dir, "vps-logs-viewer", "vpslv.db"), nil
}

// ResolvePath uses VPSLV_DB when set, otherwise DefaultPath.
func ResolvePath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("VPSLV_DB")); p != "" {
		return p, nil
	}
	return DefaultPath()
}

func Open(path string) (*Store, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("empty database path")
	}

	isMemory := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	isFile := !isMemory && !strings.HasPrefix(path, "file:")
	if isFile {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite pragmas: %w", err)
	}
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite busy_timeout: %w", err)
	}

	store := &Store{db: db}
	if err := store.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if isFile {
		_ = os.Chmod(path, 0o600)
	}
	return store, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("read user_version: %w", err)
	}
	if version >= 1 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	statements := []string{
		`CREATE TABLE IF NOT EXISTS servers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			alias TEXT NOT NULL UNIQUE,
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS snapshots (
			id TEXT PRIMARY KEY,
			server TEXT NOT NULL,
			collected_at TEXT NOT NULL,
			status TEXT NOT NULL,
			partial INTEGER NOT NULL,
			duration_ms INTEGER NOT NULL,
			findings_count INTEGER NOT NULL,
			data TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_snapshots_server_collected
			ON snapshots(server, collected_at DESC, id DESC)`,
		`PRAGMA user_version = 1`,
	}
	for _, stmt := range statements {
		if _, err := tx.Exec(stmt); err != nil {
			return fmt.Errorf("migrate schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration: %w", err)
	}
	return nil
}

func (s *Store) AddServer(name, alias string) (Server, error) {
	name = strings.TrimSpace(name)
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return Server{}, errors.New("alias is required")
	}
	if name == "" {
		name = alias
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`INSERT INTO servers(name, alias, created_at) VALUES(?, ?, ?)
		 ON CONFLICT(alias) DO UPDATE SET name = excluded.name`,
		name, alias, now,
	); err != nil {
		return Server{}, fmt.Errorf("add server: %w", err)
	}
	return s.serverByAliasLocked(alias)
}

func (s *Store) serverByAliasLocked(alias string) (Server, error) {
	var srv Server
	err := s.db.QueryRow(`SELECT id, name, alias FROM servers WHERE alias = ?`, alias).
		Scan(&srv.ID, &srv.Name, &srv.Alias)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNotFound
	}
	if err != nil {
		return Server{}, fmt.Errorf("get server by alias: %w", err)
	}
	return srv, nil
}

func (s *Store) ListServers() ([]Server, error) {
	rows, err := s.db.Query(`SELECT id, name, alias FROM servers ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list servers: %w", err)
	}
	defer func() { _ = rows.Close() }()

	servers := make([]Server, 0)
	for rows.Next() {
		var srv Server
		if err := rows.Scan(&srv.ID, &srv.Name, &srv.Alias); err != nil {
			return nil, fmt.Errorf("scan server: %w", err)
		}
		servers = append(servers, srv)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate servers: %w", err)
	}
	return servers, nil
}

func (s *Store) GetServer(id int64) (Server, error) {
	var srv Server
	err := s.db.QueryRow(`SELECT id, name, alias FROM servers WHERE id = ?`, id).
		Scan(&srv.ID, &srv.Name, &srv.Alias)
	if errors.Is(err, sql.ErrNoRows) {
		return Server{}, ErrNotFound
	}
	if err != nil {
		return Server{}, fmt.Errorf("get server: %w", err)
	}
	return srv, nil
}

func (s *Store) RemoveServer(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec(`DELETE FROM servers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("remove server: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("remove server rows: %w", err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SaveSnapshot stores a snapshot and returns its final ID. If the supplied ID
// already exists, a numeric suffix (-2, -3, ...) is added and snap.ID updated.
func (s *Store) SaveSnapshot(snap *model.Snapshot) (string, error) {
	if snap == nil {
		return "", errors.New("nil snapshot")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	base := strings.TrimSpace(snap.ID)
	if base == "" {
		base = time.Now().UTC().Format("20060102T150405.000Z")
	}
	id := base
	for i := 2; ; i++ {
		var exists int
		err := s.db.QueryRow(`SELECT 1 FROM snapshots WHERE id = ?`, id).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("check snapshot id: %w", err)
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}

	snap.ID = id
	data, err := json.Marshal(snap)
	if err != nil {
		return "", fmt.Errorf("marshal snapshot: %w", err)
	}

	partial := 0
	if snap.Partial {
		partial = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := s.db.Exec(
		`INSERT INTO snapshots(id, server, collected_at, status, partial, duration_ms, findings_count, data, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.ID,
		snap.Server,
		snap.CollectedAt.UTC().Format(time.RFC3339Nano),
		snap.Summary.Status,
		partial,
		snap.DurationMS,
		len(snap.Findings),
		string(data),
		now,
	); err != nil {
		return "", fmt.Errorf("insert snapshot: %w", err)
	}
	return snap.ID, nil
}

func (s *Store) GetSnapshot(id string) (*model.Snapshot, error) {
	var data string
	err := s.db.QueryRow(`SELECT data FROM snapshots WHERE id = ?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get snapshot: %w", err)
	}

	var snap model.Snapshot
	if err := json.Unmarshal([]byte(data), &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}
	return &snap, nil
}

func (s *Store) ListSnapshots(server string, limit int) ([]SnapshotMeta, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	server = strings.TrimSpace(server)
	query := `SELECT id, server, collected_at, status, partial, duration_ms, findings_count
	          FROM snapshots`
	args := []any{}
	if server != "" {
		query += ` WHERE server = ?`
		args = append(args, server)
	}
	query += ` ORDER BY collected_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	snapshots := make([]SnapshotMeta, 0)
	for rows.Next() {
		var meta SnapshotMeta
		var collected string
		var partial int
		if err := rows.Scan(
			&meta.ID,
			&meta.Server,
			&collected,
			&meta.Status,
			&partial,
			&meta.DurationMS,
			&meta.FindingsCount,
		); err != nil {
			return nil, fmt.Errorf("scan snapshot meta: %w", err)
		}
		meta.Partial = partial != 0
		meta.CollectedAt, err = time.Parse(time.RFC3339Nano, collected)
		if err != nil {
			return nil, fmt.Errorf("parse collected_at: %w", err)
		}
		snapshots = append(snapshots, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate snapshots: %w", err)
	}
	return snapshots, nil
}
