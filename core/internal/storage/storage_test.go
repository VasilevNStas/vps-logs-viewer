// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package storage

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/model"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, path
}

func TestServersCRUD(t *testing.T) {
	store, _ := openTestStore(t)

	servers, err := store.ListServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 0 {
		t.Fatalf("initial servers = %v, want empty", servers)
	}

	first, err := store.AddServer("My VPS", "demo-vds")
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == 0 || first.Name != "My VPS" || first.Alias != "demo-vds" {
		t.Fatalf("unexpected first server: %+v", first)
	}

	// Same alias updates the name and keeps the ID (idempotent by alias).
	again, err := store.AddServer("Renamed", "demo-vds")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID || again.Name != "Renamed" {
		t.Fatalf("upsert server = %+v, want id %d name Renamed", again, first.ID)
	}

	second, err := store.AddServer("", "other-vds")
	if err != nil {
		t.Fatal(err)
	}
	if second.Name != "other-vds" {
		t.Fatalf("default name = %q, want alias", second.Name)
	}

	if _, err := store.AddServer("x", " "); err == nil {
		t.Fatal("expected error for empty alias")
	}

	servers, err = store.ListServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0].Alias != "demo-vds" || servers[1].Alias != "other-vds" {
		t.Fatalf("servers = %+v", servers)
	}

	got, err := store.GetServer(second.ID)
	if err != nil || got.Alias != "other-vds" {
		t.Fatalf("GetServer = %+v, %v", got, err)
	}
	if _, err := store.GetServer(999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetServer missing err = %v, want ErrNotFound", err)
	}

	if err := store.RemoveServer(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveServer(first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove missing err = %v, want ErrNotFound", err)
	}
}

func TestSnapshotsPersistListAndCollide(t *testing.T) {
	store, path := openTestStore(t)

	t1 := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	snap1 := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "snap-1",
		Server:        "demo-vds",
		CollectedAt:   t1,
		DurationMS:    123,
		Partial:       true,
		Findings:      []model.Finding{{RuleID: "r1", Severity: "low", Title: "test"}},
		Summary:       model.Summary{Status: "attention"},
	}
	id1, err := store.SaveSnapshot(snap1)
	if err != nil {
		t.Fatal(err)
	}
	if id1 != "snap-1" || snap1.ID != "snap-1" {
		t.Fatalf("first id = %q, snap.ID = %q", id1, snap1.ID)
	}

	snap2 := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "snap-1",
		Server:        "other-vds",
		CollectedAt:   t2,
		Summary:       model.Summary{Status: "ok"},
	}
	id2, err := store.SaveSnapshot(snap2)
	if err != nil {
		t.Fatal(err)
	}
	if id2 != "snap-1-2" || snap2.ID != "snap-1-2" {
		t.Fatalf("collision id = %q, snap.ID = %q", id2, snap2.ID)
	}

	got, err := store.GetSnapshot("snap-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != "demo-vds" || !got.Partial || len(got.Findings) != 1 || got.DurationMS != 123 {
		t.Fatalf("stored snapshot = %+v", got)
	}
	if _, err := store.GetSnapshot("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing snapshot err = %v, want ErrNotFound", err)
	}

	all, err := store.ListSnapshots("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != "snap-1-2" || all[1].ID != "snap-1" {
		t.Fatalf("all snapshots = %+v", all)
	}
	if all[1].FindingsCount != 1 || !all[1].Partial || all[1].Status != "attention" {
		t.Fatalf("snapshot meta = %+v", all[1])
	}
	if !all[1].CollectedAt.Equal(t1) {
		t.Fatalf("collected_at = %v, want %v", all[1].CollectedAt, t1)
	}

	filtered, err := store.ListSnapshots("other-vds", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 1 || filtered[0].ID != "snap-1-2" {
		t.Fatalf("filtered snapshots = %+v", filtered)
	}

	limited, err := store.ListSnapshots("", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 1 || limited[0].ID != "snap-1-2" {
		t.Fatalf("limited snapshots = %+v", limited)
	}

	// Reopen the same file to prove persistence across process restarts.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()

	persisted, err := reopened.GetSnapshot("snap-1")
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Server != "demo-vds" {
		t.Fatalf("persisted snapshot = %+v", persisted)
	}
}

func TestInMemoryAndPathHelpers(t *testing.T) {
	store, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.AddServer("mem", "mem-vds"); err != nil {
		t.Fatalf("AddServer on memory DB: %v", err)
	}

	t.Setenv("VPSLV_DB", "/tmp/custom-vpslv.db")
	got, err := ResolvePath()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/tmp/custom-vpslv.db" {
		t.Fatalf("ResolvePath = %q", got)
	}

	t.Setenv("VPSLV_DB", "")
	def, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(filepath.ToSlash(def), "vps-logs-viewer/vpslv.db") {
		t.Fatalf("DefaultPath = %q", def)
	}

	if _, err := Open(" "); err == nil {
		t.Fatal("expected error for empty path")
	}
}
