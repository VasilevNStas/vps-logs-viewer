// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/rules"
	"vps-logs-viewer/core/internal/storage"
)

type testMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type testConn struct {
	t          *testing.T
	inW        net.Conn
	outR       net.Conn
	outW       net.Conn
	reader     *bufio.Reader
	cancel     context.CancelFunc
	done       chan error
	store      *storage.Store
	closeStore bool
	closeFn    sync.Once
}

func newTestConn(t *testing.T, scanFn ScanFunc) *testConn {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "rpc-test.db"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	return newTestConnWithStore(t, scanFn, store, true)
}

func newTestConnWithStore(t *testing.T, scanFn ScanFunc, store *storage.Store, closeStore bool) *testConn {
	t.Helper()
	inR, inW := net.Pipe()
	outR, outW := net.Pipe()
	srv := NewServer("test-version", scanFn, store)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW)
	}()
	c := &testConn{
		t:          t,
		inW:        inW,
		outR:       outR,
		outW:       outW,
		reader:     bufio.NewReader(outR),
		cancel:     cancel,
		done:       done,
		store:      store,
		closeStore: closeStore,
	}
	t.Cleanup(c.close)
	return c
}

func (c *testConn) close() {
	c.closeFn.Do(func() {
		c.cancel()
		_ = c.inW.Close()
		_ = c.outR.Close()
		select {
		case <-c.done:
		case <-time.After(2 * time.Second):
			c.t.Errorf("rpc server did not stop")
		}
		_ = c.outW.Close()
		if c.closeStore && c.store != nil {
			if err := c.store.Close(); err != nil {
				c.t.Errorf("close store: %v", err)
			}
		}
	})
}

func (c *testConn) sendRaw(line string) {
	c.t.Helper()
	_ = c.inW.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c.inW, line+"\n"); err != nil {
		c.t.Fatalf("write request: %v", err)
	}
}

func (c *testConn) read() testMessage {
	c.t.Helper()
	_ = c.outR.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := c.reader.ReadString('\n')
	if err != nil {
		c.t.Fatalf("read message: %v", err)
	}
	var msg testMessage
	if err := json.Unmarshal([]byte(line), &msg); err != nil {
		c.t.Fatalf("decode message %q: %v", line, err)
	}
	if msg.JSONRPC != "2.0" {
		c.t.Fatalf("jsonrpc = %q, want 2.0 (message %s)", msg.JSONRPC, line)
	}
	return msg
}

func decodeRaw[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode result %s: %v", raw, err)
	}
	return v
}

func (c *testConn) readResult(id string) testMessage {
	c.t.Helper()
	msg := c.read()
	if msg.Method != "" {
		c.t.Fatalf("expected response for id %s, got notification %s", id, msg.Method)
	}
	if string(msg.ID) != id {
		c.t.Fatalf("response id = %s, want %s", msg.ID, id)
	}
	if msg.Error != nil {
		c.t.Fatalf("unexpected rpc error: %+v", msg.Error)
	}
	return msg
}

func (c *testConn) readError(id string) *rpcError {
	c.t.Helper()
	msg := c.read()
	if msg.Method != "" {
		c.t.Fatalf("expected error response for id %s, got notification %s", id, msg.Method)
	}
	if string(msg.ID) != id {
		c.t.Fatalf("error response id = %s, want %s", msg.ID, id)
	}
	if msg.Error == nil {
		c.t.Fatalf("expected rpc error for id %s, got result %s", id, msg.Result)
	}
	return msg.Error
}

func (c *testConn) readUntilFinished() scanFinishedParams {
	c.t.Helper()
	for {
		msg := c.read()
		if msg.Method == "scan.progress" {
			continue
		}
		if msg.Method != "scan.finished" {
			c.t.Fatalf("unexpected message while waiting for scan: method=%q error=%+v", msg.Method, msg.Error)
		}
		return decodeRaw[scanFinishedParams](c.t, msg.Params)
	}
}

func simpleScanFn(snapshotID string) ScanFunc {
	return func(ctx context.Context, target string, timeout time.Duration, progress func(string, int, int)) (*model.Snapshot, error) {
		return &model.Snapshot{
			SchemaVersion: model.SchemaVersion,
			ID:            snapshotID,
			Server:        target,
			CollectedAt:   time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC),
			Findings:      []model.Finding{{RuleID: "r1", Severity: "medium", Title: "test"}},
			Summary:       model.Summary{Status: "attention", Counts: map[string]int{"medium": 1}},
		}, nil
	}
}

func TestHandshakeVersionRulesAndProtocolErrors(t *testing.T) {
	c := newTestConn(t, func(context.Context, string, time.Duration, func(string, int, int)) (*model.Snapshot, error) {
		return nil, errors.New("scan should not be called")
	})

	c.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"handshake","params":{"protocol":"0.1","client":"test","client_version":"0.0"}}`)
	hsMsg := c.readResult("1")
	hs := decodeRaw[handshakeResult](t, hsMsg.Result)
	if hs.Protocol != ProtocolVersion || hs.CoreVersion != "test-version" || hs.SchemaVersion != model.SchemaVersion {
		t.Fatalf("unexpected handshake: %+v", hs)
	}
	if !hs.Capabilities["scan"] || !hs.Capabilities["redaction"] || !hs.Capabilities["persistence"] || !hs.Capabilities["diff"] || hs.Capabilities["llm"] {
		t.Fatalf("unexpected capabilities: %+v", hs.Capabilities)
	}
	if len(hs.Methods) != len(supportedMethods) {
		t.Fatalf("methods = %v, want %v", hs.Methods, supportedMethods)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"rules.list"}`)
	rulesRes := decodeRaw[rulesListResult](t, c.readResult("2").Result)
	metas, err := rules.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	if len(rulesRes.Rules) != len(metas) {
		t.Fatalf("rules count = %d, want %d", len(rulesRes.Rules), len(metas))
	}

	c.sendRaw(`{"jsonrpc":"2.0","method":"rules.list"}`)
	c.sendRaw(`{"jsonrpc":"2.0","id":"abc","method":"version"}`)
	msg := c.read()
	if msg.Method != "" {
		t.Fatalf("notification produced a response: %+v", msg)
	}
	if string(msg.ID) != `"abc"` {
		t.Fatalf("string id was not echoed: %s", msg.ID)
	}
	ver := decodeRaw[versionResult](t, msg.Result)
	if ver.CoreVersion != "test-version" || ver.Protocol != ProtocolVersion || ver.SchemaVersion != model.SchemaVersion {
		t.Fatalf("unexpected version: %+v", ver)
	}

	c.sendRaw(`{`)
	parseErr := c.readError("null")
	if parseErr.Code != CodeParseError {
		t.Fatalf("parse error code = %d, want %d", parseErr.Code, CodeParseError)
	}

	c.sendRaw(`[{"jsonrpc":"2.0","id":9,"method":"version"}]`)
	if e := c.readError("null"); e.Code != CodeInvalidRequest {
		t.Fatalf("batch error code = %d, want %d", e.Code, CodeInvalidRequest)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"nope"}`)
	if e := c.readError("4"); e.Code != CodeMethodNotFound {
		t.Fatalf("unknown method code = %d, want %d", e.Code, CodeMethodNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":5,"method":"version","params":"bad"}`)
	if e := c.readError("5"); e.Code != CodeInvalidParams {
		t.Fatalf("invalid params code = %d, want %d", e.Code, CodeInvalidParams)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"handshake","params":{"protocol":"9.9","client":"test","client_version":"0.0"}}`)
	protoErr := c.readError("6")
	if protoErr.Code != CodeValidation {
		t.Fatalf("unsupported protocol code = %d, want %d", protoErr.Code, CodeValidation)
	}
	data, ok := protoErr.Data.(map[string]any)
	if !ok {
		t.Fatalf("unsupported protocol data = %#v", protoErr.Data)
	}
	if supported, _ := data["supported"].([]any); len(supported) != 1 || supported[0] != ProtocolVersion {
		t.Fatalf("supported protocols = %#v", data["supported"])
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":7,"method":"handshake","params":{}}`)
	if e := c.readError("7"); e.Code != CodeValidation {
		t.Fatalf("missing protocol code = %d, want %d", e.Code, CodeValidation)
	}
}

func testSnapshot() *model.Snapshot {
	return &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "20261228T000000Z",
		Server:        "demo-vds",
		CollectedAt:   time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
		Facts: model.Facts{
			OpenPorts: []model.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true}},
		},
		Events: []model.Event{{
			Kind:     "ssh_login_failed",
			SourceIP: "203.0.113.9",
			Message:  "from 203.0.113.9 key ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake",
		}},
		Findings: []model.Finding{
			{RuleID: "security_updates_pending", Severity: "medium", Title: "Updates 203.0.113.9", Summary: "summary"},
			{RuleID: "auth_log_unreadable", Severity: "low", Title: "Auth log", Summary: "summary"},
		},
		Summary: model.Summary{
			Status: "attention",
			Counts: map[string]int{"critical": 0, "high": 0, "medium": 1, "low": 1, "info": 0},
			Events: 1,
		},
	}
}

func TestScanFlowRedactionFiltersAndSnapshotCollision(t *testing.T) {
	var callsMu sync.Mutex
	var calls int
	scanFn := func(ctx context.Context, target string, timeout time.Duration, progress func(string, int, int)) (*model.Snapshot, error) {
		callsMu.Lock()
		calls++
		callsMu.Unlock()
		progress("system", 1, 12)
		progress("users", 2, 12)
		snap := testSnapshot()
		snap.Server = target
		return snap, nil
	}
	c := newTestConn(t, scanFn)

	c.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"scan.start","params":{"target":"demo-vds","redact":true,"timeout":"5s"}}`)
	start := decodeRaw[scanStartResult](t, c.readResult("1").Result)
	if start.ScanID != "scan-1" || start.Status != "running" {
		t.Fatalf("unexpected scan.start result: %+v", start)
	}

	var finished scanFinishedParams
	progressCount := 0
	for {
		msg := c.read()
		switch msg.Method {
		case "scan.progress":
			p := decodeRaw[scanProgressParams](t, msg.Params)
			if p.ScanID != "scan-1" {
				t.Fatalf("progress scan_id = %q", p.ScanID)
			}
			progressCount++
			wantPercent := p.Done * 100 / p.Total
			if p.Percent != wantPercent {
				t.Fatalf("progress percent = %d, want %d", p.Percent, wantPercent)
			}
		case "scan.finished":
			finished = decodeRaw[scanFinishedParams](t, msg.Params)
			goto done
		default:
			t.Fatalf("unexpected message while waiting for scan: method=%q error=%+v", msg.Method, msg.Error)
		}
	}
done:
	if progressCount != 2 {
		t.Fatalf("progress notifications = %d, want 2", progressCount)
	}
	if finished.ScanID != "scan-1" || finished.SnapshotID != "20261228T000000Z" || finished.Summary.Status != "attention" {
		t.Fatalf("unexpected scan.finished: %+v", finished)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"snapshot.get","params":{"snapshot_id":"20261228T000000Z"}}`)
	got := decodeRaw[snapshotGetResult](t, c.readResult("2").Result)
	snap := got.Snapshot
	if snap == nil {
		t.Fatal("snapshot is nil")
	}
	if snap.Facts.OpenPorts[0].Address != "0.0.0.0" {
		t.Fatalf("loopback-ish address was redacted: %q", snap.Facts.OpenPorts[0].Address)
	}
	if snap.Events[0].SourceIP != "<ip>" {
		t.Fatalf("source_ip = %q, want <ip>", snap.Events[0].SourceIP)
	}
	if snap.Events[0].Message != "from <ip> key <ssh-key>" {
		t.Fatalf("message = %q", snap.Events[0].Message)
	}
	if snap.Findings[0].Title != "Updates <ip>" {
		t.Fatalf("finding title = %q, want Updates <ip>", snap.Findings[0].Title)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"finding.list","params":{"snapshot_id":"20261228T000000Z","severity":"MEDIUM"}}`)
	filtered := decodeRaw[findingListResult](t, c.readResult("3").Result)
	if len(filtered.Findings) != 1 || filtered.Findings[0].RuleID != "security_updates_pending" {
		t.Fatalf("severity filter result = %+v", filtered.Findings)
	}
	if filtered.Summary.Status != "attention" {
		t.Fatalf("filtered summary = %+v", filtered.Summary)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"finding.list","params":{"snapshot_id":"20261228T000000Z","rule_id":"auth_log_unreadable"}}`)
	byRule := decodeRaw[findingListResult](t, c.readResult("4").Result)
	if len(byRule.Findings) != 1 || byRule.Findings[0].RuleID != "auth_log_unreadable" {
		t.Fatalf("rule filter result = %+v", byRule.Findings)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":5,"method":"finding.list","params":{"snapshot_id":"20261228T000000Z","severity":"bogus"}}`)
	if e := c.readError("5"); e.Code != CodeValidation {
		t.Fatalf("invalid severity code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"snapshot.get","params":{"snapshot_id":"missing"}}`)
	if e := c.readError("6"); e.Code != CodeSnapshotNotFound {
		t.Fatalf("missing snapshot code = %d, want %d", e.Code, CodeSnapshotNotFound)
	}

	// Starting the same target immediately after scan.finished must work:
	// the job is cleaned up before the notification is emitted.
	c.sendRaw(`{"jsonrpc":"2.0","id":7,"method":"scan.start","params":{"target":"demo-vds"}}`)
	start2 := decodeRaw[scanStartResult](t, c.readResult("7").Result)
	if start2.ScanID != "scan-2" {
		t.Fatalf("second scan_id = %q, want scan-2", start2.ScanID)
	}
	var finished2 scanFinishedParams
	for {
		msg := c.read()
		if msg.Method == "scan.progress" {
			continue
		}
		if msg.Method != "scan.finished" {
			t.Fatalf("unexpected message: method=%q error=%+v", msg.Method, msg.Error)
		}
		finished2 = decodeRaw[scanFinishedParams](t, msg.Params)
		break
	}
	if finished2.SnapshotID != "20261228T000000Z-2" {
		t.Fatalf("collision snapshot_id = %q, want 20261228T000000Z-2", finished2.SnapshotID)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":8,"method":"snapshot.get","params":{"snapshot_id":"20261228T000000Z-2"}}`)
	got2 := decodeRaw[snapshotGetResult](t, c.readResult("8").Result)
	if got2.Snapshot.Events[0].SourceIP != "203.0.113.9" {
		t.Fatalf("unredacted snapshot source_ip = %q", got2.Snapshot.Events[0].SourceIP)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":9,"method":"snapshot.get","params":{"snapshot_id":"20261228T000000Z"}}`)
	gotFirst := decodeRaw[snapshotGetResult](t, c.readResult("9").Result)
	if gotFirst.Snapshot.Events[0].SourceIP != "<ip>" {
		t.Fatalf("first snapshot was overwritten: source_ip = %q", gotFirst.Snapshot.Events[0].SourceIP)
	}

	callsMu.Lock()
	defer callsMu.Unlock()
	if calls != 2 {
		t.Fatalf("scanner calls = %d, want 2", calls)
	}
}

func TestScanErrorsCancelAndAlreadyRunning(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	scanFn := func(ctx context.Context, target string, timeout time.Duration, progress func(string, int, int)) (*model.Snapshot, error) {
		switch target {
		case "denied-vds":
			return nil, fmt.Errorf("SSH connection to %s failed: ssh %s: Permission denied (publickey).", target, target)
		case "slow-vds":
			once.Do(func() { close(started) })
			<-ctx.Done()
			return nil, ctx.Err()
		default:
			return &model.Snapshot{ID: "ok", SchemaVersion: model.SchemaVersion}, nil
		}
	}
	c := newTestConn(t, scanFn)

	c.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"scan.start","params":{"target":"denied-vds"}}`)
	start := decodeRaw[scanStartResult](t, c.readResult("1").Result)
	if start.ScanID != "scan-1" {
		t.Fatalf("scan_id = %q", start.ScanID)
	}
	failMsg := c.read()
	if failMsg.Method != "scan.failed" {
		t.Fatalf("expected scan.failed, got method=%q error=%+v", failMsg.Method, failMsg.Error)
	}
	failed := decodeRaw[scanFailedParams](t, failMsg.Params)
	if failed.ScanID != "scan-1" || failed.Error.Code != CodeSSHAuthFailed {
		t.Fatalf("unexpected scan.failed: %+v", failed)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"scan.start","params":{"target":"bad target"}}`)
	if e := c.readError("2"); e.Code != CodeValidation {
		t.Fatalf("invalid target code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"scan.start","params":{"target":"ok-vds","timeout":"soon"}}`)
	if e := c.readError("3"); e.Code != CodeValidation {
		t.Fatalf("invalid timeout code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"scan.start"}`)
	if e := c.readError("4"); e.Code != CodeValidation {
		t.Fatalf("missing target code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":5,"method":"scan.cancel","params":{"scan_id":"scan-404"}}`)
	if e := c.readError("5"); e.Code != CodeScanNotFound {
		t.Fatalf("unknown scan cancel code = %d, want %d", e.Code, CodeScanNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"scan.start","params":{"target":"slow-vds"}}`)
	start2 := decodeRaw[scanStartResult](t, c.readResult("6").Result)
	if start2.ScanID != "scan-2" {
		t.Fatalf("scan_id = %q, want scan-2", start2.ScanID)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("slow scan did not start")
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":7,"method":"scan.start","params":{"target":"slow-vds"}}`)
	dupErr := c.readError("7")
	if dupErr.Code != CodeScanAlreadyRunning {
		t.Fatalf("duplicate target code = %d, want %d", dupErr.Code, CodeScanAlreadyRunning)
	}
	if data, ok := dupErr.Data.(map[string]any); !ok || data["scan_id"] != "scan-2" {
		t.Fatalf("duplicate target data = %#v", dupErr.Data)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":8,"method":"scan.cancel","params":{"scan_id":"scan-2"}}`)
	cancelRes := decodeRaw[scanCancelResult](t, c.readResult("8").Result)
	if cancelRes.ScanID != "scan-2" || cancelRes.Status != "cancelling" {
		t.Fatalf("unexpected cancel result: %+v", cancelRes)
	}
	cancelMsg := c.read()
	if cancelMsg.Method != "scan.failed" {
		t.Fatalf("expected scan.failed after cancel, got method=%q error=%+v", cancelMsg.Method, cancelMsg.Error)
	}
	cancelled := decodeRaw[scanFailedParams](t, cancelMsg.Params)
	if cancelled.ScanID != "scan-2" || cancelled.Error.Code != CodeScanCancelled || !strings.Contains(cancelled.Error.Message, "cancelled") {
		t.Fatalf("unexpected cancelled notification: %+v", cancelled)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":9,"method":"scan.cancel","params":{"scan_id":"scan-2"}}`)
	if e := c.readError("9"); e.Code != CodeScanNotFound {
		t.Fatalf("cancel finished scan code = %d, want %d", e.Code, CodeScanNotFound)
	}
}

func TestServersAndSnapshotList(t *testing.T) {
	c := newTestConn(t, simpleScanFn("persist-1"))

	c.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"server.list"}`)
	empty := decodeRaw[serverListResult](t, c.readResult("1").Result)
	if len(empty.Servers) != 0 {
		t.Fatalf("initial servers = %+v", empty.Servers)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"server.add","params":{"alias":"bad alias"}}`)
	if e := c.readError("2"); e.Code != CodeValidation {
		t.Fatalf("invalid alias code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"server.add","params":{"name":"Demo VPS","alias":"demo-vds"}}`)
	srv := decodeRaw[storage.Server](t, c.readResult("3").Result)
	if srv.ID != 1 || srv.Name != "Demo VPS" || srv.Alias != "demo-vds" {
		t.Fatalf("server.add result = %+v", srv)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"server.add","params":{"name":"Demo Renamed","alias":"demo-vds"}}`)
	srv2 := decodeRaw[storage.Server](t, c.readResult("4").Result)
	if srv2.ID != srv.ID || srv2.Name != "Demo Renamed" {
		t.Fatalf("server.add upsert = %+v", srv2)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":5,"method":"server.add","params":{"alias":"other-vds"}}`)
	srv3 := decodeRaw[storage.Server](t, c.readResult("5").Result)
	if srv3.ID == srv.ID || srv3.Name != "other-vds" || srv3.Alias != "other-vds" {
		t.Fatalf("server.add default name = %+v", srv3)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"server.list"}`)
	listed := decodeRaw[serverListResult](t, c.readResult("6").Result)
	if len(listed.Servers) != 2 || listed.Servers[0].Name != "Demo Renamed" || listed.Servers[1].Alias != "other-vds" {
		t.Fatalf("server.list = %+v", listed.Servers)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":7,"method":"scan.start","params":{"server_id":1}}`)
	start := decodeRaw[scanStartResult](t, c.readResult("7").Result)
	if start.ScanID != "scan-1" {
		t.Fatalf("scan_id = %q, want scan-1", start.ScanID)
	}
	finished := c.readUntilFinished()
	if finished.SnapshotID != "persist-1" || finished.Summary.Status != "attention" {
		t.Fatalf("scan.finished = %+v", finished)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":8,"method":"snapshot.list"}`)
	all := decodeRaw[snapshotListResult](t, c.readResult("8").Result)
	if len(all.Snapshots) != 1 {
		t.Fatalf("snapshot.list = %+v", all.Snapshots)
	}
	meta := all.Snapshots[0]
	if meta.ID != "persist-1" || meta.Server != "demo-vds" || meta.Status != "attention" || meta.FindingsCount != 1 {
		t.Fatalf("snapshot meta = %+v", meta)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":9,"method":"snapshot.list","params":{"server_id":1}}`)
	byID := decodeRaw[snapshotListResult](t, c.readResult("9").Result)
	if len(byID.Snapshots) != 1 || byID.Snapshots[0].ID != "persist-1" {
		t.Fatalf("snapshot.list by server_id = %+v", byID.Snapshots)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":10,"method":"snapshot.list","params":{"server":"other-vds"}}`)
	other := decodeRaw[snapshotListResult](t, c.readResult("10").Result)
	if len(other.Snapshots) != 0 {
		t.Fatalf("snapshot.list other = %+v", other.Snapshots)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":11,"method":"snapshot.list","params":{"server_id":999}}`)
	if e := c.readError("11"); e.Code != CodeProfileNotFound {
		t.Fatalf("snapshot.list missing server code = %d, want %d", e.Code, CodeProfileNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":12,"method":"snapshot.list","params":{"limit":101}}`)
	if e := c.readError("12"); e.Code != CodeValidation {
		t.Fatalf("snapshot.list bad limit code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":13,"method":"scan.start","params":{"server_id":999}}`)
	if e := c.readError("13"); e.Code != CodeProfileNotFound {
		t.Fatalf("scan.start missing server code = %d, want %d", e.Code, CodeProfileNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":14,"method":"server.remove","params":{"id":1}}`)
	removed := decodeRaw[serverRemoveResult](t, c.readResult("14").Result)
	if !removed.Removed {
		t.Fatalf("server.remove = %+v", removed)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":15,"method":"server.remove","params":{"id":1}}`)
	if e := c.readError("15"); e.Code != CodeProfileNotFound {
		t.Fatalf("server.remove missing code = %d, want %d", e.Code, CodeProfileNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":16,"method":"server.list"}`)
	remaining := decodeRaw[serverListResult](t, c.readResult("16").Result)
	if len(remaining.Servers) != 1 || remaining.Servers[0].Alias != "other-vds" {
		t.Fatalf("server.list after remove = %+v", remaining.Servers)
	}
}

func TestDiffGet(t *testing.T) {
	c := newTestConn(t, simpleScanFn("unused"))

	base := testSnapshot()
	base.ID = "diff-base"
	base.Findings = []model.Finding{
		{RuleID: "security_updates_pending", Severity: "medium", Title: "Updates", Summary: "updates", Evidence: []string{"3"}},
		{RuleID: "auth_log_unreadable", Severity: "low", Title: "Auth log", Summary: "unreadable"},
	}
	base.Summary = model.Summary{Status: "attention"}
	if _, err := c.store.SaveSnapshot(base); err != nil {
		t.Fatal(err)
	}

	next := testSnapshot()
	next.ID = "diff-next"
	next.Facts.OpenPorts = append(next.Facts.OpenPorts, model.Port{Protocol: "tcp", Address: "0.0.0.0", Port: 3306, Public: true})
	next.Findings = []model.Finding{
		{RuleID: "security_updates_pending", Severity: "high", Title: "Updates", Summary: "updates", Evidence: []string{"5"}},
		{RuleID: "risky_exposed_port", Severity: "high", Title: "Risky port", Summary: "3306"},
	}
	next.Summary = model.Summary{Status: "risk"}
	if _, err := c.store.SaveSnapshot(next); err != nil {
		t.Fatal(err)
	}

	other := testSnapshot()
	other.ID = "diff-other"
	other.Server = "other-vds"
	if _, err := c.store.SaveSnapshot(other); err != nil {
		t.Fatal(err)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"diff.get","params":{"new_snapshot_id":"diff-next"}}`)
	if e := c.readError("1"); e.Code != CodeValidation {
		t.Fatalf("missing base code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"diff.get","params":{"base_snapshot_id":"diff-base"}}`)
	if e := c.readError("2"); e.Code != CodeValidation {
		t.Fatalf("missing new code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"diff.get","params":{"base_snapshot_id":"missing","new_snapshot_id":"diff-next"}}`)
	if e := c.readError("3"); e.Code != CodeSnapshotNotFound {
		t.Fatalf("missing base snapshot code = %d, want %d", e.Code, CodeSnapshotNotFound)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":4,"method":"diff.get","params":{"base_snapshot_id":"diff-base","new_snapshot_id":"diff-other"}}`)
	if e := c.readError("4"); e.Code != CodeValidation {
		t.Fatalf("different servers code = %d, want %d", e.Code, CodeValidation)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":5,"method":"diff.get","params":{"base_snapshot_id":"diff-base","new_snapshot_id":"diff-next"}}`)
	got := decodeRaw[diffGetResult](t, c.readResult("5").Result)
	if got.Diff == nil {
		t.Fatal("diff is nil")
	}
	if got.Diff.BaseSnapshotID != "diff-base" || got.Diff.NewSnapshotID != "diff-next" || got.Diff.Server != "demo-vds" {
		t.Fatalf("unexpected diff ids: %+v", got.Diff)
	}
	if !got.Diff.Status.Changed || got.Diff.Status.Base != "attention" || got.Diff.Status.New != "risk" {
		t.Fatalf("unexpected diff status: %+v", got.Diff.Status)
	}
	if len(got.Diff.Findings.Added) != 1 || got.Diff.Findings.Added[0].RuleID != "risky_exposed_port" {
		t.Fatalf("diff added = %+v", got.Diff.Findings.Added)
	}
	if len(got.Diff.Findings.Removed) != 1 || got.Diff.Findings.Removed[0].RuleID != "auth_log_unreadable" {
		t.Fatalf("diff removed = %+v", got.Diff.Findings.Removed)
	}
	if len(got.Diff.Findings.Changed) != 1 || got.Diff.Findings.Changed[0].RuleID != "security_updates_pending" {
		t.Fatalf("diff changed = %+v", got.Diff.Findings.Changed)
	}
	foundPort := false
	for _, fact := range got.Diff.Facts {
		if fact.Category == "ports" && fact.Change == "added" && fact.Name == "tcp 3306 на 0.0.0.0" && fact.New == "открыт наружу" {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("missing added port in %+v", got.Diff.Facts)
	}

	c.sendRaw(`{"jsonrpc":"2.0","id":6,"method":"diff.get","params":{"base_snapshot_id":"diff-base","new_snapshot_id":"diff-base"}}`)
	same := decodeRaw[diffGetResult](t, c.readResult("6").Result)
	if same.Diff == nil || len(same.Diff.Facts) != 0 || len(same.Diff.Findings.Added) != 0 || len(same.Diff.Findings.Removed) != 0 || len(same.Diff.Findings.Changed) != 0 {
		t.Fatalf("unexpected self diff: %+v", same.Diff)
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist.db")
	store1, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c1 := newTestConnWithStore(t, simpleScanFn("restart-snap"), store1, false)

	c1.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"server.add","params":{"name":"Persisted VPS","alias":"demo-vds"}}`)
	srv := decodeRaw[storage.Server](t, c1.readResult("1").Result)
	if srv.ID != 1 {
		t.Fatalf("server id = %d", srv.ID)
	}
	c1.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"scan.start","params":{"server_id":1}}`)
	c1.readResult("2")
	finished := c1.readUntilFinished()
	if finished.SnapshotID != "restart-snap" {
		t.Fatalf("snapshot id = %q", finished.SnapshotID)
	}
	c1.close()
	if err := store1.Close(); err != nil {
		t.Fatal(err)
	}

	store2, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	c2 := newTestConnWithStore(t, simpleScanFn("should-not-run"), store2, true)

	c2.sendRaw(`{"jsonrpc":"2.0","id":1,"method":"server.list"}`)
	servers := decodeRaw[serverListResult](t, c2.readResult("1").Result)
	if len(servers.Servers) != 1 || servers.Servers[0].Alias != "demo-vds" || servers.Servers[0].Name != "Persisted VPS" {
		t.Fatalf("servers after restart = %+v", servers.Servers)
	}

	c2.sendRaw(`{"jsonrpc":"2.0","id":2,"method":"snapshot.list"}`)
	snapshots := decodeRaw[snapshotListResult](t, c2.readResult("2").Result)
	if len(snapshots.Snapshots) != 1 || snapshots.Snapshots[0].ID != "restart-snap" {
		t.Fatalf("snapshots after restart = %+v", snapshots.Snapshots)
	}

	c2.sendRaw(`{"jsonrpc":"2.0","id":3,"method":"snapshot.get","params":{"snapshot_id":"restart-snap"}}`)
	got := decodeRaw[snapshotGetResult](t, c2.readResult("3").Result)
	if got.Snapshot == nil || got.Snapshot.Server != "demo-vds" || got.Snapshot.ID != "restart-snap" {
		t.Fatalf("snapshot after restart = %+v", got.Snapshot)
	}
}
