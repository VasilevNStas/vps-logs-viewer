// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"vps-logs-viewer/core/internal/diff"
	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/redact"
	"vps-logs-viewer/core/internal/rules"
	"vps-logs-viewer/core/internal/scan"
	"vps-logs-viewer/core/internal/storage"
	"vps-logs-viewer/core/internal/transport"
)

// DefaultScan runs a real scan using the system OpenSSH client.
func DefaultScan(ctx context.Context, target string, timeout time.Duration, progress func(probe string, done, total int)) (*model.Snapshot, error) {
	t := transport.NewSystemSSH(timeout)
	return scan.Run(ctx, t, scan.Options{
		Target:   target,
		Timeout:  timeout,
		Progress: progress,
	})
}

type handshakeParams struct {
	Protocol      string `json:"protocol"`
	Client        string `json:"client"`
	ClientVersion string `json:"client_version"`
}

type handshakeResult struct {
	Protocol      string          `json:"protocol"`
	CoreVersion   string          `json:"core_version"`
	SchemaVersion string          `json:"schema_version"`
	Capabilities  map[string]bool `json:"capabilities"`
	Methods       []string        `json:"methods"`
}

func (s *Server) handleHandshake(raw json.RawMessage) outcome {
	var p handshakeParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	if p.Protocol == "" {
		return outcome{err: newError(CodeValidation, "protocol is required", nil)}
	}
	if p.Protocol != ProtocolVersion {
		return outcome{err: newError(CodeValidation, "unsupported protocol version", map[string]any{
			"supported": []string{ProtocolVersion},
		})}
	}
	return outcome{result: handshakeResult{
		Protocol:      ProtocolVersion,
		CoreVersion:   s.coreVersion,
		SchemaVersion: model.SchemaVersion,
		Capabilities: map[string]bool{
			"scan":        true,
			"redaction":   true,
			"llm":         false,
			"persistence": true,
			"diff":        true,
		},
		Methods: supportedMethods,
	}}
}

type versionResult struct {
	CoreVersion   string `json:"core_version"`
	Protocol      string `json:"protocol"`
	SchemaVersion string `json:"schema_version"`
}

func (s *Server) handleVersion(raw json.RawMessage) outcome {
	var ignored struct{}
	if e := decodeParams(raw, &ignored); e != nil {
		return outcome{err: e}
	}
	return outcome{result: versionResult{
		CoreVersion:   s.coreVersion,
		Protocol:      ProtocolVersion,
		SchemaVersion: model.SchemaVersion,
	}}
}

type rulesListResult struct {
	Rules []rules.Meta `json:"rules"`
}

func (s *Server) handleRulesList(raw json.RawMessage) outcome {
	var ignored struct{}
	if e := decodeParams(raw, &ignored); e != nil {
		return outcome{err: e}
	}
	metas, err := rules.Metadata()
	if err != nil {
		return outcome{err: newError(CodeInternalError, err.Error(), nil)}
	}
	return outcome{result: rulesListResult{Rules: metas}}
}

type scanStartParams struct {
	ServerID int64  `json:"server_id"`
	Target   string `json:"target"`
	Redact   bool   `json:"redact"`
	Timeout  string `json:"timeout"`
}

type scanStartResult struct {
	ScanID string `json:"scan_id"`
	Status string `json:"status"`
}

func (s *Server) handleScanStart(ctx context.Context, raw json.RawMessage, wg *sync.WaitGroup) outcome {
	var p scanStartParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	if p.ServerID < 0 {
		return outcome{err: newError(CodeValidation, "server_id must be positive", nil)}
	}
	target := strings.TrimSpace(p.Target)
	if p.ServerID > 0 {
		srv, err := s.store.GetServer(p.ServerID)
		if errors.Is(err, storage.ErrNotFound) {
			return outcome{err: newError(CodeProfileNotFound, "server profile not found", map[string]any{"server_id": p.ServerID})}
		}
		if err != nil {
			return outcome{err: newError(CodeInternalError, err.Error(), nil)}
		}
		target = srv.Alias
	}
	if err := transport.ValidateTarget(target); err != nil {
		return outcome{err: newError(CodeValidation, err.Error(), nil)}
	}

	timeout := 10 * time.Second
	if v := strings.TrimSpace(p.Timeout); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return outcome{err: newError(CodeValidation, "invalid timeout", map[string]any{"timeout": p.Timeout})}
		}
		timeout = d
	}

	s.mu.Lock()
	if existing, ok := s.activeTargets[target]; ok {
		s.mu.Unlock()
		return outcome{err: newError(CodeScanAlreadyRunning, "scan already running for target", map[string]any{
			"target":  target,
			"scan_id": existing,
		})}
	}
	s.seq++
	id := fmt.Sprintf("scan-%d", s.seq)
	jobCtx, cancel := context.WithCancel(ctx)
	job := &scanJob{id: id, target: target, cancel: cancel}
	s.jobs[id] = job
	s.activeTargets[target] = id
	s.mu.Unlock()

	wg.Add(1)
	opts := scanJobOptions{redact: p.Redact, timeout: timeout}
	return outcome{
		result: scanStartResult{ScanID: id, Status: "running"},
		after: func() {
			go s.runScan(jobCtx, job, opts, wg)
		},
	}
}

type scanProgressParams struct {
	ScanID  string `json:"scan_id"`
	Probe   string `json:"probe"`
	Status  string `json:"status"`
	Done    int    `json:"done"`
	Total   int    `json:"total"`
	Percent int    `json:"percent"`
}

type scanFinishedParams struct {
	ScanID     string        `json:"scan_id"`
	SnapshotID string        `json:"snapshot_id"`
	Summary    model.Summary `json:"summary"`
}

type scanFailedParams struct {
	ScanID string   `json:"scan_id"`
	Error  rpcError `json:"error"`
}

func (s *Server) runScan(ctx context.Context, job *scanJob, opts scanJobOptions, wg *sync.WaitGroup) {
	defer wg.Done()

	cleaned := false
	cleanup := func() {
		if cleaned {
			return
		}
		cleaned = true
		job.cancel()
		s.finishJob(job)
	}
	defer cleanup()

	progress := func(probe string, done, total int) {
		percent := 0
		if total > 0 {
			percent = done * 100 / total
		}
		s.notify("scan.progress", scanProgressParams{
			ScanID:  job.id,
			Probe:   probe,
			Status:  "done",
			Done:    done,
			Total:   total,
			Percent: percent,
		})
	}

	snap, err := s.scanFn(ctx, job.target, opts.timeout, progress)
	if err != nil {
		code := classifyScanError(err)
		message := err.Error()
		if errors.Is(err, context.Canceled) {
			message = "scan cancelled"
		}
		cleanup()
		s.notify("scan.failed", scanFailedParams{
			ScanID: job.id,
			Error:  rpcError{Code: code, Message: message},
		})
		return
	}
	if snap == nil {
		cleanup()
		s.notify("scan.failed", scanFailedParams{
			ScanID: job.id,
			Error:  rpcError{Code: CodeInternalError, Message: "scan returned empty snapshot"},
		})
		return
	}
	if opts.redact {
		snap, err = redactSnapshot(snap)
		if err != nil {
			cleanup()
			s.notify("scan.failed", scanFailedParams{
				ScanID: job.id,
				Error:  rpcError{Code: CodeInternalError, Message: "redact snapshot: " + err.Error()},
			})
			return
		}
	}

	snapshotID, err := s.store.SaveSnapshot(snap)
	if err != nil {
		cleanup()
		s.notify("scan.failed", scanFailedParams{
			ScanID: job.id,
			Error:  rpcError{Code: CodeInternalError, Message: "save snapshot: " + err.Error()},
		})
		return
	}
	cleanup()
	s.notify("scan.finished", scanFinishedParams{
		ScanID:     job.id,
		SnapshotID: snapshotID,
		Summary:    snap.Summary,
	})
}

func (s *Server) finishJob(job *scanJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.jobs, job.id)
	if s.activeTargets[job.target] == job.id {
		delete(s.activeTargets, job.target)
	}
}

func redactSnapshot(snap *model.Snapshot) (*model.Snapshot, error) {
	data, err := json.Marshal(snap)
	if err != nil {
		return nil, err
	}
	data = redact.JSON(data)
	var out model.Snapshot
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func classifyScanError(err error) int {
	if errors.Is(err, context.Canceled) {
		return CodeScanCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return CodeSSHUnreachable
	}
	var ve *transport.ValidationError
	if errors.As(err, &ve) {
		return CodeValidation
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "evaluate rules"):
		return CodeInternalError
	case strings.Contains(msg, "host key"):
		return CodeSSHHostKeyMismatch
	case strings.Contains(msg, "permission denied"),
		strings.Contains(msg, "authentication"),
		strings.Contains(msg, "no supported methods"):
		return CodeSSHAuthFailed
	default:
		return CodeSSHUnreachable
	}
}

type scanCancelParams struct {
	ScanID string `json:"scan_id"`
}

type scanCancelResult struct {
	ScanID string `json:"scan_id"`
	Status string `json:"status"`
}

func (s *Server) handleScanCancel(raw json.RawMessage) outcome {
	var p scanCancelParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	p.ScanID = strings.TrimSpace(p.ScanID)
	if p.ScanID == "" {
		return outcome{err: newError(CodeValidation, "scan_id is required", nil)}
	}

	s.mu.Lock()
	job, ok := s.jobs[p.ScanID]
	s.mu.Unlock()
	if !ok {
		return outcome{err: newError(CodeScanNotFound, "scan not found", map[string]any{"scan_id": p.ScanID})}
	}
	return outcome{
		result: scanCancelResult{ScanID: p.ScanID, Status: "cancelling"},
		after:  job.cancel,
	}
}

type serverListResult struct {
	Servers []storage.Server `json:"servers"`
}

func (s *Server) handleServerList(raw json.RawMessage) outcome {
	var ignored struct{}
	if e := decodeParams(raw, &ignored); e != nil {
		return outcome{err: e}
	}
	servers, err := s.store.ListServers()
	if err != nil {
		return outcome{err: newError(CodeInternalError, err.Error(), nil)}
	}
	return outcome{result: serverListResult{Servers: servers}}
}

type serverAddParams struct {
	Name  string `json:"name"`
	Alias string `json:"alias"`
}

func (s *Server) handleServerAdd(raw json.RawMessage) outcome {
	var p serverAddParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	p.Alias = strings.TrimSpace(p.Alias)
	p.Name = strings.TrimSpace(p.Name)
	if err := transport.ValidateTarget(p.Alias); err != nil {
		return outcome{err: newError(CodeValidation, err.Error(), nil)}
	}
	if p.Name == "" {
		p.Name = p.Alias
	}
	srv, err := s.store.AddServer(p.Name, p.Alias)
	if err != nil {
		return outcome{err: newError(CodeInternalError, err.Error(), nil)}
	}
	return outcome{result: srv}
}

type serverRemoveParams struct {
	ID int64 `json:"id"`
}

type serverRemoveResult struct {
	Removed bool `json:"removed"`
}

func (s *Server) handleServerRemove(raw json.RawMessage) outcome {
	var p serverRemoveParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	if p.ID <= 0 {
		return outcome{err: newError(CodeValidation, "id must be positive", nil)}
	}
	if err := s.store.RemoveServer(p.ID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return outcome{err: newError(CodeProfileNotFound, "server profile not found", map[string]any{"id": p.ID})}
		}
		return outcome{err: newError(CodeInternalError, err.Error(), nil)}
	}
	return outcome{result: serverRemoveResult{Removed: true}}
}

type snapshotListParams struct {
	Server   string `json:"server"`
	ServerID int64  `json:"server_id"`
	Limit    int    `json:"limit"`
}

type snapshotListResult struct {
	Snapshots []storage.SnapshotMeta `json:"snapshots"`
}

func (s *Server) handleSnapshotList(raw json.RawMessage) outcome {
	var p snapshotListParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	if p.ServerID < 0 {
		return outcome{err: newError(CodeValidation, "server_id must be positive", nil)}
	}
	if p.Limit < 0 || p.Limit > 100 {
		return outcome{err: newError(CodeValidation, "limit must be between 0 and 100", nil)}
	}

	filter := strings.TrimSpace(p.Server)
	if p.ServerID > 0 {
		srv, err := s.store.GetServer(p.ServerID)
		if errors.Is(err, storage.ErrNotFound) {
			return outcome{err: newError(CodeProfileNotFound, "server profile not found", map[string]any{"server_id": p.ServerID})}
		}
		if err != nil {
			return outcome{err: newError(CodeInternalError, err.Error(), nil)}
		}
		filter = srv.Alias
	}
	if filter != "" {
		if err := transport.ValidateTarget(filter); err != nil {
			return outcome{err: newError(CodeValidation, err.Error(), nil)}
		}
	}

	snapshots, err := s.store.ListSnapshots(filter, p.Limit)
	if err != nil {
		return outcome{err: newError(CodeInternalError, err.Error(), nil)}
	}
	return outcome{result: snapshotListResult{Snapshots: snapshots}}
}

func (s *Server) snapshotByID(id string) (*model.Snapshot, *rpcError) {
	snap, err := s.store.GetSnapshot(id)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, newError(CodeSnapshotNotFound, "snapshot not found", map[string]any{"snapshot_id": id})
	}
	if err != nil {
		return nil, newError(CodeInternalError, err.Error(), nil)
	}
	return snap, nil
}

type snapshotGetParams struct {
	SnapshotID string `json:"snapshot_id"`
}

type snapshotGetResult struct {
	Snapshot *model.Snapshot `json:"snapshot"`
}

func (s *Server) handleSnapshotGet(raw json.RawMessage) outcome {
	var p snapshotGetParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	p.SnapshotID = strings.TrimSpace(p.SnapshotID)
	if p.SnapshotID == "" {
		return outcome{err: newError(CodeValidation, "snapshot_id is required", nil)}
	}

	snap, rpcErr := s.snapshotByID(p.SnapshotID)
	if rpcErr != nil {
		return outcome{err: rpcErr}
	}
	return outcome{result: snapshotGetResult{Snapshot: snap}}
}

type findingListParams struct {
	SnapshotID string `json:"snapshot_id"`
	Severity   string `json:"severity"`
	RuleID     string `json:"rule_id"`
}

type findingListResult struct {
	Findings []model.Finding `json:"findings"`
	Summary  model.Summary   `json:"summary"`
}

func (s *Server) handleFindingList(raw json.RawMessage) outcome {
	var p findingListParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	p.SnapshotID = strings.TrimSpace(p.SnapshotID)
	if p.SnapshotID == "" {
		return outcome{err: newError(CodeValidation, "snapshot_id is required", nil)}
	}
	severity := strings.ToLower(strings.TrimSpace(p.Severity))
	if severity != "" && !validSeverity(severity) {
		return outcome{err: newError(CodeValidation, "invalid severity", map[string]any{"severity": p.Severity})}
	}
	ruleID := strings.TrimSpace(p.RuleID)

	snap, rpcErr := s.snapshotByID(p.SnapshotID)
	if rpcErr != nil {
		return outcome{err: rpcErr}
	}

	findings := make([]model.Finding, 0, len(snap.Findings))
	for _, f := range snap.Findings {
		if severity != "" && strings.ToLower(f.Severity) != severity {
			continue
		}
		if ruleID != "" && f.RuleID != ruleID {
			continue
		}
		findings = append(findings, f)
	}
	return outcome{result: findingListResult{Findings: findings, Summary: snap.Summary}}
}

type diffGetParams struct {
	BaseSnapshotID string `json:"base_snapshot_id"`
	NewSnapshotID  string `json:"new_snapshot_id"`
}

type diffGetResult struct {
	Diff *diff.Result `json:"diff"`
}

func (s *Server) handleDiffGet(raw json.RawMessage) outcome {
	var p diffGetParams
	if e := decodeParams(raw, &p); e != nil {
		return outcome{err: e}
	}
	p.BaseSnapshotID = strings.TrimSpace(p.BaseSnapshotID)
	p.NewSnapshotID = strings.TrimSpace(p.NewSnapshotID)
	if p.BaseSnapshotID == "" {
		return outcome{err: newError(CodeValidation, "base_snapshot_id is required", nil)}
	}
	if p.NewSnapshotID == "" {
		return outcome{err: newError(CodeValidation, "new_snapshot_id is required", nil)}
	}

	base, rpcErr := s.snapshotByID(p.BaseSnapshotID)
	if rpcErr != nil {
		return outcome{err: rpcErr}
	}
	next, rpcErr := s.snapshotByID(p.NewSnapshotID)
	if rpcErr != nil {
		return outcome{err: rpcErr}
	}

	result, err := diff.Compare(base, next)
	if err != nil {
		if errors.Is(err, diff.ErrServerMismatch) {
			return outcome{err: newError(CodeValidation, err.Error(), nil)}
		}
		return outcome{err: newError(CodeInternalError, "diff snapshots: "+err.Error(), nil)}
	}
	return outcome{result: diffGetResult{Diff: result}}
}

func validSeverity(s string) bool {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return true
	default:
		return false
	}
}
