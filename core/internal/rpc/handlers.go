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

	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/redact"
	"vps-logs-viewer/core/internal/rules"
	"vps-logs-viewer/core/internal/scan"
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
			"persistence": false,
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
	Target  string `json:"target"`
	Redact  bool   `json:"redact"`
	Timeout string `json:"timeout"`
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
	p.Target = strings.TrimSpace(p.Target)
	if err := transport.ValidateTarget(p.Target); err != nil {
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
	if existing, ok := s.activeTargets[p.Target]; ok {
		s.mu.Unlock()
		return outcome{err: newError(CodeScanAlreadyRunning, "scan already running for target", map[string]any{
			"target":  p.Target,
			"scan_id": existing,
		})}
	}
	s.seq++
	id := fmt.Sprintf("scan-%d", s.seq)
	jobCtx, cancel := context.WithCancel(ctx)
	job := &scanJob{id: id, target: p.Target, cancel: cancel}
	s.jobs[id] = job
	s.activeTargets[p.Target] = id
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

	snapshotID := s.storeSnapshot(snap)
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

func (s *Server) storeSnapshot(snap *model.Snapshot) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	id := snap.ID
	if id == "" {
		s.seq++
		id = fmt.Sprintf("snap-%d", s.seq)
	}
	if _, exists := s.snapshots[id]; exists {
		base := id
		for i := 2; ; i++ {
			candidate := fmt.Sprintf("%s-%d", base, i)
			if _, ok := s.snapshots[candidate]; !ok {
				id = candidate
				break
			}
		}
	}
	snap.ID = id
	s.snapshots[id] = snap
	return id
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

	s.mu.Lock()
	snap, ok := s.snapshots[p.SnapshotID]
	s.mu.Unlock()
	if !ok {
		return outcome{err: newError(CodeSnapshotNotFound, "snapshot not found", map[string]any{"snapshot_id": p.SnapshotID})}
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

	s.mu.Lock()
	snap, ok := s.snapshots[p.SnapshotID]
	s.mu.Unlock()
	if !ok {
		return outcome{err: newError(CodeSnapshotNotFound, "snapshot not found", map[string]any{"snapshot_id": p.SnapshotID})}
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

func validSeverity(s string) bool {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return true
	default:
		return false
	}
}
