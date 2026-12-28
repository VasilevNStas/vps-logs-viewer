// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// Package rpc implements the line-delimited JSON-RPC 2.0 protocol spoken by
// vpslv-core rpc over stdin/stdout (or an equivalent byte stream).
package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/storage"
)

const ProtocolVersion = "0.1"

const (
	CodeParseError         = -32700
	CodeInvalidRequest     = -32600
	CodeMethodNotFound     = -32601
	CodeInvalidParams      = -32602
	CodeInternalError      = -32603
	CodeSSHUnreachable     = -32000
	CodeSSHAuthFailed      = -32001
	CodeSSHHostKeyMismatch = -32002
	CodeProfileNotFound    = -32010
	CodeValidation         = -32011
	CodeSnapshotNotFound   = -32012
	CodeScanNotFound       = -32013
	CodeScanAlreadyRunning = -32020
	CodeScanCancelled      = -32021
)

var supportedMethods = []string{
	"handshake",
	"version",
	"rules.list",
	"server.list",
	"server.add",
	"server.remove",
	"scan.start",
	"scan.cancel",
	"snapshot.list",
	"snapshot.get",
	"finding.list",
	"diff.get",
}

// ScanFunc runs one read-only scan. It is injected so protocol tests can
// avoid SSH and real servers.
type ScanFunc func(ctx context.Context, target string, timeout time.Duration, progress func(probe string, done, total int)) (*model.Snapshot, error)

type scanJob struct {
	id     string
	target string
	cancel context.CancelFunc
}

type scanJobOptions struct {
	redact  bool
	timeout time.Duration
}

// Server handles JSON-RPC requests for one stdio session. Active scan jobs
// are in memory; server profiles and snapshots are persisted in store.
type Server struct {
	coreVersion string
	scanFn      ScanFunc
	store       *storage.Store

	out     io.Writer
	writeMu sync.Mutex

	mu            sync.Mutex
	jobs          map[string]*scanJob
	activeTargets map[string]string
	seq           uint64
}

func NewServer(coreVersion string, scanFn ScanFunc, store *storage.Store) *Server {
	if coreVersion == "" {
		coreVersion = "0.1.0-dev"
	}
	if scanFn == nil {
		scanFn = DefaultScan
	}
	return &Server{
		coreVersion:   coreVersion,
		scanFn:        scanFn,
		store:         store,
		jobs:          make(map[string]*scanJob),
		activeTargets: make(map[string]string),
	}
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message)
}

func newError(code int, message string, data any) *rpcError {
	return &rpcError{Code: code, Message: message, Data: data}
}

type outcome struct {
	result any
	err    *rpcError
	after  func()
}

// Serve reads line-delimited JSON-RPC requests from in and writes responses
// and scan notifications to out until in reaches EOF or ctx is cancelled.
// On exit any running scans are cancelled and waited for.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s.out = out

	rootCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		s.handleLine(rootCtx, line, &wg)
	}
	readErr := scanner.Err()

	cancel()
	wg.Wait()
	return readErr
}

func (s *Server) handleLine(ctx context.Context, line []byte, wg *sync.WaitGroup) {
	if len(line) > 0 && line[0] == '[' {
		s.writeResponse(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   newError(CodeInvalidRequest, "batch requests are not supported", nil),
		})
		return
	}

	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		s.writeResponse(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   newError(CodeParseError, "parse error: "+err.Error(), nil),
		})
		return
	}

	hasID := len(req.ID) > 0
	if req.JSONRPC != "2.0" || req.Method == "" {
		s.writeResponse(response{
			JSONRPC: "2.0",
			ID:      idOrNull(req.ID),
			Error:   newError(CodeInvalidRequest, "invalid request", nil),
		})
		return
	}

	out := s.dispatch(ctx, req, wg)
	if hasID {
		resp := response{JSONRPC: "2.0", ID: req.ID}
		if out.err != nil {
			resp.Error = out.err
		} else {
			resp.Result = out.result
		}
		s.writeResponse(resp)
	}
	if out.after != nil {
		out.after()
	}
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func (s *Server) dispatch(ctx context.Context, req request, wg *sync.WaitGroup) outcome {
	switch req.Method {
	case "handshake":
		return s.handleHandshake(req.Params)
	case "version":
		return s.handleVersion(req.Params)
	case "rules.list":
		return s.handleRulesList(req.Params)
	case "server.list":
		return s.handleServerList(req.Params)
	case "server.add":
		return s.handleServerAdd(req.Params)
	case "server.remove":
		return s.handleServerRemove(req.Params)
	case "scan.start":
		return s.handleScanStart(ctx, req.Params, wg)
	case "scan.cancel":
		return s.handleScanCancel(req.Params)
	case "snapshot.list":
		return s.handleSnapshotList(req.Params)
	case "snapshot.get":
		return s.handleSnapshotGet(req.Params)
	case "finding.list":
		return s.handleFindingList(req.Params)
	case "diff.get":
		return s.handleDiffGet(req.Params)
	default:
		return outcome{err: newError(CodeMethodNotFound, "method not found: "+req.Method, nil)}
	}
}

func (s *Server) writeResponse(resp response) {
	_ = s.writeJSON(resp)
}

func (s *Server) notify(method string, params any) {
	_ = s.writeJSON(notification{JSONRPC: "2.0", Method: method, Params: params})
}

func (s *Server) writeJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err = s.out.Write(append(data, '\n'))
	return err
}

func decodeParams(raw json.RawMessage, dst any) *rpcError {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return newError(CodeInvalidParams, "invalid params: "+err.Error(), nil)
	}
	return nil
}
