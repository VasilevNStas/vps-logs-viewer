// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/storage"
)

func FuzzServerNDJSON(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"handshake\",\"params\":{\"protocol\":\"0.1\",\"client\":\"fuzz\",\"client_version\":\"0.1\"}}\n"))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"version\"}\n"))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"rules.list\"}\n"))
	f.Add([]byte("{not-json\n[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"version\"}]\n\n"))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.add\",\"params\":{\"name\":\"Demo\",\"alias\":\"demo-vds\"}}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"server.list\"}\n"))
	f.Add([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"scan.start\",\"params\":{\"target\":\"demo-vds\",\"timeout\":\"1s\"}}\n"))

	store, err := storage.Open(":memory:")
	if err != nil {
		f.Fatalf("open store: %v", err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			f.Errorf("close store: %v", err)
		}
	}()

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 64*1024 {
			input = input[:64*1024]
		}
		srv := NewServer("fuzz-version", func(context.Context, string, time.Duration, func(string, int, int)) (*model.Snapshot, error) {
			return nil, errors.New("scan disabled in fuzz target")
		}, store)
		var out bytes.Buffer
		if err := srv.Serve(context.Background(), bytes.NewReader(input), &out); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		scanner := bufio.NewScanner(&out)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var msg map[string]json.RawMessage
			if err := json.Unmarshal(line, &msg); err != nil {
				t.Fatalf("output line is not JSON: %v: %s", err, line)
			}
			var version string
			if raw, ok := msg["jsonrpc"]; !ok || json.Unmarshal(raw, &version) != nil || version != "2.0" {
				t.Fatalf("output line has invalid jsonrpc: %s", line)
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatalf("scan output: %v", err)
		}
	})
}
