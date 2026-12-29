// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/diff"
	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/storage"
)

var testBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vpslv-core-e2e-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create temp dir:", err)
		os.Exit(1)
	}
	name := "vpslv-core"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	testBinary = filepath.Join(dir, name)
	build := exec.Command("go", "build", "-o", testBinary, ".")
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintln(os.Stderr, "build vpslv-core:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func runCLI(t *testing.T, env map[string]string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	return runCLIAt(t, testBinary, env, stdin, args...)
}

func runCLIAt(t *testing.T, binary string, env map[string]string, stdin string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = mergedEnv(env)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("CLI %v timed out: %v", args, ctx.Err())
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run CLI %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func mergedEnv(overrides map[string]string) []string {
	env := os.Environ()
	for key, value := range overrides {
		prefix := key + "="
		filtered := env[:0]
		for _, entry := range env {
			if !strings.HasPrefix(entry, prefix) {
				filtered = append(filtered, entry)
			}
		}
		env = append(filtered, prefix+value)
	}
	return env
}

func TestCLIVersion(t *testing.T) {
	stdout, stderr, code := runCLI(t, nil, "", "version")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}
	if !strings.HasPrefix(stdout, "vpslv-core ") || !strings.Contains(stdout, "(schema 0.1)") {
		t.Fatalf("version output = %q", stdout)
	}
	if strings.TrimSpace(stdout) == "vpslv-core  (schema 0.1)" {
		t.Fatalf("version output has empty version: %q", stdout)
	}
}

func TestCLIVersionLdflagsInjection(t *testing.T) {
	const injected = "9.9.9-test"
	name := "vpslv-core-injected"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binary := filepath.Join(t.TempDir(), name)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-trimpath",
		"-ldflags", "-s -w -X main.version="+injected, "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build with ldflags: %v\n%s", err, out)
	}

	stdout, stderr, code := runCLIAt(t, binary, nil, "", "version")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}
	want := "vpslv-core " + injected + " (schema 0.1)\n"
	if stdout != want {
		t.Fatalf("version output = %q, want %q", stdout, want)
	}
}

func TestCLIHelpAndNoArgs(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help"} {
		stdout, stderr, code := runCLI(t, nil, "", arg)
		if code != 0 {
			t.Fatalf("%s: exit code = %d, stderr = %q", arg, code, stderr)
		}
		if stdout != "" {
			t.Fatalf("%s: stdout = %q, want empty", arg, stdout)
		}
		for _, want := range []string{"Использование:", "vpslv-core scan", "vpslv-core diff", "vpslv-core rpc", "vpslv-core version"} {
			if !strings.Contains(stderr, want) {
				t.Fatalf("%s: usage missing %q:\n%s", arg, want, stderr)
			}
		}
	}

	stdout, stderr, code := runCLI(t, nil, "")
	if code != 2 {
		t.Fatalf("no args: exit code = %d, want 2", code)
	}
	if stdout != "" {
		t.Fatalf("no args: stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "Использование:") {
		t.Fatalf("no args: stderr = %q", stderr)
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	stdout, stderr, code := runCLI(t, nil, "", "bogus")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, `неизвестная команда: "bogus"`) || !strings.Contains(stderr, "Использование:") {
		t.Fatalf("stderr = %q", stderr)
	}
}

type rpcTestResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestCLIRPCHandshakeOverPipe(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"handshake","params":{"protocol":"0.1","client":"cli-e2e","client_version":"0.1"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"version"}`,
		`{"jsonrpc":"2.0","id":3,"method":"rules.list"}`,
	}, "\n") + "\n"
	stdout, stderr, code := runCLI(t, map[string]string{"VPSLV_DB": ":memory:"}, input, "rpc")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}

	scanner := bufio.NewScanner(strings.NewReader(stdout))
	var responses []rpcTestResponse
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var resp rpcTestResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("decode response %q: %v", line, err)
		}
		if resp.JSONRPC != "2.0" {
			t.Fatalf("jsonrpc = %q, want 2.0", resp.JSONRPC)
		}
		if resp.Error != nil {
			t.Fatalf("unexpected rpc error: %+v", resp.Error)
		}
		responses = append(responses, resp)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan stdout: %v", err)
	}
	if len(responses) != 3 {
		t.Fatalf("responses = %d, want 3: %s", len(responses), stdout)
	}

	var handshake struct {
		Protocol      string          `json:"protocol"`
		CoreVersion   string          `json:"core_version"`
		SchemaVersion string          `json:"schema_version"`
		Capabilities  map[string]bool `json:"capabilities"`
		Methods       []string        `json:"methods"`
	}
	if err := json.Unmarshal(responses[0].Result, &handshake); err != nil {
		t.Fatalf("decode handshake: %v", err)
	}
	if string(responses[0].ID) != "1" {
		t.Fatalf("handshake id = %s, want 1", responses[0].ID)
	}
	if handshake.Protocol != "0.1" || handshake.SchemaVersion != "0.1" || handshake.CoreVersion == "" {
		t.Fatalf("handshake = %+v", handshake)
	}
	if !handshake.Capabilities["scan"] || !handshake.Capabilities["redaction"] ||
		!handshake.Capabilities["persistence"] || !handshake.Capabilities["diff"] || handshake.Capabilities["llm"] {
		t.Fatalf("capabilities = %+v", handshake.Capabilities)
	}
	for _, method := range []string{"handshake", "version", "rules.list", "server.list", "server.add",
		"server.remove", "scan.start", "scan.cancel", "snapshot.list", "snapshot.get", "finding.list", "diff.get"} {
		found := false
		for _, got := range handshake.Methods {
			if got == method {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("handshake methods missing %q: %v", method, handshake.Methods)
		}
	}

	var version struct {
		CoreVersion   string `json:"core_version"`
		Protocol      string `json:"protocol"`
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(responses[1].Result, &version); err != nil {
		t.Fatalf("decode version: %v", err)
	}
	if version.CoreVersion != handshake.CoreVersion || version.Protocol != "0.1" || version.SchemaVersion != "0.1" {
		t.Fatalf("version = %+v, handshake core_version = %q", version, handshake.CoreVersion)
	}

	var rulesResult struct {
		Rules []struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			Title    string `json:"title"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(responses[2].Result, &rulesResult); err != nil {
		t.Fatalf("decode rules.list: %v", err)
	}
	if len(rulesResult.Rules) == 0 {
		t.Fatal("rules.list returned no rules")
	}
	foundRootRule := false
	for _, rule := range rulesResult.Rules {
		if rule.ID == "" || rule.Severity == "" || rule.Title == "" {
			t.Fatalf("incomplete rule metadata: %+v", rule)
		}
		if rule.ID == "ssh_root_login_enabled" {
			foundRootRule = true
		}
	}
	if !foundRootRule {
		t.Fatalf("rules.list missing ssh_root_login_enabled")
	}
}

func TestCLIScanRejectsInvalidTargetWithoutSSH(t *testing.T) {
	stdout, stderr, code := runCLI(t, map[string]string{"VPSLV_DB": ":memory:"}, "", "scan", "bad target")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if stdout != "" {
		t.Fatalf("stdout = %q, want empty", stdout)
	}
	if !strings.Contains(stderr, "invalid SSH target/alias") {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestCLIDiffFromPreparedDatabase(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cli-e2e.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	collected := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	base := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "base-snap",
		Server:        "demo-vds",
		CollectedAt:   collected,
		Facts: model.Facts{
			OpenPorts: []model.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true}},
		},
		Findings: []model.Finding{
			{RuleID: "security_updates_pending", Severity: "medium", Title: "Updates", Summary: "updates"},
		},
		Summary: model.Summary{Status: "attention", Counts: map[string]int{"medium": 1}},
	}
	if _, err := store.SaveSnapshot(base); err != nil {
		t.Fatalf("save base: %v", err)
	}
	next := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "next-snap",
		Server:        "demo-vds",
		CollectedAt:   collected.Add(time.Hour),
		Facts: model.Facts{
			OpenPorts: []model.Port{
				{Protocol: "tcp", Address: "0.0.0.0", Port: 3306, Public: true},
				{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true},
			},
		},
		Findings: []model.Finding{
			{RuleID: "risky_exposed_port", Severity: "high", Title: "Database exposed", Summary: "3306"},
		},
		Summary: model.Summary{Status: "risk", Counts: map[string]int{"high": 1}},
	}
	if _, err := store.SaveSnapshot(next); err != nil {
		t.Fatalf("save next: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	stdout, stderr, code := runCLI(t, map[string]string{"VPSLV_DB": dbPath}, "", "diff", "base-snap", "next-snap", "--json")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q, want empty", stderr)
	}
	var result diff.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("decode diff output: %v\n%s", err, stdout)
	}
	if result.BaseSnapshotID != "base-snap" || result.NewSnapshotID != "next-snap" || result.Server != "demo-vds" {
		t.Fatalf("diff ids = %+v", result)
	}
	if !result.Status.Changed || result.Status.Base != "attention" || result.Status.New != "risk" {
		t.Fatalf("diff status = %+v", result.Status)
	}
	if len(result.Findings.Added) != 1 || result.Findings.Added[0].RuleID != "risky_exposed_port" {
		t.Fatalf("diff added findings = %+v", result.Findings.Added)
	}
	if len(result.Findings.Removed) != 1 || result.Findings.Removed[0].RuleID != "security_updates_pending" {
		t.Fatalf("diff removed findings = %+v", result.Findings.Removed)
	}
	foundPort := false
	for _, fact := range result.Facts {
		if fact.Category == "ports" && fact.Change == "added" && fact.New == "открыт наружу" && strings.Contains(fact.Name, "3306") {
			foundPort = true
		}
	}
	if !foundPort {
		t.Fatalf("diff facts missing added port 3306: %+v", result.Facts)
	}
}
