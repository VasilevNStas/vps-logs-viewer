// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package probes

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/transport"
)

type recordedCall struct {
	target      string
	command     string
	hasDeadline bool
	timeout     time.Duration
}

type mockTransport struct {
	mu    sync.Mutex
	calls []recordedCall
	fn    func(ctx context.Context, call int, target, command string) (transport.Result, error)
}

func (m *mockTransport) Run(ctx context.Context, target, command string) (transport.Result, error) {
	deadline, hasDeadline := ctx.Deadline()
	timeout := time.Duration(0)
	if hasDeadline {
		timeout = time.Until(deadline)
	}
	m.mu.Lock()
	m.calls = append(m.calls, recordedCall{
		target:      target,
		command:     command,
		hasDeadline: hasDeadline,
		timeout:     timeout,
	})
	call := len(m.calls)
	m.mu.Unlock()
	if m.fn == nil {
		return transport.Result{}, nil
	}
	return m.fn(ctx, call, target, command)
}

func (m *mockTransport) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

func TestRunCollectsResultsAndProgress(t *testing.T) {
	authErr := errors.New("auth timeout")
	m := &mockTransport{fn: func(ctx context.Context, call int, target, command string) (transport.Result, error) {
		switch call {
		case 4:
			return transport.Result{Stdout: "partial auth output", Stderr: "warning", ExitCode: 1}, authErr
		case 12:
			return transport.Result{Stderr: "systemctl unavailable"}, errors.New("services timeout")
		default:
			return transport.Result{
				Stdout:   fmt.Sprintf("stdout-%d", call),
				Stderr:   fmt.Sprintf("stderr-%d", call),
				ExitCode: call % 3,
			}, nil
		}
	}}

	type progressEvent struct {
		probe       string
		done, total int
	}
	var progress []progressEvent
	results := Run(context.Background(), m, "demo-vds", func(probe string, done, total int) {
		progress = append(progress, progressEvent{probe: probe, done: done, total: total})
	})

	if len(results) != len(definitions) {
		t.Fatalf("results = %d, want %d", len(results), len(definitions))
	}
	if len(progress) != len(definitions) {
		t.Fatalf("progress callbacks = %d, want %d", len(progress), len(definitions))
	}
	for i, def := range definitions {
		if expected := (progressEvent{probe: def.name, done: i + 1, total: len(definitions)}); progress[i] != expected {
			t.Fatalf("progress[%d] = %+v, want %+v", i, progress[i], expected)
		}
		r, ok := results[def.name]
		if !ok {
			t.Fatalf("missing probe result %q", def.name)
		}
		if r.Name != def.name {
			t.Fatalf("result name = %q, want %q", r.Name, def.name)
		}
		if r.ExitCode != (i+1)%3 {
			t.Fatalf("%s exit code = %d, want %d", def.name, r.ExitCode, (i+1)%3)
		}
	}

	auth := results["auth"]
	if !errors.Is(auth.Err, authErr) {
		t.Fatalf("auth error = %v, want %v", auth.Err, authErr)
	}
	if auth.Output != "partial auth output" || auth.Stderr != "warning" || auth.ExitCode != 1 {
		t.Fatalf("partial auth result = %+v", auth)
	}
	services := results["services"]
	if services.Err == nil || services.Output != "" || services.Stderr != "systemctl unavailable" {
		t.Fatalf("services result = %+v", services)
	}

	if m.callCount() != len(definitions) {
		t.Fatalf("transport calls = %d, want %d", m.callCount(), len(definitions))
	}
	for i, call := range m.calls {
		if call.target != "demo-vds" {
			t.Fatalf("call %d target = %q, want demo-vds", i, call.target)
		}
		if call.command != definitions[i].command {
			t.Fatalf("call %d command does not match probe %q", i, definitions[i].name)
		}
		if !call.hasDeadline {
			t.Fatalf("call %d context has no deadline", i)
		}
		if call.timeout <= 0 || call.timeout > defaultProbeTimeout {
			t.Fatalf("call %d timeout = %v, want within (0, %v]", i, call.timeout, defaultProbeTimeout)
		}
	}
}

func TestRunStopsAfterContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &mockTransport{fn: func(probeCtx context.Context, call int, target, command string) (transport.Result, error) {
		cancel()
		return transport.Result{}, probeCtx.Err()
	}}
	results := Run(ctx, m, "demo-vds", nil)

	if m.callCount() != 1 {
		t.Fatalf("transport calls = %d, want 1", m.callCount())
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	system := results["system"]
	if !errors.Is(system.Err, context.Canceled) {
		t.Fatalf("system error = %v, want context.Canceled", system.Err)
	}
}

func TestRunPerProbeTimeoutDoesNotStopOtherProbes(t *testing.T) {
	probeTimeout := 10 * time.Millisecond
	m := &mockTransport{fn: func(ctx context.Context, call int, target, command string) (transport.Result, error) {
		if call == 3 {
			<-ctx.Done()
			return transport.Result{Stderr: "deadline"}, ctx.Err()
		}
		return transport.Result{Stdout: "ok"}, nil
	}}
	results := runProbes(context.Background(), m, "demo-vds", probeTimeout, nil)

	if len(results) != len(definitions) {
		t.Fatalf("results = %d, want %d", len(results), len(definitions))
	}
	users := results["users"]
	if !errors.Is(users.Err, context.DeadlineExceeded) {
		t.Fatalf("users error = %v, want deadline exceeded", users.Err)
	}
	if users.Stderr != "deadline" {
		t.Fatalf("users stderr = %q, want deadline", users.Stderr)
	}
	for _, def := range definitions {
		if def.name == "users" {
			continue
		}
		if r := results[def.name]; r.Err != nil || r.Output != "ok" {
			t.Fatalf("probe %s result = %+v, want success", def.name, r)
		}
	}
	for i, call := range m.calls[:2] {
		if call.timeout <= 0 || call.timeout > probeTimeout {
			t.Fatalf("call %d timeout = %v, want within (0, %v]", i, call.timeout, probeTimeout)
		}
	}
}

func TestProbeCommandsUseReadOnlyAllowlist(t *testing.T) {
	seen := make(map[string]bool, len(definitions))
	for _, def := range definitions {
		if def.name == "" {
			t.Fatal("probe with empty name")
		}
		if seen[def.name] {
			t.Fatalf("duplicate probe %q", def.name)
		}
		seen[def.name] = true
		calls, err := shellCalls(def.command)
		if err != nil {
			t.Fatalf("probe %s: parse shell: %v", def.name, err)
		}
		if len(calls) == 0 {
			t.Fatalf("probe %s: no commands found", def.name)
		}
		for _, call := range calls {
			validateReadOnlyCall(t, def.name, call)
		}
	}
}

var readOnlyPrograms = map[string][]string{
	"printf":     nil,
	"cat":        nil,
	"uname":      nil,
	"uptime":     nil,
	"tail":       nil,
	"head":       nil,
	"journalctl": nil,
	"ss":         nil,
	"netstat":    nil,
	"true":       nil,
	"stat":       nil,
	"grep":       nil,
	"df":         nil,
	"[":          nil,
	"command":    {"-v"},
	"systemctl":  {"is-active"},
	"ufw":        {"status"},
	"crontab":    {"-l"},
	"apt":        {"list"},
	"docker":     {"ps"},
}

func validateReadOnlyCall(t *testing.T, probe string, words []string) {
	t.Helper()
	if err := checkReadOnlyCall(probe, words); err != nil {
		t.Fatal(err)
	}
}

func checkReadOnlyCall(probe string, words []string) error {
	if len(words) == 0 {
		return fmt.Errorf("probe %s: empty command", probe)
	}
	program := words[0]
	allowed, ok := readOnlyPrograms[program]
	if !ok {
		return fmt.Errorf("probe %s: command %q is not in read-only allowlist (words=%q)", probe, program, words)
	}
	if len(allowed) == 0 {
		return nil
	}
	if len(words) < 2 {
		return fmt.Errorf("probe %s: command %q requires one of %q", probe, program, allowed)
	}
	for _, want := range allowed {
		if words[1] == want {
			return nil
		}
	}
	return fmt.Errorf("probe %s: command %q args %q not allowed, want first arg one of %q", probe, program, words[1:], allowed)
}

func TestReadOnlyAllowlistRejectsMutatingCommands(t *testing.T) {
	cases := []struct {
		name   string
		script string
		needle string
	}{
		{"remove", "rm -rf /", "not in read-only allowlist"},
		{"curl", "curl https://example.com", "not in read-only allowlist"},
		{"systemctl restart", "systemctl restart ssh", "not allowed"},
		{"ufw disable", "ufw disable", "not allowed"},
		{"crontab edit", "crontab -e", "not allowed"},
		{"apt upgrade", "apt upgrade", "not allowed"},
		{"docker run", "docker run --rm alpine", "not allowed"},
		{"redirect", "cat /etc/passwd > /tmp/copy", "unsafe redirect"},
		{"append", "printf x >> /tmp/out", "append redirect"},
		{"substitution", `printf '%s' "$(rm -rf /)"`, "not in read-only allowlist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls, parseErr := shellCalls(tc.script)
			var violation error
			if parseErr != nil {
				violation = parseErr
			} else {
				for _, call := range calls {
					if err := checkReadOnlyCall("test", call); err != nil {
						violation = err
						break
					}
				}
			}
			if violation == nil {
				t.Fatalf("script %q was accepted, want violation containing %q", tc.script, tc.needle)
			}
			if !strings.Contains(violation.Error(), tc.needle) {
				t.Fatalf("violation = %q, want substring %q", violation.Error(), tc.needle)
			}
		})
	}
}

var shellReservedWords = map[string]bool{
	"if": true, "then": true, "elif": true, "else": true, "fi": true,
	"for": true, "in": true, "do": true, "done": true,
	"while": true, "until": true, "case": true, "esac": true,
	"{": true, "}": true, "!": true,
	"continue": true, "break": true, "return": true,
}

func shellCalls(script string) ([][]string, error) {
	var out [][]string
	if err := scanShell(script, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func scanShell(script string, out *[][]string) error {
	var words []string
	var word strings.Builder
	inWord := false
	expectRedirect := false

	flushWord := func() error {
		if !inWord {
			return nil
		}
		w := word.String()
		word.Reset()
		inWord = false
		if expectRedirect {
			if w != "/dev/null" {
				return fmt.Errorf("unsafe redirect target %q", w)
			}
			expectRedirect = false
			return nil
		}
		words = append(words, w)
		return nil
	}
	endSegment := func() error {
		if err := flushWord(); err != nil {
			return err
		}
		if len(words) == 0 {
			return nil
		}
		i := 0
		if words[0] == "for" {
			words = nil
			return nil
		}
		for i < len(words) && shellReservedWords[words[i]] {
			i++
		}
		if i == len(words) {
			words = nil
			return nil
		}
		if strings.HasPrefix(words[i], "for") && len(words) > i+1 && words[i+1] == "in" {
			words = nil
			return nil
		}
		if isAssignmentWord(words[i]) {
			words = nil
			return nil
		}
		if words[i] == "continue" || words[i] == "break" || words[i] == "return" {
			words = nil
			return nil
		}
		*out = append(*out, append([]string(nil), words[i:]...))
		words = nil
		return nil
	}

	for i := 0; i < len(script); {
		c := script[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			if err := flushWord(); err != nil {
				return err
			}
			i++
		case c == '\n' || c == ';' || c == '|' || c == '&':
			if err := endSegment(); err != nil {
				return err
			}
			i++
		case c == '>' || c == '<':
			if inWord {
				if isDigits(word.String()) {
					word.Reset()
					inWord = false
				} else if err := flushWord(); err != nil {
					return err
				}
			}
			if c == '<' {
				return errors.New("input redirection is not allowed")
			}
			i++
			if i < len(script) && script[i] == '>' {
				return errors.New("append redirection is not allowed")
			}
			if i < len(script) && script[i] == '&' {
				i++
				start := i
				for i < len(script) && script[i] >= '0' && script[i] <= '9' {
					i++
				}
				if i == start {
					return errors.New("invalid fd duplication redirect")
				}
				if dst := script[start:i]; dst != "1" && dst != "2" {
					return fmt.Errorf("unsafe fd duplication target %q", dst)
				}
				continue
			}
			expectRedirect = true
		case c == '\'':
			i++
			start := i
			for i < len(script) && script[i] != '\'' {
				i++
			}
			if i >= len(script) {
				return errors.New("unterminated single quote")
			}
			word.WriteString(script[start:i])
			inWord = true
			i++
		case c == '"':
			i++
			for i < len(script) && script[i] != '"' {
				if script[i] == '\\' && i+1 < len(script) {
					word.WriteByte(script[i+1])
					i += 2
					continue
				}
				if script[i] == '$' && i+1 < len(script) && script[i+1] == '(' {
					inner, next, err := readSubstitution(script, i+2)
					if err != nil {
						return err
					}
					if err := scanShell(inner, out); err != nil {
						return err
					}
					word.WriteString("$()")
					inWord = true
					i = next
					continue
				}
				word.WriteByte(script[i])
				i++
			}
			if i >= len(script) {
				return errors.New("unterminated double quote")
			}
			inWord = true
			i++
		case c == '\\':
			if i+1 < len(script) {
				word.WriteByte(script[i+1])
				i += 2
			} else {
				i++
			}
			inWord = true
		case c == '$' && i+1 < len(script) && script[i+1] == '(':
			inner, next, err := readSubstitution(script, i+2)
			if err != nil {
				return err
			}
			if err := scanShell(inner, out); err != nil {
				return err
			}
			word.WriteString("$()")
			inWord = true
			i = next
		case c == '#':
			if !inWord {
				for i < len(script) && script[i] != '\n' {
					i++
				}
			} else {
				word.WriteByte(c)
				inWord = true
				i++
			}
		case c == '(' || c == ')':
			if err := endSegment(); err != nil {
				return err
			}
			i++
		default:
			word.WriteByte(c)
			inWord = true
			i++
		}
	}
	if err := endSegment(); err != nil {
		return err
	}
	if expectRedirect {
		return errors.New("missing redirect target")
	}
	return nil
}

func readSubstitution(script string, start int) (string, int, error) {
	depth := 1
	var quote byte
	for i := start; i < len(script); {
		c := script[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(script) {
				i += 2
				continue
			}
			if c == quote {
				quote = 0
				i++
				continue
			}
			if quote == '"' && c == '$' && i+1 < len(script) && script[i+1] == '(' {
				depth++
				i += 2
				continue
			}
			i++
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			i++
		case '\\':
			i += 2
		case '$':
			if i+1 < len(script) && script[i+1] == '(' {
				depth++
				i += 2
			} else {
				i++
			}
		case ')':
			depth--
			if depth == 0 {
				return script[start:i], i + 1, nil
			}
			i++
		default:
			i++
		}
	}
	return "", 0, errors.New("unterminated command substitution")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isAssignmentWord(word string) bool {
	eq := strings.IndexByte(word, '=')
	if eq <= 0 {
		return false
	}
	name := word[:eq]
	for i, r := range name {
		if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}
