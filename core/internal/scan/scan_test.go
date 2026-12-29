// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/transport"
)

var fixedNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

var fixtureMarkers = []struct {
	needle string
	file   string
}{
	{"OS_RELEASE", "system.txt"},
	{"FILE /etc/ssh/sshd_config", "sshd_config.txt"},
	{"PASSWD", "users.txt"},
	{"SOURCE file:/var/log/auth.log", "auth.txt"},
	{"ss -tlnH", "ports.txt"},
	{"UFW_STATUS", "firewall.txt"},
	{"SSHDIR", "ssh_keys.txt"},
	{"USERCRON_BEGIN", "cron.txt"},
	{"MANAGER apt", "packages.txt"},
	{"DOCKER 1", "docker.txt"},
	{"DISK", "resources.txt"},
	{"FAIL2BAN_INSTALLED", "services.txt"},
}

func fixturesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "fixtures")
}

func fixtureProbeFile(t *testing.T, command string) string {
	t.Helper()
	for _, marker := range fixtureMarkers {
		if strings.Contains(command, marker.needle) {
			return marker.file
		}
	}
	t.Fatalf("unexpected probe command: %s", command)
	return ""
}

func readFixtureFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixturesDir(t), "probes", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return string(data)
}

type fixtureTransport struct {
	t        *testing.T
	calls    []string
	override func(name string, call int) (transport.Result, error, bool)
}

func (f *fixtureTransport) Run(ctx context.Context, target, command string) (transport.Result, error) {
	if err := ctx.Err(); err != nil {
		return transport.Result{}, err
	}
	if target != "demo-vps" {
		f.t.Fatalf("unexpected target %q", target)
	}
	name := fixtureProbeFile(f.t, command)
	f.calls = append(f.calls, name)
	call := len(f.calls)
	if f.override != nil {
		if res, err, ok := f.override(name, call); ok {
			return res, err
		}
	}
	return transport.Result{Stdout: readFixtureFile(f.t, name)}, nil
}

func TestRunFixtureGolden(t *testing.T) {
	transport := &fixtureTransport{t: t}
	var progress []string
	snap, err := Run(context.Background(), transport, Options{
		Target: "demo-vps",
		Now:    func() time.Time { return fixedNow },
		Progress: func(probe string, done, total int) {
			progress = append(progress, fmt.Sprintf("%s:%d/%d", probe, done, total))
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(transport.calls) != len(probeNames) {
		t.Fatalf("probe calls = %d, want %d", len(transport.calls), len(probeNames))
	}
	if len(progress) != len(probeNames) {
		t.Fatalf("progress callbacks = %d, want %d", len(progress), len(probeNames))
	}
	if progress[len(progress)-1] != "services:12/12" {
		t.Fatalf("last progress = %q, want services:12/12", progress[len(progress)-1])
	}

	if snap.ID != "20261220T120000Z" {
		t.Fatalf("ID = %q, want 20261220T120000Z", snap.ID)
	}
	if snap.Server != "demo-vps" {
		t.Fatalf("Server = %q", snap.Server)
	}
	if !snap.CollectedAt.Equal(fixedNow) {
		t.Fatalf("CollectedAt = %s, want %s", snap.CollectedAt, fixedNow)
	}
	if snap.Partial || len(snap.PartialReasons) != 0 {
		t.Fatalf("unexpected partial snapshot: %v", snap.PartialReasons)
	}
	if snap.System.OS != "Debian GNU/Linux 13 (trixie)" || snap.System.OSID != "debian" || snap.System.OSVersion != "13" {
		t.Fatalf("system = %+v", snap.System)
	}
	if snap.System.Kernel != "Linux 6.1.0-demo x86_64" || snap.System.Uptime != "up 5 days, 4 hours" {
		t.Fatalf("system = %+v", snap.System)
	}

	ssh := snap.Facts.SSH
	if ssh.PermitRootLogin != "yes" || ssh.PasswordAuthentication != "yes" || ssh.PubkeyAuthentication != "yes" {
		t.Fatalf("ssh facts = %+v", ssh)
	}
	if len(ssh.Ports) != 1 || ssh.Ports[0] != "22" || len(ssh.Sources) != 2 {
		t.Fatalf("ssh ports/sources = %+v", ssh)
	}
	if strings.Join(snap.Facts.Users.UIDZero, ",") != "root,backdoor" {
		t.Fatalf("uid zero = %v", snap.Facts.Users.UIDZero)
	}
	if len(snap.Facts.Users.ShellUsers) != 4 {
		t.Fatalf("shell users = %+v", snap.Facts.Users.ShellUsers)
	}
	if strings.Join(snap.Facts.Users.SudoUsers, ",") != "deploy" {
		t.Fatalf("sudo users = %v", snap.Facts.Users.SudoUsers)
	}
	if len(snap.Facts.OpenPorts) != 4 {
		t.Fatalf("ports = %+v", snap.Facts.OpenPorts)
	}
	if snap.Facts.Firewall.Status != "active" || strings.Join(snap.Facts.Firewall.Installed, ",") != "iptables,ufw" {
		t.Fatalf("firewall = %+v", snap.Facts.Firewall)
	}
	if len(snap.Facts.SSHKeys) != 2 || len(snap.Facts.SSHDirs) != 2 {
		t.Fatalf("ssh keys/dirs = %+v / %+v", snap.Facts.SSHKeys, snap.Facts.SSHDirs)
	}
	if !snap.Facts.Cron.UserCrontabPresent || len(snap.Facts.Cron.SystemCronFiles) != 2 {
		t.Fatalf("cron = %+v", snap.Facts.Cron)
	}
	if snap.Facts.Packages.Manager != "apt" || snap.Facts.Packages.Upgradable != 3 || snap.Facts.Packages.SecurityUpgradable != 1 {
		t.Fatalf("packages = %+v", snap.Facts.Packages)
	}
	if !snap.Facts.Docker.Available || len(snap.Facts.Docker.Containers) != 2 {
		t.Fatalf("docker = %+v", snap.Facts.Docker)
	}
	if snap.Facts.Resources.DiskRoot != "/dev/vda1        39G   12G   26G  32% /" {
		t.Fatalf("resources = %+v", snap.Facts.Resources)
	}
	auth := snap.Facts.AuthLog
	if !auth.Readable || auth.Source != "journalctl" || auth.LinesParsed != 6 ||
		auth.FailedLogins != 2 || auth.InvalidUsers != 1 || auth.SuccessfulLogins != 2 || auth.SudoCommands != 1 {
		t.Fatalf("auth facts = %+v", auth)
	}
	if len(snap.Events) != 6 {
		t.Fatalf("events = %d, want 6", len(snap.Events))
	}
	if snap.Facts.Services.Fail2BanInstalled || snap.Facts.Services.Fail2BanState != "inactive" {
		t.Fatalf("services = %+v", snap.Facts.Services)
	}

	wantRules := []string{
		"uid_zero_extra",
		"ssh_root_login_enabled",
		"risky_exposed_port",
		"ssh_root_login_success",
		"ssh_password_auth_enabled",
		"ssh_key_permissions",
		"security_updates_pending",
		"ssh_password_login_success",
		"fail2ban_inactive",
	}
	if len(snap.Findings) != len(wantRules) {
		t.Fatalf("findings = %d, want %d: %+v", len(snap.Findings), len(wantRules), snap.Findings)
	}
	for i, ruleID := range wantRules {
		if snap.Findings[i].RuleID != ruleID {
			t.Fatalf("finding[%d] = %q, want %q", i, snap.Findings[i].RuleID, ruleID)
		}
	}
	if snap.Summary.Status != "risk" || snap.Summary.Counts["critical"] != 1 ||
		snap.Summary.Counts["high"] != 3 || snap.Summary.Counts["medium"] != 3 ||
		snap.Summary.Counts["low"] != 2 || snap.Summary.Counts["info"] != 0 ||
		snap.Summary.Events != 6 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
	if snap.DurationMS < 0 {
		t.Fatalf("DurationMS = %d", snap.DurationMS)
	}

	snap.DurationMS = 0
	got, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	got = append(got, '\n')
	goldenPath := filepath.Join(fixturesDir(t), "golden", "snapshot.json")
	if os.Getenv("VPSLV_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("updated %s", goldenPath)
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s (run with VPSLV_UPDATE_GOLDEN=1 only after review): %v", goldenPath, err)
	}
	if string(got) != string(want) {
		t.Fatalf("snapshot does not match golden %s\n--- got ---\n%s\n--- want ---\n%s", goldenPath, got, want)
	}
}

func TestRunReportsPartialProbeFailures(t *testing.T) {
	dockerErr := errors.New("docker ps failed")
	transport := &fixtureTransport{
		t: t,
		override: func(name string, call int) (transport.Result, error, bool) {
			switch name {
			case "docker.txt":
				return transport.Result{
					Stdout:   "DOCKER 1\nweb|nginx:1.27|0.0.0.0:80->80/tcp\n",
					Stderr:   "partial docker output",
					ExitCode: 1,
				}, dockerErr, true
			case "services.txt":
				return transport.Result{Stderr: "systemctl timed out"}, context.DeadlineExceeded, true
			default:
				return transport.Result{}, nil, false
			}
		},
	}
	snap, err := Run(context.Background(), transport, Options{
		Target: "demo-vps",
		Now:    func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !snap.Partial {
		t.Fatal("expected partial snapshot")
	}
	if len(snap.PartialReasons) != 2 {
		t.Fatalf("partial reasons = %v, want 2", snap.PartialReasons)
	}
	if snap.PartialReasons[0] != "probe docker: docker ps failed" {
		t.Fatalf("partial reason[0] = %q", snap.PartialReasons[0])
	}
	if snap.PartialReasons[1] != "probe services: context deadline exceeded" {
		t.Fatalf("partial reason[1] = %q", snap.PartialReasons[1])
	}
	if !snap.Facts.Docker.Available || len(snap.Facts.Docker.Containers) != 1 {
		t.Fatalf("partial docker facts = %+v", snap.Facts.Docker)
	}
	if snap.Facts.Services.Fail2BanState != "" {
		t.Fatalf("partial services facts = %+v", snap.Facts.Services)
	}
	if snap.Summary.Status != "risk" || snap.Summary.Events != 6 {
		t.Fatalf("summary = %+v", snap.Summary)
	}
}

func TestRunSystemProbeFailureIsFatal(t *testing.T) {
	sentinel := errors.New("ssh handshake failed")
	transport := &fixtureTransport{
		t: t,
		override: func(name string, call int) (transport.Result, error, bool) {
			if name == "system.txt" {
				return transport.Result{Stderr: "ssh: connect timed out"}, sentinel, true
			}
			return transport.Result{}, nil, false
		},
	}
	snap, err := Run(context.Background(), transport, Options{Target: "demo-vps"})
	if snap != nil {
		t.Fatalf("snapshot = %+v, want nil", snap)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want wrapped sentinel", err)
	}
	if !strings.Contains(err.Error(), "SSH connection to demo-vps failed") {
		t.Fatalf("error = %q", err)
	}
}

func TestRunRejectsInvalidTargetWithoutProbes(t *testing.T) {
	mock := &fixtureTransport{t: t}
	snap, err := Run(context.Background(), mock, Options{Target: "bad target"})
	if snap != nil {
		t.Fatalf("snapshot = %+v, want nil", snap)
	}
	var validationErr *transport.ValidationError
	if !errors.As(err, &validationErr) {
		t.Fatalf("error = %T %v, want *transport.ValidationError", err, err)
	}
	if validationErr.Target != "bad target" {
		t.Fatalf("validation target = %q", validationErr.Target)
	}
	if len(mock.calls) != 0 {
		t.Fatalf("probes were run for invalid target: %v", mock.calls)
	}
}

type funcTransport func(ctx context.Context, target, command string) (transport.Result, error)

func (f funcTransport) Run(ctx context.Context, target, command string) (transport.Result, error) {
	return f(ctx, target, command)
}

func TestRunStopsWhenContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	transport := funcTransport(func(probeCtx context.Context, target, command string) (transport.Result, error) {
		calls++
		if calls == 1 {
			return transport.Result{Stdout: "OS_RELEASE\nID=demo\n"}, nil
		}
		cancel()
		return transport.Result{}, probeCtx.Err()
	})
	snap, err := Run(ctx, transport, Options{Target: "demo-vps"})
	if snap != nil {
		t.Fatalf("snapshot = %+v, want nil", snap)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if calls != 2 {
		t.Fatalf("probe calls = %d, want 2", calls)
	}
}

func TestRunReturnsContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	calls := 0
	transport := funcTransport(func(probeCtx context.Context, target, command string) (transport.Result, error) {
		calls++
		<-probeCtx.Done()
		return transport.Result{}, probeCtx.Err()
	})
	snap, err := Run(ctx, transport, Options{Target: "demo-vps"})
	if snap != nil {
		t.Fatalf("snapshot = %+v, want nil", snap)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
	if calls != 1 {
		t.Fatalf("probe calls = %d, want 1", calls)
	}
}
