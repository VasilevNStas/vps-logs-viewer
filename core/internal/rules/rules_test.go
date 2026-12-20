package rules

import (
	"testing"

	"vps-logs-viewer/core/internal/model"
)

func TestEvaluateRiskySnapshot(t *testing.T) {
	snap := &model.Snapshot{
		Facts: model.Facts{
			SSH: model.SSHConfigFacts{
				PermitRootLogin:        "yes",
				PasswordAuthentication: "yes",
			},
			Users: model.UsersFacts{UIDZero: []string{"root", "backdoor"}},
			OpenPorts: []model.Port{
				{Protocol: "tcp", Address: "0.0.0.0", Port: 3306, Public: true},
				{Protocol: "tcp", Address: "127.0.0.1", Port: 5432, Public: false},
			},
			Firewall: model.FirewallFacts{Status: "unknown", Installed: []string{"ufw"}},
			Packages: model.PackagesFacts{Upgradable: 10, SecurityUpgradable: 3},
			AuthLog:  model.AuthLogFacts{Readable: false, Source: "none"},
			Services: model.ServicesFacts{Fail2BanInstalled: false, Fail2BanState: "inactive"},
		},
		Events: []model.Event{
			{Kind: "ssh_login_success", Actor: "root", Method: "publickey"},
			{Kind: "ssh_login_success", Actor: "deploy", Method: "password"},
		},
	}
	findings, err := Evaluate(snap)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		got[f.RuleID] = true
	}
	want := []string{
		"ssh_root_login_enabled", "ssh_password_auth_enabled", "uid_zero_extra",
		"risky_exposed_port", "firewall_unverified", "security_updates_pending",
		"auth_log_unreadable", "ssh_root_login_success", "ssh_password_login_success",
		"fail2ban_inactive",
	}
	for _, id := range want {
		if !got[id] {
			t.Errorf("missing finding %s (got %v)", id, got)
		}
	}
	if got["updates_pending"] {
		t.Error("updates_pending should not fire when security updates exist")
	}
	summary := Summarize(findings, len(snap.Events))
	if summary.Status != "risk" {
		t.Fatalf("status = %q, want risk", summary.Status)
	}
	if summary.Counts["critical"] != 1 {
		t.Fatalf("critical count = %d, want 1", summary.Counts["critical"])
	}
}

func TestEvaluateCleanSnapshot(t *testing.T) {
	snap := &model.Snapshot{
		Facts: model.Facts{
			SSH: model.SSHConfigFacts{
				PermitRootLogin:        "no",
				PasswordAuthentication: "no",
				PermitEmptyPasswords:   "no",
			},
			Users: model.UsersFacts{
				UIDZero:    []string{"root"},
				ShellUsers: []model.ShellUser{{Name: "deploy", UID: 1000}},
			},
			OpenPorts: []model.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true}},
			Firewall:  model.FirewallFacts{Status: "active", ActiveUnits: []string{"ufw"}, Installed: []string{"ufw"}},
			SSHKeys:   []model.SSHKeyFile{{Path: "/home/deploy/.ssh/authorized_keys", Mode: "600", Readable: true, Keys: 1}},
			SSHDirs:   []model.SSHDir{{Path: "/home/deploy/.ssh", Mode: "700"}},
			Packages:  model.PackagesFacts{Upgradable: 0},
			AuthLog:   model.AuthLogFacts{Readable: true, Source: "journalctl"},
		},
	}
	findings, err := Evaluate(snap)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
	if summary := Summarize(findings, 0); summary.Status != "ok" {
		t.Fatalf("status = %q, want ok", summary.Status)
	}
}
