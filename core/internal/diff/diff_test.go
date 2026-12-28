// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package diff

import (
	"errors"
	"strings"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/model"
)

func baseSnapshot() *model.Snapshot {
	return &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		ID:            "base-1",
		Server:        "demo-vds",
		CollectedAt:   time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC),
		System: model.SystemInfo{
			OS:        "Debian GNU/Linux 13",
			OSVersion: "13",
			Kernel:    "6.12.1",
			Uptime:    "1 day",
		},
		Facts: model.Facts{
			SSH: model.SSHConfigFacts{
				PermitRootLogin:        "no",
				PasswordAuthentication: "no",
				Ports:                  []string{"22"},
			},
			Users: model.UsersFacts{
				UIDZero:    []string{"root"},
				ShellUsers: []model.ShellUser{{Name: "root", UID: 0, Shell: "/bin/bash"}},
			},
			OpenPorts: []model.Port{{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true}},
			Firewall: model.FirewallFacts{
				Installed:   []string{"ufw"},
				ActiveUnits: []string{"ufw"},
				Status:      "active",
			},
			SSHKeys: []model.SSHKeyFile{{Path: "/home/dev/.ssh/authorized_keys", Mode: "600", Owner: "dev", Group: "dev", Keys: 1, Readable: true}},
			SSHDirs: []model.SSHDir{{Path: "/home/dev/.ssh", Mode: "700", Owner: "dev", Group: "dev"}},
			Cron: model.CronFacts{
				UserCrontabPresent: true,
				UserCrontab:        []string{"0 * * * * /usr/bin/backup"},
				SystemCronFiles:    []string{"/etc/cron.d/app"},
			},
			Packages:  model.PackagesFacts{Manager: "apt", Upgradable: 10, SecurityUpgradable: 2},
			Docker:    model.DockerFacts{Available: true, Containers: []model.DockerContainer{{Name: "web", Image: "nginx:1", Ports: "0.0.0.0:80->80/tcp"}}},
			Resources: model.ResourcesFacts{DiskRoot: "40%"},
			AuthLog: model.AuthLogFacts{
				Source:           "file:/var/log/auth.log",
				Readable:         true,
				FailedLogins:     5,
				SuccessfulLogins: 1,
			},
			Services: model.ServicesFacts{Fail2BanInstalled: true, Fail2BanState: "active"},
		},
		Findings: []model.Finding{
			{RuleID: "security_updates_pending", Severity: "medium", Title: "Updates", Summary: "pending", Evidence: []string{"2"}},
			{RuleID: "auth_log_unreadable", Severity: "low", Title: "Auth log", Summary: "unreadable"},
		},
		Summary: model.Summary{Status: "attention", Counts: map[string]int{"medium": 1, "low": 1}},
	}
}

func cloneBaseSnapshot() *model.Snapshot {
	base := baseSnapshot()
	base.ID = "next-2"
	base.CollectedAt = base.CollectedAt.Add(time.Hour)
	return base
}

func findFact(facts []FactChange, category, name, change string) *FactChange {
	for i := range facts {
		if facts[i].Category == category && facts[i].Name == name && facts[i].Change == change {
			return &facts[i]
		}
	}
	return nil
}

func TestCompareIdentical(t *testing.T) {
	base := baseSnapshot()
	next := baseSnapshot()
	next.ID = "next-2"

	res, err := Compare(base, next)
	if err != nil {
		t.Fatal(err)
	}
	if res.BaseSnapshotID != "base-1" || res.NewSnapshotID != "next-2" || res.Server != "demo-vds" {
		t.Fatalf("unexpected ids: %+v", res)
	}
	if res.Status.Changed || res.Status.Base != "attention" || res.Status.New != "attention" {
		t.Fatalf("unexpected status: %+v", res.Status)
	}
	if len(res.Findings.Added) != 0 || len(res.Findings.Removed) != 0 || len(res.Findings.Changed) != 0 {
		t.Fatalf("unexpected finding diff: %+v", res.Findings)
	}
	if len(res.Facts) != 0 {
		t.Fatalf("unexpected fact diff: %+v", res.Facts)
	}
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", res.Warnings)
	}
}

func TestCompareFindingsAndStatus(t *testing.T) {
	base := baseSnapshot()
	next := cloneBaseSnapshot()
	next.Findings = []model.Finding{
		{
			RuleID:   "security_updates_pending",
			Severity: "high",
			Title:    "Updates",
			Summary:  "pending",
			Evidence: []string{"20"},
		},
		{RuleID: "ssh_root_login_enabled", Severity: "high", Title: "Root login", Summary: "enabled"},
	}
	next.Summary.Status = "risk"

	res, err := Compare(base, next)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Status.Changed || res.Status.Base != "attention" || res.Status.New != "risk" {
		t.Fatalf("status = %+v", res.Status)
	}
	if len(res.Findings.Added) != 1 || res.Findings.Added[0].RuleID != "ssh_root_login_enabled" {
		t.Fatalf("added = %+v", res.Findings.Added)
	}
	if len(res.Findings.Removed) != 1 || res.Findings.Removed[0].RuleID != "auth_log_unreadable" {
		t.Fatalf("removed = %+v", res.Findings.Removed)
	}
	if len(res.Findings.Changed) != 1 {
		t.Fatalf("changed = %+v", res.Findings.Changed)
	}
	ch := res.Findings.Changed[0]
	if ch.RuleID != "security_updates_pending" || !ch.SeverityChanged || !ch.EvidenceChanged {
		t.Fatalf("changed finding = %+v", ch)
	}
	if ch.Old.Severity != "medium" || ch.New.Severity != "high" {
		t.Fatalf("changed finding old/new = %+v / %+v", ch.Old, ch.New)
	}
}

func TestCompareFactsAcrossCategories(t *testing.T) {
	base := baseSnapshot()
	next := cloneBaseSnapshot()

	next.System.Kernel = "6.12.2"
	next.Facts.SSH.PermitRootLogin = "yes"
	next.Facts.SSH.Ports = []string{"22", "49222"}
	next.Facts.Users.UIDZero = []string{"root", "ghost"}
	next.Facts.Users.SudoUsers = []string{"root", "dev"}
	next.Facts.OpenPorts = []model.Port{
		{Protocol: "tcp", Address: "0.0.0.0", Port: 443, Public: true},
		{Protocol: "tcp", Address: "0.0.0.0", Port: 3306, Public: true},
	}
	next.Facts.Firewall.Status = "inactive"
	next.Facts.Firewall.ActiveUnits = nil
	next.Facts.SSHKeys[0].Mode = "644"
	next.Facts.SSHKeys[0].Keys = 2
	next.Facts.Cron.UserCrontab = []string{"*/5 * * * * /usr/local/bin/agent"}
	next.Facts.Cron.SystemCronFiles = []string{"/etc/cron.d/app", "/etc/cron.d/evil"}
	next.Facts.Packages.Upgradable = 12
	next.Facts.Packages.SecurityUpgradable = 4
	next.Facts.Docker.Containers = append(next.Facts.Docker.Containers, model.DockerContainer{Name: "db", Image: "postgres:16"})
	next.Facts.Resources.DiskRoot = "55%"
	next.Facts.AuthLog.FailedLogins = 25
	next.Facts.AuthLog.Readable = false
	next.Facts.Services.Fail2BanState = "inactive"

	res, err := Compare(base, next)
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		category, name, change, old, new string
	}{
		{"system", "Ядро", "changed", "6.12.1", "6.12.2"},
		{"ssh", "PermitRootLogin", "changed", "no", "yes"},
		{"ssh", "Ports", "changed", "22", "22, 49222"},
		{"users", "ghost", "added", "", "UID 0"},
		{"users", "dev", "added", "", "sudo"},
		{"ports", "tcp 3306 на 0.0.0.0", "added", "", "открыт наружу"},
		{"firewall", "Статус", "changed", "active", "inactive"},
		{"firewall", "Активен: ufw", "removed", "да", ""},
		{"ssh_keys", "/home/dev/.ssh/authorized_keys", "changed", "файл; режим 600, dev:dev; ключей: 1", "файл; режим 644, dev:dev; ключей: 2"},
		{"cron", "Запись crontab: 0 * * * * /usr/bin/backup", "removed", "есть", ""},
		{"cron", "Запись crontab: */5 * * * * /usr/local/bin/agent", "added", "", "есть"},
		{"cron", "Системный файл: /etc/cron.d/evil", "added", "", "есть"},
		{"packages", "Доступно обновлений", "changed", "10", "12"},
		{"packages", "Обновлений безопасности", "changed", "2", "4"},
		{"docker", "db", "added", "", "postgres:16"},
		{"resources", "Диск /", "changed", "40%", "55%"},
		{"auth_log", "Неудачных входов", "changed", "5", "25"},
		{"auth_log", "Журнал читается", "changed", "да", "нет"},
		{"services", "fail2ban состояние", "changed", "active", "inactive"},
	}
	for _, check := range checks {
		fact := findFact(res.Facts, check.category, check.name, check.change)
		if fact == nil {
			t.Errorf("missing fact %s/%s/%s in %+v", check.category, check.name, check.change, res.Facts)
			continue
		}
		if fact.Old != check.old || fact.New != check.new {
			t.Errorf("fact %s/%s values = %q -> %q, want %q -> %q", check.category, check.name, fact.Old, fact.New, check.old, check.new)
		}
	}

	// Uptime is volatile and must not create false changes.
	if findFact(res.Facts, "system", "Uptime", "changed") != nil {
		t.Fatalf("unexpected uptime change in %+v", res.Facts)
	}
	// Unknown categories or names are ignored; known categories remain sorted.
	for i := 1; i < len(res.Facts); i++ {
		prev, cur := res.Facts[i-1], res.Facts[i]
		if categoryRank(prev.Category) > categoryRank(cur.Category) {
			t.Fatalf("facts not sorted by category: %+v", res.Facts)
		}
	}
}

func categoryRank(category string) int {
	for i, c := range categoryOrder {
		if c == category {
			return i
		}
	}
	return len(categoryOrder)
}

func TestComparePartialSnapshots(t *testing.T) {
	base := baseSnapshot()
	base.Findings = append(base.Findings, model.Finding{
		RuleID:   "risky_exposed_port",
		Severity: "high",
		Title:    "Risky port",
		Summary:  "3306",
	})

	next := cloneBaseSnapshot()
	next.Partial = true
	next.PartialReasons = []string{"probe ports: command timed out"}
	next.Facts.OpenPorts = nil
	next.Findings = []model.Finding{
		{RuleID: "security_updates_pending", Severity: "medium", Title: "Updates", Summary: "pending", Evidence: []string{"2"}},
		{RuleID: "auth_log_unreadable", Severity: "low", Title: "Auth log", Summary: "unreadable"},
	}

	res, err := Compare(base, next)
	if err != nil {
		t.Fatal(err)
	}
	if !res.NewPartial {
		t.Fatal("NewPartial should be true")
	}
	portFact := findFact(res.Facts, "ports", "tcp 443 на 0.0.0.0", "unknown")
	if portFact == nil {
		t.Fatalf("expected unknown port change, got %+v", res.Facts)
	}
	if portFact.Old != "открыт наружу" || !strings.Contains(portFact.Note, "probe ports") {
		t.Fatalf("unexpected unknown port fact: %+v", portFact)
	}
	if findFact(res.Facts, "ports", "tcp 443 на 0.0.0.0", "removed") != nil {
		t.Fatalf("partial scan produced a false removal: %+v", res.Facts)
	}
	if len(res.Findings.Removed) != 0 {
		t.Fatalf("partial scan produced removed findings: %+v", res.Findings.Removed)
	}
	foundWarning := false
	for _, warning := range res.Warnings {
		if strings.Contains(warning, "risky_exposed_port") && strings.Contains(warning, "ports") {
			foundWarning = true
		}
	}
	if !foundWarning {
		t.Fatalf("missing partial finding warning: %v", res.Warnings)
	}

	// A partial snapshot without parseable probe reasons should at least warn.
	base2 := baseSnapshot()
	next2 := cloneBaseSnapshot()
	next2.Partial = true
	next2.PartialReasons = []string{"ssh command failed"}
	res2, err := Compare(base2, next2)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Warnings) == 0 || !strings.Contains(res2.Warnings[0], "частичный") {
		t.Fatalf("missing partial warning for unknown reasons: %v", res2.Warnings)
	}
}

func TestCompareValidation(t *testing.T) {
	base := baseSnapshot()
	next := cloneBaseSnapshot()

	if _, err := Compare(nil, next); err == nil {
		t.Fatal("expected error for nil base")
	}
	if _, err := Compare(base, nil); err == nil {
		t.Fatal("expected error for nil next")
	}

	next.Server = "other-vds"
	if _, err := Compare(base, next); !errors.Is(err, ErrServerMismatch) {
		t.Fatalf("server mismatch err = %v, want ErrServerMismatch", err)
	}
}
