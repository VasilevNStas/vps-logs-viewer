// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package parsers

import (
	"os"
	"strings"
	"testing"
	"time"
)

var fuzzNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func FuzzParseAuthLog(f *testing.F) {
	f.Add("")
	f.Add("SOURCE none\nHINT Hint: You are currently not seeing messages from other users and the system.\n")
	f.Add("SOURCE file:/var/log/auth.log\nDec 20 10:00:01 host sshd[100]: Failed password for invalid user admin from 203.0.113.10 port 50000 ssh2\n")
	f.Add("SOURCE journalctl\n2026-12-20T10:00:01+0300 host sshd[10]: Accepted publickey for deploy from 203.0.113.20 port 51000 ssh2\n")
	if data, err := os.ReadFile("../../../fixtures/probes/auth.txt"); err == nil {
		f.Add(string(data))
	}
	if data, err := os.ReadFile("testdata/auth.log"); err == nil {
		f.Add("SOURCE file:/var/log/auth.log\n" + string(data))
	}

	f.Fuzz(func(t *testing.T, out string) {
		res := ParseAuthLog(out, fuzzNow)
		if res.Facts.LinesParsed < 0 || res.Facts.FailedLogins < 0 || res.Facts.InvalidUsers < 0 ||
			res.Facts.SuccessfulLogins < 0 || res.Facts.SudoCommands < 0 {
			t.Fatalf("negative counters: %+v", res.Facts)
		}
		if len(res.Events) > maxAuthEvents {
			t.Fatalf("events = %d, max %d", len(res.Events), maxAuthEvents)
		}
		for i, event := range res.Events {
			if event.Kind == "" {
				t.Fatalf("event[%d] has empty kind: %+v", i, event)
			}
			if event.Time == nil {
				t.Fatalf("event[%d] has nil time: %+v", i, event)
			}
			if !strings.HasPrefix(event.Kind, "ssh_") && event.Kind != "sudo_command" {
				t.Fatalf("event[%d] has unknown kind %q", i, event.Kind)
			}
		}
	})
}

func FuzzParseSSHDConfig(f *testing.F) {
	f.Add("")
	f.Add("FILE /etc/ssh/sshd_config\nInclude /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
	f.Add("FILE /etc/ssh/sshd_config\nMatch User alice\n  PermitRootLogin yes\n")
	f.Add("FILE /etc/ssh/sshd_config\nPasswordAuthentication yes # comment\nPort 22\nPort 2222\n")
	if data, err := os.ReadFile("../../../fixtures/probes/sshd_config.txt"); err == nil {
		f.Add(string(data))
	}

	f.Fuzz(func(t *testing.T, out string) {
		facts := ParseSSHDConfig(out)
		seenSources := make(map[string]bool, len(facts.Sources))
		for _, source := range facts.Sources {
			if source == "" {
				t.Fatal("empty source path")
			}
			if seenSources[source] {
				t.Fatalf("duplicate source %q in %v", source, facts.Sources)
			}
			seenSources[source] = true
		}
		seenPorts := make(map[string]bool, len(facts.Ports))
		for _, port := range facts.Ports {
			if port == "" {
				t.Fatalf("empty port in %v", facts.Ports)
			}
			if seenPorts[port] {
				t.Fatalf("duplicate port %q in %v", port, facts.Ports)
			}
			seenPorts[port] = true
		}
	})
}
