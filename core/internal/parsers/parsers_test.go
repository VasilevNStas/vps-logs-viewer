package parsers

import (
	"os"
	"testing"
	"time"

	"vps-logs-viewer/core/internal/model"
)

func TestParseSSHDConfigIncludePrecedence(t *testing.T) {
	out := `FILE /etc/ssh/sshd_config
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin yes
PasswordAuthentication yes
FILE /etc/ssh/sshd_config.d/50-cloud.conf
PermitRootLogin no
PasswordAuthentication no
Port 2222
Match User alice
  PermitRootLogin yes
`
	f := ParseSSHDConfig(out)
	if f.PermitRootLogin != "no" {
		t.Fatalf("PermitRootLogin = %q, want no", f.PermitRootLogin)
	}
	if f.PasswordAuthentication != "no" {
		t.Fatalf("PasswordAuthentication = %q, want no", f.PasswordAuthentication)
	}
	if len(f.Ports) != 1 || f.Ports[0] != "2222" {
		t.Fatalf("Ports = %v, want [2222]", f.Ports)
	}
	if len(f.Sources) != 2 {
		t.Fatalf("Sources = %v, want 2 files", f.Sources)
	}
}

func TestParseSSHDConfigFirstValueBeforeIncludeWins(t *testing.T) {
	out := `FILE /etc/ssh/sshd_config
PasswordAuthentication yes
Include /etc/ssh/sshd_config.d/*.conf
FILE /etc/ssh/sshd_config.d/50-cloud.conf
PasswordAuthentication no
`
	f := ParseSSHDConfig(out)
	if f.PasswordAuthentication != "yes" {
		t.Fatalf("PasswordAuthentication = %q, want yes", f.PasswordAuthentication)
	}
}

func TestParseUsers(t *testing.T) {
	out := `PASSWD
root:x:0:0:root:/root:/bin/bash
sync:x:4:65534:sync:/bin:/bin/sync
deploy:x:1000:1000::/home/deploy:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
GROUP
sudo:x:27:deploy
`
	u := ParseUsers(out)
	if len(u.UIDZero) != 1 || u.UIDZero[0] != "root" {
		t.Fatalf("UIDZero = %v", u.UIDZero)
	}
	if len(u.ShellUsers) != 2 {
		t.Fatalf("ShellUsers = %v, want root and deploy", u.ShellUsers)
	}
	if len(u.SudoUsers) != 1 || u.SudoUsers[0] != "deploy" {
		t.Fatalf("SudoUsers = %v, want [deploy]", u.SudoUsers)
	}
}

func TestParsePorts(t *testing.T) {
	out := `LISTEN 0 128 0.0.0.0:49222 0.0.0.0:*
LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*
LISTEN 0 4096 [::]:80 [::]:*
`
	ports := ParsePorts(out)
	if len(ports) != 3 {
		t.Fatalf("ports = %v, want 3", ports)
	}
	public := map[int]bool{}
	for _, p := range ports {
		public[p.Port] = p.Public
	}
	if !public[49222] || !public[80] {
		t.Fatalf("expected 49222 and 80 public, got %v", ports)
	}
	if public[5432] {
		t.Fatalf("5432 should be local-only, got %v", ports)
	}
}

func TestParseFirewall(t *testing.T) {
	out := `UNIT ufw active
UNIT firewalld inactive
BIN ufw 1
BIN nft 0
UFW_STATUS
ERROR: You need to be root to run this script
`
	f := ParseFirewall(out)
	if f.Status != "active" {
		t.Fatalf("status = %q, want active", f.Status)
	}
	if len(f.Installed) != 1 || f.Installed[0] != "ufw" {
		t.Fatalf("installed = %v", f.Installed)
	}
	if f.Detail == "" {
		t.Fatal("expected detail with ufw error")
	}
}

func TestParseAuthLogFile(t *testing.T) {
	data, err := os.ReadFile("testdata/auth.log")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.Local)
	res := ParseAuthLog("SOURCE file:/var/log/auth.log\n"+string(data), now)
	if !res.Facts.Readable {
		t.Fatal("expected readable auth log")
	}
	if res.Facts.FailedLogins != 2 {
		t.Fatalf("FailedLogins = %d, want 2", res.Facts.FailedLogins)
	}
	if res.Facts.InvalidUsers != 1 {
		t.Fatalf("InvalidUsers = %d, want 1", res.Facts.InvalidUsers)
	}
	if res.Facts.SuccessfulLogins != 1 {
		t.Fatalf("SuccessfulLogins = %d, want 1", res.Facts.SuccessfulLogins)
	}
	if res.Facts.SudoCommands != 1 {
		t.Fatalf("SudoCommands = %d, want 1", res.Facts.SudoCommands)
	}
	if len(res.Events) != 5 {
		t.Fatalf("events = %d, want 5", len(res.Events))
	}
	if res.Events[2].Kind != "ssh_login_success" || res.Events[2].Method != "publickey" || res.Events[2].Actor != "deploy" {
		t.Fatalf("unexpected success event: %+v", res.Events[2])
	}
}

func TestParseAuthLogJournalISO(t *testing.T) {
	out := "SOURCE journalctl\n" +
		"2026-12-20T10:00:01+0300 host sshd[10]: Failed password for root from 203.0.113.5 port 4444 ssh2\n" +
		"2026-12-20T10:00:02+0300 host sshd[10]: Accepted password for deploy from 203.0.113.5 port 4445 ssh2\n"
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	res := ParseAuthLog(out, now)
	if res.Facts.FailedLogins != 1 || res.Facts.SuccessfulLogins != 1 {
		t.Fatalf("facts = %+v", res.Facts)
	}
	if len(res.Events) != 2 || res.Events[1].Method != "password" {
		t.Fatalf("events = %+v", res.Events)
	}
}

func TestParseAuthLogUnavailable(t *testing.T) {
	out := "SOURCE none\nHINT Hint: You are currently not seeing messages from other users and the system.\n"
	res := ParseAuthLog(out, time.Now())
	if res.Facts.Readable {
		t.Fatal("expected unreadable")
	}
	if res.Facts.Hint == "" {
		t.Fatal("expected hint")
	}
}

func TestParsePackages(t *testing.T) {
	out := `MANAGER apt
base-files/stable 13.8+deb13u8 amd64 [upgradable from: 13.8+deb13u7]
dbus-bin/stable-security 1.16.6+deb13u1 amd64 [upgradable from: 1.16.2-2]
docker.io/trixie 24.0 [upgradable from: 23.0]
`
	p := ParsePackages(out)
	if p.Manager != "apt" || p.Upgradable != 3 || p.SecurityUpgradable != 1 {
		t.Fatalf("packages = %+v", p)
	}
}

func TestParseSSHKeys(t *testing.T) {
	out := "SSHDIR\t700 deploy deploy\t/home/deploy/.ssh\n" +
		"KEYFILE\treadable\t600 deploy deploy\t1\t/home/deploy/.ssh/authorized_keys\n" +
		"KEYFILE\tunreadable\t600 root root\t/root/.ssh/authorized_keys\n"
	keys, dirs := ParseSSHKeys(out)
	if len(dirs) != 1 || dirs[0].Mode != "700" {
		t.Fatalf("dirs = %+v", dirs)
	}
	if len(keys) != 2 {
		t.Fatalf("keys = %+v", keys)
	}
	if !keys[0].Readable || keys[0].Keys != 1 {
		t.Fatalf("first key = %+v", keys[0])
	}
}

func TestParseDocker(t *testing.T) {
	out := "DOCKER 1\nweb|nginx:latest|0.0.0.0:80->80/tcp\n"
	d := ParseDocker(out)
	if !d.Available || len(d.Containers) != 1 || d.Containers[0].Name != "web" {
		t.Fatalf("docker = %+v", d)
	}
	var _ model.DockerContainer = d.Containers[0]
}
