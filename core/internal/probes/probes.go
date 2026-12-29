package probes

import (
	"context"
	"time"

	"vps-logs-viewer/core/internal/transport"
)

type Result struct {
	Name     string
	Output   string
	Stderr   string
	ExitCode int
	Err      error
}

type definition struct {
	name    string
	command string
}

var definitions = []definition{
	{name: "system", command: probeSystem},
	{name: "sshd_config", command: probeSSHDConfig},
	{name: "users", command: probeUsers},
	{name: "auth", command: probeAuth},
	{name: "ports", command: probePorts},
	{name: "firewall", command: probeFirewall},
	{name: "ssh_keys", command: probeSSHKeys},
	{name: "cron", command: probeCron},
	{name: "packages", command: probePackages},
	{name: "docker", command: probeDocker},
	{name: "resources", command: probeResources},
	{name: "services", command: probeServices},
}

const defaultProbeTimeout = 30 * time.Second

func Run(ctx context.Context, t transport.Transport, target string, onProgress func(probe string, done, total int)) map[string]Result {
	return runProbes(ctx, t, target, defaultProbeTimeout, onProgress)
}

func runProbes(ctx context.Context, t transport.Transport, target string, probeTimeout time.Duration, onProgress func(probe string, done, total int)) map[string]Result {
	out := make(map[string]Result, len(definitions))
	for i, def := range definitions {
		if ctx.Err() != nil {
			break
		}
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		res, err := t.Run(probeCtx, target, def.command)
		cancel()
		out[def.name] = Result{
			Name:     def.name,
			Output:   res.Stdout,
			Stderr:   res.Stderr,
			ExitCode: res.ExitCode,
			Err:      err,
		}
		if onProgress != nil {
			onProgress(def.name, i+1, len(definitions))
		}
	}
	return out
}

const probeSystem = `
printf 'OS_RELEASE\n'
cat /etc/os-release 2>/dev/null
printf 'UNAME\n'
uname -srm 2>/dev/null
printf 'UPTIME\n'
uptime -p 2>/dev/null || uptime 2>/dev/null
`

const probeSSHDConfig = `
printf 'FILE /etc/ssh/sshd_config\n'
cat /etc/ssh/sshd_config 2>/dev/null
for f in /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  printf 'FILE %s\n' "$f"
  cat "$f" 2>/dev/null
done
`

const probeUsers = `
printf 'PASSWD\n'
cat /etc/passwd 2>/dev/null
printf 'GROUP\n'
cat /etc/group 2>/dev/null
`

const probeAuth = `
PATH="$PATH:/usr/sbin:/sbin"
if [ -r /var/log/auth.log ]; then
  printf 'SOURCE file:/var/log/auth.log\n'
  tail -n 2000 /var/log/auth.log
elif [ -r /var/log/secure ]; then
  printf 'SOURCE file:/var/log/secure\n'
  tail -n 2000 /var/log/secure
else
  out=$(journalctl -u ssh -u sshd -n 2000 --no-pager -q 2>/dev/null)
  if [ -n "$out" ]; then
    printf 'SOURCE journalctl\n'
    printf '%s\n' "$out"
  else
    printf 'SOURCE none\n'
    err=$(journalctl -u ssh -u sshd -n 1 --no-pager 2>&1 >/dev/null | head -n 1)
    [ -n "$err" ] && printf 'HINT %s\n' "$err"
  fi
fi
`

const probePorts = `
PATH="$PATH:/usr/sbin:/sbin"
ss -tlnH 2>/dev/null || netstat -tln 2>/dev/null || true
`

const probeFirewall = `
PATH="$PATH:/usr/sbin:/sbin"
for u in ufw firewalld nftables; do
  printf 'UNIT %s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || true)"
done
for c in ufw firewall-cmd nft iptables; do
  if command -v "$c" >/dev/null 2>&1; then printf 'BIN %s 1\n' "$c"; else printf 'BIN %s 0\n' "$c"; fi
done
if command -v ufw >/dev/null 2>&1; then
  printf 'UFW_STATUS\n'
  ufw status 2>&1 | head -n 5
fi
`

const probeSSHKeys = `
for d in "$HOME/.ssh" /root/.ssh /home/*/.ssh; do
  [ -d "$d" ] || continue
  st=$(stat -c '%a %U %G' "$d" 2>/dev/null) || continue
  printf 'SSHDIR\t%s\t%s\n' "$st" "$d"
done
for f in "$HOME/.ssh/authorized_keys" /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$f" ] || continue
  st=$(stat -c '%a %U %G' "$f" 2>/dev/null) || continue
  if [ -r "$f" ]; then
    c=$(grep -cEv '^[[:space:]]*(#|$)' "$f" 2>/dev/null)
    c=${c:-0}
    printf 'KEYFILE\treadable\t%s\t%s\t%s\n' "$st" "$c" "$f"
  else
    printf 'KEYFILE\tunreadable\t%s\t%s\n' "$st" "$f"
  fi
done
`

const probeCron = `
printf 'USERCRON_BEGIN\n'
crontab -l 2>&1 | head -n 50
printf 'USERCRON_END\n'
printf 'SYSTEMCRON_BEGIN\n'
for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
  [ -d "$d" ] || continue
  for f in "$d"/*; do
    [ -e "$f" ] || continue
    printf '%s\n' "$f"
  done
done
printf 'SYSTEMCRON_END\n'
`

const probePackages = `
if command -v apt >/dev/null 2>&1; then
  printf 'MANAGER apt\n'
  apt list --upgradable 2>/dev/null
else
  printf 'MANAGER none\n'
fi
`

const probeDocker = `
if command -v docker >/dev/null 2>&1; then
  printf 'DOCKER 1\n'
  docker ps --format '{{.Names}}|{{.Image}}|{{.Ports}}' 2>&1
else
  printf 'DOCKER 0\n'
fi
`

const probeResources = `
printf 'UPTIME\n'
uptime 2>/dev/null
printf 'DISK\n'
df -h / 2>/dev/null | tail -n 1
`

const probeServices = `
if command -v fail2ban-client >/dev/null 2>&1; then
  printf 'FAIL2BAN_INSTALLED 1\n'
else
  printf 'FAIL2BAN_INSTALLED 0\n'
fi
printf 'FAIL2BAN_STATE %s\n' "$(systemctl is-active fail2ban 2>/dev/null || true)"
`
