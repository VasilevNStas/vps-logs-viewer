package rules

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

//go:embed rules.json
var rulesJSON []byte

type Meta struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"`
	Category       string `json:"category"`
	Title          string `json:"title"`
	Summary        string `json:"summary"`
	Recommendation string `json:"recommendation"`
}

type ruleFile struct {
	Version string `json:"version"`
	Rules   []Meta `json:"rules"`
}

func Metadata() ([]Meta, error) {
	var rf ruleFile
	if err := json.Unmarshal(rulesJSON, &rf); err != nil {
		return nil, fmt.Errorf("parse rules.json: %w", err)
	}
	return rf.Rules, nil
}

type checkFunc func(*model.Snapshot) (bool, []string)

func Evaluate(s *model.Snapshot) ([]model.Finding, error) {
	metas, err := Metadata()
	if err != nil {
		return nil, err
	}
	checks := checks()
	findings := make([]model.Finding, 0, len(metas))
	for _, m := range metas {
		check, ok := checks[m.ID]
		if !ok {
			continue
		}
		hit, evidence := check(s)
		if !hit {
			continue
		}
		findings = append(findings, model.Finding{
			RuleID:         m.ID,
			Severity:       m.Severity,
			Category:       m.Category,
			Title:          m.Title,
			Summary:        m.Summary,
			Recommendation: m.Recommendation,
			Evidence:       evidence,
		})
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) < severityRank(findings[j].Severity)
	})
	return findings, nil
}

func Summarize(findings []model.Finding, events int) model.Summary {
	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"info":     0,
	}
	for _, f := range findings {
		counts[f.Severity]++
	}
	status := "ok"
	if counts["critical"]+counts["high"] > 0 {
		status = "risk"
	} else if counts["medium"] > 0 {
		status = "attention"
	}
	return model.Summary{Status: status, Counts: counts, Events: events}
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func checks() map[string]checkFunc {
	return map[string]checkFunc{
		"ssh_root_login_enabled": func(s *model.Snapshot) (bool, []string) {
			v := s.Facts.SSH.PermitRootLogin
			if strings.EqualFold(v, "yes") {
				return true, []string{"PermitRootLogin = " + v}
			}
			return false, nil
		},
		"ssh_password_auth_enabled": func(s *model.Snapshot) (bool, []string) {
			v := s.Facts.SSH.PasswordAuthentication
			if strings.EqualFold(v, "yes") {
				return true, []string{"PasswordAuthentication = " + v}
			}
			return false, nil
		},
		"ssh_empty_password": func(s *model.Snapshot) (bool, []string) {
			v := s.Facts.SSH.PermitEmptyPasswords
			if strings.EqualFold(v, "yes") {
				return true, []string{"PermitEmptyPasswords = " + v}
			}
			return false, nil
		},
		"uid_zero_extra": func(s *model.Snapshot) (bool, []string) {
			var extra []string
			for _, u := range s.Facts.Users.UIDZero {
				if u != "root" {
					extra = append(extra, u)
				}
			}
			if len(extra) > 0 {
				return true, []string{"UID 0: " + strings.Join(extra, ", ")}
			}
			return false, nil
		},
		"ssh_key_permissions": func(s *model.Snapshot) (bool, []string) {
			var bad []string
			for _, d := range s.Facts.SSHDirs {
				if modeTooOpen(d.Mode) {
					bad = append(bad, fmt.Sprintf("%s: режим %s (нужно 700)", d.Path, d.Mode))
				}
			}
			for _, k := range s.Facts.SSHKeys {
				if modeTooOpen(k.Mode) {
					bad = append(bad, fmt.Sprintf("%s: режим %s (нужно 600/400)", k.Path, k.Mode))
				}
			}
			if len(bad) > 0 {
				return true, bad
			}
			return false, nil
		},
		"risky_exposed_port": func(s *model.Snapshot) (bool, []string) {
			risky := map[int]string{
				3306:  "mysql",
				5432:  "postgresql",
				6379:  "redis",
				27017: "mongodb",
				9200:  "elasticsearch",
				11211: "memcached",
				2375:  "docker-api",
				2376:  "docker-api-tls",
			}
			var exposed []string
			for _, p := range s.Facts.OpenPorts {
				if !p.Public {
					continue
				}
				if name, ok := risky[p.Port]; ok {
					exposed = append(exposed, fmt.Sprintf("%s/tcp (%d) слушает %s", name, p.Port, p.Address))
				}
			}
			if len(exposed) > 0 {
				return true, exposed
			}
			return false, nil
		},
		"firewall_missing": func(s *model.Snapshot) (bool, []string) {
			f := s.Facts.Firewall
			if len(f.Installed) == 0 && len(f.ActiveUnits) == 0 && f.Status != "active" {
				return true, []string{"не найдены ufw/firewalld/nftables/iptables"}
			}
			return false, nil
		},
		"firewall_inactive": func(s *model.Snapshot) (bool, []string) {
			f := s.Facts.Firewall
			if f.Status == "inactive" {
				ev := []string{"статус: inactive"}
				if f.Detail != "" {
					ev = append(ev, f.Detail)
				}
				return true, ev
			}
			return false, nil
		},
		"firewall_unverified": func(s *model.Snapshot) (bool, []string) {
			f := s.Facts.Firewall
			if f.Status == "unknown" && (len(f.Installed) > 0 || len(f.ActiveUnits) > 0) {
				ev := []string{"статус не читается без root"}
				if f.Detail != "" {
					ev = append(ev, f.Detail)
				}
				return true, ev
			}
			return false, nil
		},
		"security_updates_pending": func(s *model.Snapshot) (bool, []string) {
			p := s.Facts.Packages
			if p.SecurityUpgradable > 0 {
				return true, []string{fmt.Sprintf("обновлений безопасности: %d (всего доступно: %d)", p.SecurityUpgradable, p.Upgradable)}
			}
			return false, nil
		},
		"updates_pending": func(s *model.Snapshot) (bool, []string) {
			p := s.Facts.Packages
			if p.SecurityUpgradable == 0 && p.Upgradable > 0 {
				return true, []string{fmt.Sprintf("доступно обновлений: %d", p.Upgradable)}
			}
			return false, nil
		},
		"auth_log_unreadable": func(s *model.Snapshot) (bool, []string) {
			a := s.Facts.AuthLog
			if !a.Readable {
				ev := []string{"источник журнала: " + a.Source}
				if a.Hint != "" {
					ev = append(ev, a.Hint)
				}
				return true, ev
			}
			return false, nil
		},
		"ssh_bruteforce_noise": func(s *model.Snapshot) (bool, []string) {
			a := s.Facts.AuthLog
			total := a.FailedLogins + a.InvalidUsers
			if total >= 10 {
				return true, []string{fmt.Sprintf("неудачных попыток: %d (failed: %d, invalid users: %d)", total, a.FailedLogins, a.InvalidUsers)}
			}
			return false, nil
		},
		"ssh_root_login_success": func(s *model.Snapshot) (bool, []string) {
			n := 0
			for _, e := range s.Events {
				if e.Kind == "ssh_login_success" && e.Actor == "root" {
					n++
				}
			}
			if n > 0 {
				return true, []string{fmt.Sprintf("успешных входов root: %d", n)}
			}
			return false, nil
		},
		"ssh_password_login_success": func(s *model.Snapshot) (bool, []string) {
			n := 0
			for _, e := range s.Events {
				if e.Kind == "ssh_login_success" && strings.EqualFold(e.Method, "password") {
					n++
				}
			}
			if n > 0 {
				return true, []string{fmt.Sprintf("успешных входов по паролю: %d", n)}
			}
			return false, nil
		},
		"fail2ban_inactive": func(s *model.Snapshot) (bool, []string) {
			if !strings.EqualFold(s.Facts.SSH.PasswordAuthentication, "yes") {
				return false, nil
			}
			svc := s.Facts.Services
			if strings.EqualFold(svc.Fail2BanState, "active") {
				return false, nil
			}
			ev := []string{"состояние fail2ban: " + svc.Fail2BanState}
			if !svc.Fail2BanInstalled {
				ev = append(ev, "fail2ban не установлен")
			}
			return true, ev
		},
	}
}

func modeTooOpen(mode string) bool {
	if mode == "" {
		return false
	}
	v, err := strconv.ParseUint(mode, 8, 32)
	if err != nil {
		return false
	}
	return v&0o077 != 0
}
