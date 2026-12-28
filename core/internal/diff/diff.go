// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

// Package diff compares two snapshots of the same server. It is pure and
// deterministic: the same pair of snapshots always produces the same result.
package diff

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"vps-logs-viewer/core/internal/model"
)

var ErrServerMismatch = errors.New("snapshots belong to different servers")

type Result struct {
	BaseSnapshotID  string       `json:"base_snapshot_id"`
	NewSnapshotID   string       `json:"new_snapshot_id"`
	Server          string       `json:"server,omitempty"`
	BaseCollectedAt string       `json:"base_collected_at,omitempty"`
	NewCollectedAt  string       `json:"new_collected_at,omitempty"`
	BasePartial     bool         `json:"base_partial"`
	NewPartial      bool         `json:"new_partial"`
	Status          StatusChange `json:"status"`
	Findings        FindingDiff  `json:"findings"`
	Facts           []FactChange `json:"facts"`
	Warnings        []string     `json:"warnings,omitempty"`
}

type StatusChange struct {
	Base    string `json:"base"`
	New     string `json:"new"`
	Changed bool   `json:"changed"`
}

type FindingDiff struct {
	Added   []model.Finding `json:"added"`
	Removed []model.Finding `json:"removed"`
	Changed []FindingChange `json:"changed"`
}

type FindingChange struct {
	RuleID          string        `json:"rule_id"`
	SeverityChanged bool          `json:"severity_changed"`
	EvidenceChanged bool          `json:"evidence_changed"`
	Old             model.Finding `json:"old"`
	New             model.Finding `json:"new"`
}

type FactChange struct {
	Category string `json:"category"`
	Change   string `json:"change"` // added, removed, changed, unknown
	Name     string `json:"name"`
	Old      string `json:"old,omitempty"`
	New      string `json:"new,omitempty"`
	Note     string `json:"note,omitempty"`
}

var categoryOrder = []string{
	"system",
	"ssh",
	"users",
	"ports",
	"firewall",
	"ssh_keys",
	"cron",
	"packages",
	"docker",
	"resources",
	"auth_log",
	"services",
}

var probeForCategory = map[string]string{
	"system":    "system",
	"ssh":       "sshd_config",
	"users":     "users",
	"ports":     "ports",
	"firewall":  "firewall",
	"ssh_keys":  "ssh_keys",
	"cron":      "cron",
	"packages":  "packages",
	"docker":    "docker",
	"resources": "resources",
	"auth_log":  "auth",
	"services":  "services",
}

var probesForRule = map[string][]string{
	"ssh_root_login_enabled":     {"sshd_config"},
	"ssh_password_auth_enabled":  {"sshd_config"},
	"ssh_empty_password":         {"sshd_config"},
	"uid_zero_extra":             {"users"},
	"ssh_key_permissions":        {"ssh_keys"},
	"risky_exposed_port":         {"ports"},
	"firewall_missing":           {"firewall"},
	"firewall_inactive":          {"firewall"},
	"firewall_unverified":        {"firewall"},
	"security_updates_pending":   {"packages"},
	"updates_pending":            {"packages"},
	"auth_log_unreadable":        {"auth"},
	"ssh_bruteforce_noise":       {"auth"},
	"ssh_root_login_success":     {"auth"},
	"ssh_password_login_success": {"auth"},
	"fail2ban_inactive":          {"sshd_config", "services"},
}

// Compare builds a structured diff between base and next. Both snapshots must
// belong to the same server. Partial snapshots are handled conservatively:
// changes that depend on an unavailable probe are marked "unknown" (facts) or
// excluded with a warning (findings).
func Compare(base, next *model.Snapshot) (*Result, error) {
	if base == nil || next == nil {
		return nil, errors.New("both snapshots are required")
	}
	if base.Server != next.Server {
		return nil, fmt.Errorf("%w: %q and %q", ErrServerMismatch, base.Server, next.Server)
	}

	baseUnavail, baseKnown := unavailableProbes(base)
	newUnavail, newKnown := unavailableProbes(next)

	res := &Result{
		BaseSnapshotID:  base.ID,
		NewSnapshotID:   next.ID,
		Server:          next.Server,
		BaseCollectedAt: formatTime(base.CollectedAt),
		NewCollectedAt:  formatTime(next.CollectedAt),
		BasePartial:     base.Partial,
		NewPartial:      next.Partial,
		Status: StatusChange{
			Base:    base.Summary.Status,
			New:     next.Summary.Status,
			Changed: base.Summary.Status != next.Summary.Status,
		},
		Facts: make([]FactChange, 0),
	}
	if base.Partial {
		if baseKnown {
			res.addWarning(partialWarning("Базовый снимок", baseUnavail))
		} else {
			res.addWarning("Базовый снимок частичный, но причины не содержат имён probe: часть изменений может быть неточной.")
		}
	}
	if next.Partial {
		if newKnown {
			res.addWarning(partialWarning("Новый снимок", newUnavail))
		} else {
			res.addWarning("Новый снимок частичный, но причины не содержат имён probe: часть изменений может быть неточной.")
		}
	}

	c := &comparer{
		res:         res,
		baseUnavail: baseUnavail,
		baseKnown:   baseKnown,
		newUnavail:  newUnavail,
		newKnown:    newKnown,
	}
	c.compareFindings(base, next)
	c.compareSystem(base, next)
	c.compareSSH(base, next)
	c.compareUsers(base, next)
	c.comparePorts(base, next)
	c.compareFirewall(base, next)
	c.compareSSHKeys(base, next)
	c.compareCron(base, next)
	c.comparePackages(base, next)
	c.compareDocker(base, next)
	c.compareResources(base, next)
	c.compareAuthLog(base, next)
	c.compareServices(base, next)

	sortFacts(res.Facts)
	sort.Strings(res.Warnings)
	return res, nil
}

type comparer struct {
	res         *Result
	baseUnavail map[string]bool
	baseKnown   bool
	newUnavail  map[string]bool
	newKnown    bool
}

func partialWarning(prefix string, probes map[string]bool) string {
	if len(probes) == 0 {
		return prefix + " частичный: подробности недоступных probe не указаны."
	}
	names := make([]string, 0, len(probes))
	for name := range probes {
		names = append(names, name)
	}
	sort.Strings(names)
	return fmt.Sprintf("%s частичный: недоступны probe %s.", prefix, strings.Join(names, ", "))
}

func (r *Result) addWarning(msg string) {
	for _, existing := range r.Warnings {
		if existing == msg {
			return
		}
	}
	r.Warnings = append(r.Warnings, msg)
}

func unavailableProbes(s *model.Snapshot) (map[string]bool, bool) {
	set := make(map[string]bool)
	if s == nil || !s.Partial {
		return set, true
	}
	known := false
	for _, reason := range s.PartialReasons {
		fields := strings.Fields(strings.TrimSpace(reason))
		if len(fields) >= 2 && fields[0] == "probe" {
			name := strings.TrimSuffix(fields[1], ":")
			if name != "" {
				set[name] = true
				known = true
			}
		}
	}
	return set, known
}

func (c *comparer) baseAvailable(probe string) bool {
	if !c.baseKnown {
		return true
	}
	return !c.baseUnavail[probe]
}

func (c *comparer) newAvailable(probe string) bool {
	if !c.newKnown {
		return true
	}
	return !c.newUnavail[probe]
}

func (c *comparer) compareFindings(base, next *model.Snapshot) {
	baseMap := findingsByRule(base.Findings)
	nextMap := findingsByRule(next.Findings)

	for rule, baseFinding := range baseMap {
		nextFinding, ok := nextMap[rule]
		if !ok {
			probes := probesForRule[baseFinding.RuleID]
			if reason := unavailableReason(c.newAvailable, probes); reason != "" {
				c.res.addWarning(fmt.Sprintf("Находка %s не считается исчезнувшей: в новом снимке %s.", baseFinding.RuleID, reason))
				continue
			}
			c.res.Findings.Removed = append(c.res.Findings.Removed, baseFinding)
			continue
		}
		if findingsEqual(baseFinding, nextFinding) {
			continue
		}
		c.res.Findings.Changed = append(c.res.Findings.Changed, FindingChange{
			RuleID:          nextFinding.RuleID,
			SeverityChanged: baseFinding.Severity != nextFinding.Severity,
			EvidenceChanged: !stringSlicesEqual(baseFinding.Evidence, nextFinding.Evidence),
			Old:             baseFinding,
			New:             nextFinding,
		})
	}
	for rule, nextFinding := range nextMap {
		if _, ok := baseMap[rule]; ok {
			continue
		}
		probes := probesForRule[nextFinding.RuleID]
		if reason := unavailableReason(c.baseAvailable, probes); reason != "" {
			c.res.addWarning(fmt.Sprintf("Находка %s не считается новой: в базовом снимке %s.", nextFinding.RuleID, reason))
			continue
		}
		c.res.Findings.Added = append(c.res.Findings.Added, nextFinding)
	}

	sort.SliceStable(c.res.Findings.Added, func(i, j int) bool {
		return findingLess(c.res.Findings.Added[i], c.res.Findings.Added[j])
	})
	sort.SliceStable(c.res.Findings.Removed, func(i, j int) bool {
		return findingLess(c.res.Findings.Removed[i], c.res.Findings.Removed[j])
	})
	sort.SliceStable(c.res.Findings.Changed, func(i, j int) bool {
		if c.res.Findings.Changed[i].RuleID != c.res.Findings.Changed[j].RuleID {
			return c.res.Findings.Changed[i].RuleID < c.res.Findings.Changed[j].RuleID
		}
		return c.res.Findings.Changed[i].New.Title < c.res.Findings.Changed[j].New.Title
	})
}

func findingsByRule(findings []model.Finding) map[string]model.Finding {
	out := make(map[string]model.Finding, len(findings))
	for _, f := range findings {
		key := f.RuleID
		if key == "" {
			key = "title:" + f.Title
		}
		if _, exists := out[key]; exists {
			for i := 2; ; i++ {
				candidate := fmt.Sprintf("%s#%d", key, i)
				if _, ok := out[candidate]; !ok {
					key = candidate
					break
				}
			}
		}
		out[key] = f
	}
	return out
}

func findingsEqual(a, b model.Finding) bool {
	return a.RuleID == b.RuleID &&
		a.Severity == b.Severity &&
		a.Category == b.Category &&
		a.Title == b.Title &&
		a.Summary == b.Summary &&
		a.Recommendation == b.Recommendation &&
		stringSlicesEqual(a.Evidence, b.Evidence)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func findingLess(a, b model.Finding) bool {
	if severityRank(a.Severity) != severityRank(b.Severity) {
		return severityRank(a.Severity) < severityRank(b.Severity)
	}
	if a.Title != b.Title {
		return a.Title < b.Title
	}
	return a.RuleID < b.RuleID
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

func unavailableReason(available func(string) bool, probes []string) string {
	for _, probe := range probes {
		if !available(probe) {
			return "probe " + probe + " недоступен"
		}
	}
	return ""
}

func (c *comparer) addFact(change FactChange) {
	if change.Change == "" || change.Name == "" {
		return
	}
	if change.Category == "" {
		change.Category = "system"
	}
	c.res.Facts = append(c.res.Facts, change)
}

func (c *comparer) scalar(category, probe, name, oldValue, newValue string) {
	if oldValue == newValue {
		return
	}
	fact := FactChange{Category: category, Name: name, Old: oldValue, New: newValue}
	baseOK, newOK := c.baseAvailable(probe), c.newAvailable(probe)
	switch {
	case baseOK && newOK:
		fact.Change = "changed"
	case !baseOK:
		fact.Change = "unknown"
		fact.Note = "probe " + probe + " недоступен в базовом снимке"
	default:
		fact.Change = "unknown"
		fact.Note = "probe " + probe + " недоступен в новом снимке"
	}
	c.addFact(fact)
}

func (c *comparer) set(category, probe string, baseValues, newValues map[string]string) {
	keys := make(map[string]struct{}, len(baseValues)+len(newValues))
	for k := range baseValues {
		keys[k] = struct{}{}
	}
	for k := range newValues {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)

	baseOK, newOK := c.baseAvailable(probe), c.newAvailable(probe)
	for _, name := range sorted {
		oldValue, hadBase := baseValues[name]
		newValue, hasNew := newValues[name]
		fact := FactChange{Category: category, Name: name}
		switch {
		case !hadBase && hasNew:
			fact.New = newValue
			if baseOK {
				fact.Change = "added"
			} else {
				fact.Change = "unknown"
				fact.Note = "probe " + probe + " недоступен в базовом снимке"
			}
		case hadBase && !hasNew:
			fact.Old = oldValue
			if newOK {
				fact.Change = "removed"
			} else {
				fact.Change = "unknown"
				fact.Note = "probe " + probe + " недоступен в новом снимке"
			}
		case hadBase && hasNew && oldValue != newValue:
			fact.Old, fact.New = oldValue, newValue
			if baseOK && newOK {
				fact.Change = "changed"
			} else {
				fact.Change = "unknown"
				if !baseOK && !newOK {
					fact.Note = "probe " + probe + " недоступен в обоих снимках"
				} else if !baseOK {
					fact.Note = "probe " + probe + " недоступен в базовом снимке"
				} else {
					fact.Note = "probe " + probe + " недоступен в новом снимке"
				}
			}
		default:
			continue
		}
		c.addFact(fact)
	}
}

func (c *comparer) compareSystem(base, next *model.Snapshot) {
	c.scalar("system", "system", "ОС", base.System.OS, next.System.OS)
	c.scalar("system", "system", "Версия ОС", base.System.OSVersion, next.System.OSVersion)
	c.scalar("system", "system", "Ядро", base.System.Kernel, next.System.Kernel)
}

func (c *comparer) compareSSH(base, next *model.Snapshot) {
	b, n := base.Facts.SSH, next.Facts.SSH
	c.scalar("ssh", "sshd_config", "PermitRootLogin", b.PermitRootLogin, n.PermitRootLogin)
	c.scalar("ssh", "sshd_config", "PasswordAuthentication", b.PasswordAuthentication, n.PasswordAuthentication)
	c.scalar("ssh", "sshd_config", "PubkeyAuthentication", b.PubkeyAuthentication, n.PubkeyAuthentication)
	c.scalar("ssh", "sshd_config", "PermitEmptyPasswords", b.PermitEmptyPasswords, n.PermitEmptyPasswords)
	c.scalar("ssh", "sshd_config", "X11Forwarding", b.X11Forwarding, n.X11Forwarding)
	c.scalar("ssh", "sshd_config", "Ports", strings.Join(b.Ports, ", "), strings.Join(n.Ports, ", "))
	c.scalar("ssh", "sshd_config", "Sources", strings.Join(b.Sources, ", "), strings.Join(n.Sources, ", "))
}

func (c *comparer) compareUsers(base, next *model.Snapshot) {
	c.set("users", "users", usersMap(&base.Facts.Users), usersMap(&next.Facts.Users))
}

func usersMap(u *model.UsersFacts) map[string]string {
	out := make(map[string]string)
	for _, name := range u.UIDZero {
		addUserFlag(out, name, "UID 0")
	}
	for _, su := range u.ShellUsers {
		desc := fmt.Sprintf("shell %s (UID %d)", su.Shell, su.UID)
		if su.Shell == "" {
			desc = fmt.Sprintf("shell (UID %d)", su.UID)
		}
		addUserFlag(out, su.Name, desc)
	}
	for _, name := range u.SudoUsers {
		addUserFlag(out, name, "sudo")
	}
	return out
}

func addUserFlag(m map[string]string, name, flag string) {
	if strings.TrimSpace(name) == "" {
		return
	}
	if existing := m[name]; existing != "" {
		m[name] = existing + "; " + flag
	} else {
		m[name] = flag
	}
}

func (c *comparer) comparePorts(base, next *model.Snapshot) {
	c.set("ports", "ports", portsMap(base.Facts.OpenPorts), portsMap(next.Facts.OpenPorts))
}

func portsMap(ports []model.Port) map[string]string {
	out := make(map[string]string, len(ports))
	for _, p := range ports {
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		addr := strings.TrimSpace(p.Address)
		if addr == "" {
			addr = "*"
		}
		name := fmt.Sprintf("%s %d на %s", proto, p.Port, addr)
		value := "локальный"
		if p.Public {
			value = "открыт наружу"
		}
		out[name] = value
	}
	return out
}

func (c *comparer) compareFirewall(base, next *model.Snapshot) {
	values := func(f model.FirewallFacts) map[string]string {
		out := make(map[string]string)
		if f.Status != "" {
			out["Статус"] = f.Status
		}
		if f.Detail != "" {
			out["Детали"] = f.Detail
		}
		for _, bin := range f.Installed {
			out["Установлен: "+bin] = "да"
		}
		for _, unit := range f.ActiveUnits {
			out["Активен: "+unit] = "да"
		}
		return out
	}
	c.set("firewall", "firewall", values(base.Facts.Firewall), values(next.Facts.Firewall))
}

func (c *comparer) compareSSHKeys(base, next *model.Snapshot) {
	values := func(s *model.Snapshot) map[string]string {
		out := make(map[string]string)
		for _, d := range s.Facts.SSHDirs {
			out[d.Path] = joinNonEmpty("; ",
				"каталог",
				modeOwner(d.Mode, d.Owner, d.Group),
			)
		}
		for _, k := range s.Facts.SSHKeys {
			state := "не читается"
			if k.Readable {
				state = fmt.Sprintf("ключей: %d", k.Keys)
			}
			out[k.Path] = joinNonEmpty("; ",
				"файл",
				modeOwner(k.Mode, k.Owner, k.Group),
				state,
			)
		}
		return out
	}
	c.set("ssh_keys", "ssh_keys", values(base), values(next))
}

func modeOwner(mode, owner, group string) string {
	var parts []string
	if mode != "" {
		parts = append(parts, "режим "+mode)
	}
	switch {
	case owner != "" && group != "":
		parts = append(parts, owner+":"+group)
	case owner != "":
		parts = append(parts, owner)
	case group != "":
		parts = append(parts, ":"+group)
	}
	return strings.Join(parts, ", ")
}

func joinNonEmpty(sep string, parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.TrimSpace(part) != "" {
			out = append(out, part)
		}
	}
	return strings.Join(out, sep)
}

func (c *comparer) compareCron(base, next *model.Snapshot) {
	values := func(cron model.CronFacts) map[string]string {
		out := make(map[string]string)
		out["Пользовательский crontab"] = boolLabel(cron.UserCrontabPresent)
		for _, entry := range cron.UserCrontab {
			if strings.TrimSpace(entry) != "" {
				out["Запись crontab: "+entry] = "есть"
			}
		}
		for _, file := range cron.SystemCronFiles {
			if strings.TrimSpace(file) != "" {
				out["Системный файл: "+file] = "есть"
			}
		}
		return out
	}
	c.set("cron", "cron", values(base.Facts.Cron), values(next.Facts.Cron))
}

func (c *comparer) comparePackages(base, next *model.Snapshot) {
	b, n := base.Facts.Packages, next.Facts.Packages
	c.scalar("packages", "packages", "Менеджер пакетов", b.Manager, n.Manager)
	c.scalar("packages", "packages", "Доступно обновлений", strconv.Itoa(b.Upgradable), strconv.Itoa(n.Upgradable))
	c.scalar("packages", "packages", "Обновлений безопасности", strconv.Itoa(b.SecurityUpgradable), strconv.Itoa(n.SecurityUpgradable))
}

func (c *comparer) compareDocker(base, next *model.Snapshot) {
	b, n := base.Facts.Docker, next.Facts.Docker
	c.scalar("docker", "docker", "Docker доступен", boolLabel(b.Available), boolLabel(n.Available))
	c.scalar("docker", "docker", "Ошибка Docker", b.Error, n.Error)
	values := func(d model.DockerFacts) map[string]string {
		out := make(map[string]string, len(d.Containers))
		for _, container := range d.Containers {
			out[container.Name] = joinNonEmpty("; ",
				container.Image,
				func() string {
					if container.Ports == "" {
						return ""
					}
					return "порты " + container.Ports
				}(),
			)
		}
		return out
	}
	c.set("docker", "docker", values(b), values(n))
}

func (c *comparer) compareResources(base, next *model.Snapshot) {
	c.scalar("resources", "resources", "Диск /", base.Facts.Resources.DiskRoot, next.Facts.Resources.DiskRoot)
}

func (c *comparer) compareAuthLog(base, next *model.Snapshot) {
	b, n := base.Facts.AuthLog, next.Facts.AuthLog
	c.scalar("auth_log", "auth", "Источник журнала", b.Source, n.Source)
	c.scalar("auth_log", "auth", "Журнал читается", boolLabel(b.Readable), boolLabel(n.Readable))
	c.scalar("auth_log", "auth", "Неудачных входов", strconv.Itoa(b.FailedLogins), strconv.Itoa(n.FailedLogins))
	c.scalar("auth_log", "auth", "Неверных пользователей", strconv.Itoa(b.InvalidUsers), strconv.Itoa(n.InvalidUsers))
	c.scalar("auth_log", "auth", "Успешных входов", strconv.Itoa(b.SuccessfulLogins), strconv.Itoa(n.SuccessfulLogins))
	c.scalar("auth_log", "auth", "Команд sudo", strconv.Itoa(b.SudoCommands), strconv.Itoa(n.SudoCommands))
}

func (c *comparer) compareServices(base, next *model.Snapshot) {
	b, n := base.Facts.Services, next.Facts.Services
	c.scalar("services", "services", "fail2ban установлен", boolLabel(b.Fail2BanInstalled), boolLabel(n.Fail2BanInstalled))
	c.scalar("services", "services", "fail2ban состояние", b.Fail2BanState, n.Fail2BanState)
}

func boolLabel(v bool) string {
	if v {
		return "да"
	}
	return "нет"
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func sortFacts(facts []FactChange) {
	ranks := make(map[string]int, len(categoryOrder))
	for i, category := range categoryOrder {
		ranks[category] = i
	}
	sort.SliceStable(facts, func(i, j int) bool {
		a, b := facts[i], facts[j]
		ra, okA := ranks[a.Category]
		rb, okB := ranks[b.Category]
		if !okA {
			ra = len(categoryOrder)
		}
		if !okB {
			rb = len(categoryOrder)
		}
		if ra != rb {
			return ra < rb
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Change < b.Change
	})
}
