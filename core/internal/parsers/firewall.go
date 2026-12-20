package parsers

import (
	"sort"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParseFirewall(out string) model.FirewallFacts {
	facts := model.FirewallFacts{}
	var ufwLines []string
	inUFW := false

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if line == "UFW_STATUS" {
			inUFW = true
			continue
		}
		if inUFW {
			ufwLines = append(ufwLines, line)
			continue
		}
		switch {
		case strings.HasPrefix(line, "UNIT "):
			f := strings.Fields(line)
			if len(f) >= 3 && f[2] == "active" {
				facts.ActiveUnits = append(facts.ActiveUnits, f[1])
			}
		case strings.HasPrefix(line, "BIN "):
			f := strings.Fields(line)
			if len(f) >= 3 && f[2] == "1" {
				facts.Installed = append(facts.Installed, f[1])
			}
		}
	}
	facts.Installed = uniqueSorted(facts.Installed)
	facts.ActiveUnits = uniqueSorted(facts.ActiveUnits)

	if len(ufwLines) > 0 {
		facts.Detail = strings.Join(ufwLines, "; ")
	}
	switch {
	case len(facts.ActiveUnits) > 0:
		facts.Status = "active"
	case strings.Contains(facts.Detail, "Status: active"):
		facts.Status = "active"
	case strings.Contains(facts.Detail, "Status: inactive"):
		facts.Status = "inactive"
	default:
		facts.Status = "unknown"
	}
	return facts
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
