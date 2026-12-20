package parsers

import (
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParsePackages(out string) model.PackagesFacts {
	facts := model.PackagesFacts{}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "MANAGER ") {
			facts.Manager = strings.TrimSpace(strings.TrimPrefix(line, "MANAGER "))
			continue
		}
		if !strings.Contains(line, "[upgradable from:") {
			continue
		}
		facts.Upgradable++
		if strings.Contains(strings.ToLower(line), "security") {
			facts.SecurityUpgradable++
		}
	}
	return facts
}

func ParseDocker(out string) model.DockerFacts {
	facts := model.DockerFacts{}
	lines := strings.Split(out, "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if i == 0 {
			switch line {
			case "DOCKER 1":
				facts.Available = true
				continue
			case "DOCKER 0":
				facts.Available = false
				continue
			}
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "permission denied") || strings.Contains(lower, "cannot connect") {
			facts.Error = line
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) == 0 || parts[0] == "" {
			continue
		}
		c := model.DockerContainer{Name: parts[0]}
		if len(parts) > 1 {
			c.Image = parts[1]
		}
		if len(parts) > 2 {
			c.Ports = parts[2]
		}
		facts.Containers = append(facts.Containers, c)
	}
	return facts
}

func ParseServices(out string) model.ServicesFacts {
	facts := model.ServicesFacts{}
	for _, raw := range strings.Split(out, "\n") {
		f := strings.Fields(raw)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "FAIL2BAN_INSTALLED":
			facts.Fail2BanInstalled = f[1] == "1"
		case "FAIL2BAN_STATE":
			facts.Fail2BanState = f[1]
		}
	}
	return facts
}
