package parsers

import (
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParseSystem(out string) model.SystemInfo {
	sec := splitMarkers(out, "OS_RELEASE", "UNAME", "UPTIME")
	info := model.SystemInfo{
		Kernel: strings.TrimSpace(sec["UNAME"]),
		Uptime: strings.TrimSpace(sec["UPTIME"]),
	}
	for _, line := range strings.Split(sec["OS_RELEASE"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "PRETTY_NAME":
			info.OS = v
		case "ID":
			info.OSID = v
		case "VERSION_ID":
			info.OSVersion = v
		}
	}
	return info
}

func ParseResources(out string) model.ResourcesFacts {
	sec := splitMarkers(out, "UPTIME", "DISK")
	return model.ResourcesFacts{
		Uptime:   strings.TrimSpace(sec["UPTIME"]),
		DiskRoot: strings.TrimSpace(sec["DISK"]),
	}
}
