package parsers

import (
	"sort"
	"strconv"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParsePorts(out string) []model.Port {
	seen := make(map[string]bool)
	var ports []model.Port
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		local := fields[3]
		if local == "Local" || local == "Local Address:Port" {
			continue
		}
		host, port, ok := splitLocalAddress(local)
		if !ok {
			continue
		}
		key := host + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		ports = append(ports, model.Port{
			Protocol: "tcp",
			Address:  host,
			Port:     port,
			Public:   isPublicAddress(host),
		})
	}
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}
		return ports[i].Address < ports[j].Address
	})
	return ports
}

func splitLocalAddress(local string) (string, int, bool) {
	idx := strings.LastIndex(local, ":")
	if idx < 0 {
		return "", 0, false
	}
	host := local[:idx]
	portStr := local[idx+1:]
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	if host == "" {
		host = "*"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

func isPublicAddress(host string) bool {
	switch host {
	case "0.0.0.0", "::", "*", "::ffff:0.0.0.0":
		return true
	default:
		return false
	}
}
