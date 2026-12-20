package parsers

import (
	"path"
	"sort"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

// ParseSSHDConfig resolves OpenSSH config files. OpenSSH semantics: the first
// obtained value for an option wins, and Include is processed at its position.
func ParseSSHDConfig(out string) model.SSHConfigFacts {
	files := make(map[string]string)
	var order []string

	var current string
	var buf strings.Builder
	flush := func() {
		if current != "" {
			files[current] = buf.String()
			order = append(order, current)
		}
		buf.Reset()
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "FILE ") {
			flush()
			current = strings.TrimSpace(strings.TrimPrefix(line, "FILE "))
			continue
		}
		if current == "" {
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()

	mainPath := "/etc/ssh/sshd_config"
	if _, ok := files[mainPath]; !ok && len(order) > 0 {
		mainPath = order[0]
	}

	var (
		facts    model.SSHConfigFacts
		values   = make(map[string]string)
		ports    []string
		seenPort = make(map[string]bool)
		seenFile = make(map[string]bool)
		allFiles = make([]string, 0, len(files))
	)
	for f := range files {
		allFiles = append(allFiles, f)
	}
	sort.Strings(allFiles)

	var parseFile func(string)
	parseFile = func(p string) {
		if seenFile[p] {
			return
		}
		seenFile[p] = true
		facts.Sources = append(facts.Sources, p)

		inMatch := false
		for _, raw := range strings.Split(files[p], "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if i := strings.Index(line, "#"); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			key := strings.ToLower(fields[0])
			if key == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
			if strings.HasPrefix(rest, "=") {
				rest = strings.TrimSpace(rest[1:])
			}
			val := strings.TrimSpace(strings.Trim(rest, `"'`))

			if key == "include" && val != "" {
				var matches []string
				for _, pattern := range strings.Fields(val) {
					for _, candidate := range allFiles {
						if ok, err := path.Match(pattern, candidate); err == nil && ok {
							matches = append(matches, candidate)
						}
					}
				}
				sort.Strings(matches)
				for _, m := range matches {
					parseFile(m)
				}
				continue
			}

			if key == "port" && val != "" {
				if !seenPort[val] {
					seenPort[val] = true
					ports = append(ports, val)
				}
			}
			if _, exists := values[key]; !exists && val != "" {
				values[key] = val
			}
		}
	}

	if mainPath != "" {
		parseFile(mainPath)
	}

	facts.PermitRootLogin = values["permitrootlogin"]
	facts.PasswordAuthentication = values["passwordauthentication"]
	facts.PubkeyAuthentication = values["pubkeyauthentication"]
	facts.PermitEmptyPasswords = values["permitemptypasswords"]
	facts.X11Forwarding = values["x11forwarding"]
	facts.Ports = ports
	return facts
}
