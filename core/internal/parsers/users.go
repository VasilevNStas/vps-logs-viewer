package parsers

import (
	"sort"
	"strconv"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParseUsers(out string) model.UsersFacts {
	sec := splitMarkers(out, "PASSWD", "GROUP")
	facts := model.UsersFacts{}

	for _, line := range strings.Split(sec["PASSWD"], "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		name, shell := fields[0], fields[6]
		if uid == 0 {
			facts.UIDZero = append(facts.UIDZero, name)
		}
		if (uid == 0 || uid >= 1000) && shell != "" && !isNoLoginShell(shell) {
			facts.ShellUsers = append(facts.ShellUsers, model.ShellUser{
				Name:  name,
				UID:   uid,
				Home:  fields[5],
				Shell: shell,
			})
		}
	}

	sudoGroups := map[string]bool{"sudo": true, "wheel": true, "admin": true}
	sudoUsers := make(map[string]bool)
	for _, line := range strings.Split(sec["GROUP"], "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		if !sudoGroups[fields[0]] {
			continue
		}
		for _, member := range strings.Split(fields[3], ",") {
			member = strings.TrimSpace(member)
			if member != "" {
				sudoUsers[member] = true
			}
		}
	}
	for name := range sudoUsers {
		facts.SudoUsers = append(facts.SudoUsers, name)
	}
	sort.Strings(facts.SudoUsers)
	return facts
}

func isNoLoginShell(shell string) bool {
	return strings.HasSuffix(shell, "nologin") ||
		strings.HasSuffix(shell, "/false") ||
		strings.HasSuffix(shell, "/sync")
}
