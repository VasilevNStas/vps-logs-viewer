package parsers

import (
	"sort"
	"strconv"
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParseSSHKeys(out string) ([]model.SSHKeyFile, []model.SSHDir) {
	keyByPath := make(map[string]model.SSHKeyFile)
	dirByPath := make(map[string]model.SSHDir)

	for _, raw := range strings.Split(out, "\n") {
		if raw == "" {
			continue
		}
		parts := strings.Split(raw, "\t")
		switch parts[0] {
		case "SSHDIR":
			if len(parts) < 3 {
				continue
			}
			st := strings.Fields(parts[1])
			if len(st) < 3 {
				continue
			}
			dir := model.SSHDir{
				Path:  parts[2],
				Mode:  st[0],
				Owner: st[1],
				Group: st[2],
			}
			if _, ok := dirByPath[dir.Path]; !ok {
				dirByPath[dir.Path] = dir
			}
		case "KEYFILE":
			if len(parts) < 4 {
				continue
			}
			st := strings.Fields(parts[2])
			if len(st) < 3 {
				continue
			}
			kf := model.SSHKeyFile{
				Path:  parts[len(parts)-1],
				Mode:  st[0],
				Owner: st[1],
				Group: st[2],
			}
			if parts[1] == "readable" {
				kf.Readable = true
				if len(parts) >= 5 {
					if n, err := strconv.Atoi(parts[3]); err == nil {
						kf.Keys = n
					}
				}
			}
			if _, ok := keyByPath[kf.Path]; !ok {
				keyByPath[kf.Path] = kf
			}
		}
	}

	keys := make([]model.SSHKeyFile, 0, len(keyByPath))
	for _, k := range keyByPath {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Path < keys[j].Path })

	dirs := make([]model.SSHDir, 0, len(dirByPath))
	for _, d := range dirByPath {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Path < dirs[j].Path })
	return keys, dirs
}
