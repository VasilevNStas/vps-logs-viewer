package parsers

import "strings"

func splitMarkers(out string, markers ...string) map[string]string {
	markerSet := make(map[string]bool, len(markers))
	for _, m := range markers {
		markerSet[m] = true
	}
	res := make(map[string]string)
	var current string
	var buf strings.Builder

	flush := func() {
		if current != "" {
			res[current] = buf.String()
		}
		buf.Reset()
	}

	for _, line := range strings.Split(out, "\n") {
		key := strings.TrimSpace(line)
		if markerSet[key] {
			flush()
			current = key
			continue
		}
		if current == "" {
			continue
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()
	return res
}
