package parsers

import (
	"regexp"
	"strings"
	"time"

	"vps-logs-viewer/core/internal/model"
)

type AuthLogResult struct {
	Facts  model.AuthLogFacts
	Events []model.Event
}

const maxAuthEvents = 200

var (
	reSyslog   = regexp.MustCompile(`^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.*)$`)
	reISO      = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+(\S+?)(?:\[\d+\])?:\s+(.*)$`)
	reFailed   = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(\S+) from (\S+) port \d+`)
	reInvalid  = regexp.MustCompile(`^Invalid user (\S+) from (\S+)`)
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reSudo     = regexp.MustCompile(`^(?:sudo:\s+)?(\S+)\s+:\s+.*COMMAND=(.*)$`)
)

var syslogMonths = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March,
	"Apr": time.April, "May": time.May, "Jun": time.June,
	"Jul": time.July, "Aug": time.August, "Sep": time.September,
	"Oct": time.October, "Nov": time.November, "Dec": time.December,
}

func ParseAuthLog(out string, now time.Time) AuthLogResult {
	res := AuthLogResult{}
	var source string
	sourceSet := false
	var hints []string
	var logLines []string

	for _, line := range strings.Split(out, "\n") {
		if !sourceSet && strings.HasPrefix(line, "SOURCE ") {
			source = strings.TrimSpace(strings.TrimPrefix(line, "SOURCE "))
			sourceSet = true
			continue
		}
		if strings.HasPrefix(line, "HINT ") {
			hints = append(hints, strings.TrimSpace(strings.TrimPrefix(line, "HINT ")))
			continue
		}
		if sourceSet {
			logLines = append(logLines, line)
		}
	}

	facts := model.AuthLogFacts{
		Source:   source,
		Readable: source != "" && source != "none",
		Hint:     strings.Join(hints, " "),
	}

	var events []model.Event
	linesParsed := 0

	for _, line := range logLines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		linesParsed++

		ts, proc, msg, ok := parseAuthEntry(line, now)
		if !ok {
			continue
		}
		switch {
		case strings.Contains(proc, "sshd"):
			if m := reAccepted.FindStringSubmatch(msg); m != nil {
				facts.SuccessfulLogins++
				events = append(events, model.Event{
					Time:     ts,
					Kind:     "ssh_login_success",
					Source:   source,
					Actor:    m[2],
					SourceIP: m[3],
					Method:   m[1],
					Message:  msg,
				})
				continue
			}
			if m := reInvalid.FindStringSubmatch(msg); m != nil {
				facts.InvalidUsers++
				events = append(events, model.Event{
					Time:     ts,
					Kind:     "ssh_invalid_user",
					Source:   source,
					Actor:    m[1],
					SourceIP: m[2],
					Message:  msg,
				})
				continue
			}
			if m := reFailed.FindStringSubmatch(msg); m != nil {
				facts.FailedLogins++
				events = append(events, model.Event{
					Time:     ts,
					Kind:     "ssh_login_failed",
					Source:   source,
					Actor:    m[1],
					SourceIP: m[2],
					Message:  msg,
				})
			}
		case proc == "sudo":
			if m := reSudo.FindStringSubmatch(msg); m != nil {
				facts.SudoCommands++
				events = append(events, model.Event{
					Time:    ts,
					Kind:    "sudo_command",
					Source:  source,
					Actor:   m[1],
					Message: m[2],
				})
			}
		}
	}

	if len(events) > maxAuthEvents {
		events = events[len(events)-maxAuthEvents:]
	}
	facts.LinesParsed = linesParsed
	res.Facts = facts
	res.Events = events
	return res
}

func parseAuthEntry(line string, now time.Time) (*time.Time, string, string, bool) {
	if m := reISO.FindStringSubmatch(line); m != nil {
		ts, ok := parseTimestamp(m[1], now)
		if !ok {
			ts = now
		}
		return &ts, m[2], m[3], true
	}
	if m := reSyslog.FindStringSubmatch(line); m != nil {
		month, ok := syslogMonths[m[1]]
		if !ok {
			return nil, "", "", false
		}
		day, _ := parseTwoDigit(m[2])
		hour, _ := parseTwoDigit(m[3])
		minute, _ := parseTwoDigit(m[4])
		sec, _ := parseTwoDigit(m[5])
		ts := time.Date(now.Year(), month, day, hour, minute, sec, 0, time.Local)
		if ts.After(now.Add(24 * time.Hour)) {
			ts = ts.AddDate(-1, 0, 0)
		}
		return &ts, m[6], m[7], true
	}
	return nil, "", "", false
}

func parseTimestamp(s string, now time.Time) (time.Time, bool) {
	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05Z0700",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, true
		}
	}
	return now, false
}

func parseTwoDigit(s string) (int, bool) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
	}
	return n, true
}
