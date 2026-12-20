package parsers

import (
	"strings"

	"vps-logs-viewer/core/internal/model"
)

func ParseCron(out string) model.CronFacts {
	sec := splitMarkers(out, "USERCRON_BEGIN", "USERCRON_END", "SYSTEMCRON_BEGIN", "SYSTEMCRON_END")
	facts := model.CronFacts{}

	userCron := strings.TrimSpace(sec["USERCRON_BEGIN"])
	if userCron != "" && !strings.Contains(strings.ToLower(userCron), "no crontab for") {
		for _, line := range strings.Split(userCron, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				facts.UserCrontab = append(facts.UserCrontab, line)
			}
		}
		facts.UserCrontabPresent = len(facts.UserCrontab) > 0
	}

	for _, line := range strings.Split(sec["SYSTEMCRON_BEGIN"], "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			facts.SystemCronFiles = append(facts.SystemCronFiles, line)
		}
	}
	return facts
}
