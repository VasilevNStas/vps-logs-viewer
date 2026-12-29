package scan

import (
	"context"
	"fmt"
	"time"

	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/parsers"
	"vps-logs-viewer/core/internal/probes"
	"vps-logs-viewer/core/internal/rules"
	"vps-logs-viewer/core/internal/transport"
)

type Options struct {
	Target   string
	Timeout  time.Duration
	Now      func() time.Time
	Progress func(probe string, done, total int)
}

var probeNames = []string{
	"system",
	"sshd_config",
	"users",
	"auth",
	"ports",
	"firewall",
	"ssh_keys",
	"cron",
	"packages",
	"docker",
	"resources",
	"services",
}

func Run(ctx context.Context, t transport.Transport, opts Options) (*model.Snapshot, error) {
	if err := transport.ValidateTarget(opts.Target); err != nil {
		return nil, err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	realStart := time.Now()
	now := nowFn()
	started := now.UTC()

	results := probes.Run(ctx, t, opts.Target, opts.Progress)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sys, ok := results["system"]
	if !ok {
		return nil, fmt.Errorf("probe system is missing")
	}
	if sys.Err != nil {
		return nil, fmt.Errorf("SSH connection to %s failed: %w", opts.Target, sys.Err)
	}

	var partialReasons []string
	for _, name := range probeNames {
		r, exists := results[name]
		if !exists {
			partialReasons = append(partialReasons, fmt.Sprintf("probe %s missing", name))
			continue
		}
		if r.Err != nil {
			partialReasons = append(partialReasons, fmt.Sprintf("probe %s: %v", name, r.Err))
		}
	}

	authRes := parsers.ParseAuthLog(results["auth"].Output, now)
	sshKeys, sshDirs := parsers.ParseSSHKeys(results["ssh_keys"].Output)

	snap := &model.Snapshot{
		SchemaVersion:  model.SchemaVersion,
		ID:             started.Format("20060102T150405Z"),
		Server:         opts.Target,
		CollectedAt:    started,
		Partial:        len(partialReasons) > 0,
		PartialReasons: partialReasons,
		System:         parsers.ParseSystem(results["system"].Output),
		Facts: model.Facts{
			SSH:       parsers.ParseSSHDConfig(results["sshd_config"].Output),
			Users:     parsers.ParseUsers(results["users"].Output),
			OpenPorts: parsers.ParsePorts(results["ports"].Output),
			Firewall:  parsers.ParseFirewall(results["firewall"].Output),
			SSHKeys:   sshKeys,
			SSHDirs:   sshDirs,
			Cron:      parsers.ParseCron(results["cron"].Output),
			Packages:  parsers.ParsePackages(results["packages"].Output),
			Docker:    parsers.ParseDocker(results["docker"].Output),
			Resources: parsers.ParseResources(results["resources"].Output),
			AuthLog:   authRes.Facts,
			Services:  parsers.ParseServices(results["services"].Output),
		},
		Events: authRes.Events,
	}

	findings, err := rules.Evaluate(snap)
	if err != nil {
		return nil, fmt.Errorf("evaluate rules: %w", err)
	}
	snap.Findings = findings
	snap.Summary = rules.Summarize(findings, len(snap.Events))
	snap.DurationMS = time.Since(realStart).Milliseconds()
	return snap, nil
}
