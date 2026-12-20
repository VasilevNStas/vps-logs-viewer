package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type SystemSSH struct {
	Binary         string
	ConnectTimeout time.Duration
}

func NewSystemSSH(connectTimeout time.Duration) *SystemSSH {
	if connectTimeout <= 0 {
		connectTimeout = 10 * time.Second
	}
	return &SystemSSH{Binary: "ssh", ConnectTimeout: connectTimeout}
}

func (s *SystemSSH) Run(ctx context.Context, target, command string) (Result, error) {
	if err := ValidateTarget(target); err != nil {
		return Result{}, err
	}
	bin := s.Binary
	if bin == "" {
		bin = "ssh"
	}
	timeout := s.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(int(timeout.Seconds())),
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=1",
		target,
		command,
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			if res.ExitCode == 255 {
				msg := strings.TrimSpace(res.Stderr)
				if msg == "" {
					msg = "ssh exited with status 255"
				}
				return res, fmt.Errorf("ssh %s: %s", target, msg)
			}
			return res, nil
		}
		return res, fmt.Errorf("ssh %s: %w", target, err)
	}
	return res, nil
}
