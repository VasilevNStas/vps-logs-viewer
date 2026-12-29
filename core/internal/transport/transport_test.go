// SPDX-FileCopyrightText: Copyright (c) 2026 Vasilev Stas
// SPDX-License-Identifier: MIT

package transport

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestValidateTarget(t *testing.T) {
	valid := []string{
		"vps1",
		"demo-vps",
		"demo.vds",
		"user@host",
		"user@host:2222",
		"root@203.0.113.10",
		"root@203.0.113.10:2200",
		"host_name",
		"a",
	}
	for _, target := range valid {
		t.Run("valid_"+target, func(t *testing.T) {
			if err := ValidateTarget(target); err != nil {
				t.Fatalf("ValidateTarget(%q) = %v, want nil", target, err)
			}
		})
	}

	invalid := []string{
		"",
		" ",
		"host name",
		" host",
		"host ",
		"-host",
		"-oProxyCommand=id",
		"host -o ProxyCommand=id",
		"host;rm -rf /",
		"host|cat",
		"host&&id",
		"host$(id)",
		"host`id`",
		"host\n",
		"host\nid",
		"host/name",
		"host\\name",
		"host\"name",
		"host'name",
		"host\x00name",
		"host:22 extra",
		".host",
		"@host",
		"_host",
	}
	for _, target := range invalid {
		t.Run("invalid_"+strings.ReplaceAll(target, "\n", "\\n"), func(t *testing.T) {
			err := ValidateTarget(target)
			if err == nil {
				t.Fatalf("ValidateTarget(%q) = nil, want validation error", target)
			}
			var validationErr *ValidationError
			if !errors.As(err, &validationErr) {
				t.Fatalf("error = %T %v, want *ValidationError", err, err)
			}
			if validationErr.Target != target {
				t.Fatalf("validation target = %q, want %q", validationErr.Target, target)
			}
			if !strings.Contains(err.Error(), "invalid SSH target/alias") {
				t.Fatalf("error message = %q", err.Error())
			}
		})
	}
}

func TestSystemSSHRejectsInvalidTargetBeforeExec(t *testing.T) {
	ssh := &SystemSSH{Binary: "definitely-not-an-ssh-binary", ConnectTimeout: time.Second}
	res, err := ssh.Run(context.Background(), "-oProxyCommand=id", "true")
	if err == nil {
		t.Fatal("Run returned nil error for invalid target")
	}
	var validationErr *ValidationError
	if !errors.As(err, &validationErr) {
		t.Fatalf("error = %T %v, want *ValidationError", err, err)
	}
	if res.Stdout != "" || res.Stderr != "" || res.ExitCode != 0 {
		t.Fatalf("result = %+v, want zero result", res)
	}
}
