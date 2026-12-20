package transport

import (
	"context"
	"regexp"
)

type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type Transport interface {
	Run(ctx context.Context, target string, command string) (Result, error)
}

var targetRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]*$`)

func ValidateTarget(target string) error {
	if !targetRe.MatchString(target) {
		return &ValidationError{Target: target}
	}
	return nil
}

type ValidationError struct {
	Target string
}

func (e *ValidationError) Error() string {
	return "invalid SSH target/alias: " + e.Target
}
