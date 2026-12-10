//go:build windows

package main

import (
	"context"
	"errors"
	"os/exec"
	"time"
)

func contextWithTimeout(d time.Duration) (context.Context, func()) {
	return context.WithTimeout(context.Background(), d)
}

func contextDeadlineExceeded(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	return nil
}

func applyOCRChildLimits(cmd *exec.Cmd) {
	// Timeout via CommandContext; Job Object limits are applied in platform_windows for services.
}
