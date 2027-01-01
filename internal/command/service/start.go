//go:build linux

// Package service holds the command that runs the guard.
package service

import (
	"context"
	"log/slog"
	"os/signal"
	"syscall"

	command "github.com/dihedron/identity-guard/internal/command/config"
	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
)

// Service is the object of its commands.
type Service struct {
	Start Start `command:"start" description:"Load the policy into the kernel, and keep it there until SIGINT or SIGTERM"`
}

// Start is the command that enforces the policy while it runs.
type Start struct {
	command.File
}

// Execute runs the command. The policy ends with the process.
func (cmd *Start) Execute(args []string) error {
	if err := command.NoArguments(args); err != nil {
		return err
	}
	c, v, err := cmd.Load()
	if err != nil {
		return err
	}
	defer v.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	g, err := guard.Attach(c, v, slog.Default())
	if err != nil {
		return err
	}
	defer func() {
		if err := g.Close(); err != nil {
			slog.Error("the policy was not detached", "error", err)
		}
		slog.Warn("stopped: the target is no longer protected")
	}()

	if c.Mode == config.Observe {
		slog.Warn("observing: nothing is refused", "grants", len(v.Keys), "target", c.TargetDescription(), "io_uring", c.IOUring.Mode)
	} else {
		slog.Info("enforcing", "grants", len(v.Keys), "target", c.TargetDescription(), "io_uring", c.IOUring.Mode)
	}
	if err := notify("READY=1"); err != nil {
		return err
	}
	switch c.IOUring.Mode {
	case config.UringStrict:
		slog.Warn("io_uring: new SQPOLL rings and explicit credentials are refused on the whole host")
	case config.UringAudit:
		slog.Info("io_uring: SQPOLL rings and explicit credentials are reported, on the whole host, and not refused")
	}
	g.Wait(ctx)
	return nil
}
