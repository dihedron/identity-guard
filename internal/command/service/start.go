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
		slog.Warn("stopped: nothing is protected any more")
	}()

	if c.Mode == config.Observe {
		slog.Warn("observing: nothing is refused", command.Summary(c)...)
	} else {
		slog.Info("enforcing", command.Summary(c)...)
	}
	for _, p := range c.Wide() {
		slog.Warn("a policy allows more than one process of one user", "process", p.Process, "user", p.User, "destination", p.Destination)
	}
	for _, name := range c.Closed() {
		slog.Info("nobody may reach this destination", "destination", name)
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
