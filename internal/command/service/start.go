//go:build linux

// Package service holds the command that runs the guard.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	command "github.com/dihedron/identity-guard/internal/command/config"
	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
)

// Service is the object of its commands.
type Service struct {
	Start Start `command:"start" description:"Put the policies into force, and report refusals until SIGINT or SIGTERM: the policies stay"`
}

// lastGood has the last configuration that was in force as a whole.
const lastGood = "/var/lib/identity-guard/config.yaml"

// Start is the command that puts the policies into force and reports refusals.
type Start struct {
	command.File
}

// Execute runs the command. The policies stay in force when the process ends.
func (cmd *Start) Execute(args []string) error {
	if err := command.NoArguments(args); err != nil {
		return err
	}
	sets, err := guard.Open()
	if err != nil {
		return err
	}
	defer func() { _ = sets.Close() }()
	before, err := sets.InForce()
	if err != nil {
		return fmt.Errorf("look for policies that are in force: %w", err)
	}
	// what is wrong loses its policies at boot, and is the end of a change
	leaveOut := func(err error) { slog.Error("its policies are left out", "error", err) }
	c, text, v, err := choose(cmd.File, command.File{Path: lastGood}, before, leaveOut)
	if err != nil {
		return err
	}
	defer v.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var drop func(error)
	if !before {
		drop = leaveOut
	}
	g, err := sets.Install(v, text, drop, slog.Default())
	if err != nil {
		if before {
			err = fmt.Errorf("%w (the policies of before stay in force)", err)
		}
		return err
	}
	defer slog.Warn("stopped: the policies stay in force, and refusals are no longer reported; to open the addresses, run: identity-guard policy remove")
	announce(c)
	if err := notify("READY=1"); err != nil {
		return errors.Join(err, g.Close())
	}
	have := v.Sums()
	for g != nil {
		g = serve(ctx, g, func(ctx context.Context) (next *guard.Guard) {
			u := updates{have: have, paths: c.Packaged(), every: time.Second, patience: time.Minute, log: slog.Default()}
			u.follow(ctx, sumsOf, func() error {
				v, err := command.Verify(c)
				if err != nil {
					return err
				}
				defer v.Close()
				if next, err = sets.Install(v, text, nil, slog.Default()); err == nil {
					have = v.Sums()
				}
				return err
			})
			return next
		})
	}
	return nil
}

// serve reports the refusals of g until ctx ends, or until update, which runs meanwhile,
// returns other policies that are in force. Those are the result, or nil at the end.
func serve(ctx context.Context, g *guard.Guard, update func(context.Context) *guard.Guard) *guard.Guard {
	watching, stop := context.WithCancel(ctx)
	defer stop()
	next := make(chan *guard.Guard, 1)
	go func() {
		next <- update(watching)
		stop()
	}()
	g.Wait(watching)
	if err := g.Close(); err != nil {
		slog.Error("the reports did not end well", "error", err)
	}
	return <-next
}

// choose reads and verifies the configuration. If policies are in force already, all
// of it has to be right, as they can stay. If not, as at boot, an address must not
// be open because of a mistake: then last is read if file is wrong, and users and
// programs that are wrong only lose their policies, and leaveOut gets the errors.
func choose(file, last command.File, inForce bool, leaveOut func(error)) (config.Config, []byte, *guard.Verified, error) {
	c, text, err := file.Read()
	if err == nil {
		v, problem := command.Verify(c)
		if problem == nil {
			if err := keep(last.Path, text); err != nil {
				slog.Error("the configuration is not kept for the next boot", "error", err)
			}
			return c, text, v, nil
		}
		err = problem
	} else if !inForce {
		kept, keptText, keptErr := last.Read()
		if keptErr != nil {
			return c, nil, nil, err
		}
		slog.Error("the configuration is wrong: the last good one is used", "error", err, "used", last.Path)
		c, text, err = kept, keptText, nil
	}
	if inForce {
		return c, nil, nil, fmt.Errorf("%w (the policies of before stay in force)", err)
	}
	if err != nil {
		slog.Error("the configuration is not right for this machine: what can be in force will be", "error", err)
	}
	v, err := guard.Verify(c, leaveOut)
	return c, text, v, err
}

// keep writes the configuration to path, or nothing if it fails.
func keep(path string, text []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".new", text, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// announce tells the log what is in force.
func announce(c config.Config) {
	if c.Mode == config.Observe {
		slog.Warn("observing: nothing is refused", command.Summary(c)...)
	} else {
		slog.Info("enforcing", command.Summary(c)...)
	}
	for _, p := range c.Wide() {
		slog.Warn("a policy allows more than one process of one user", "process", p.Process, "user", p.User, "destination", p.Destination)
	}
	for _, name := range slices.Sorted(maps.Keys(c.Processes)) {
		if c.Processes[name].Dynamic {
			slog.Warn("a program loads shared libraries, which are not verified", "process", name)
		}
	}
	for _, name := range c.Closed() {
		slog.Info("nobody may reach this destination", "destination", name)
	}
	switch c.IOUring.Mode {
	case config.UringStrict:
		slog.Warn("io_uring: new SQPOLL rings and explicit credentials are refused on the whole host")
	case config.UringAudit:
		slog.Info("io_uring: SQPOLL rings and explicit credentials are reported, on the whole host, and not refused")
	}
}
