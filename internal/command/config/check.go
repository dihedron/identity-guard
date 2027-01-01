//go:build linux

// Package config holds the commands about the configuration.
package config

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/jessevdk/go-flags"

	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
	"github.com/dihedron/identity-guard/internal/identity"
)

// Config is the object of its commands.
type Config struct {
	Check Check `command:"check" description:"Check the configuration, the users and the programs, and load nothing"`
}

// File is the option that names the configuration, for every command that reads it.
type File struct {
	Path string `short:"c" long:"config" default:"/etc/identity-guard/config.yaml" description:"The configuration: an absolute path, of files and directories that only root writes"`
}

// Load reads the configuration and verifies every user and program in it. The
// caller closes what it returns, which keeps the programs open.
func (f File) Load() (c config.Config, v *guard.Verified, err error) {
	file, err := identity.OpenProtected(f.Path)
	if err != nil {
		return c, nil, fmt.Errorf("open the configuration: %w", err)
	}
	defer func() { _ = file.Close() }()
	if c, err = config.Parse(file); err != nil {
		return c, nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	v, err = guard.Verify(c)
	return c, v, err
}

// Check is the command that verifies the configuration and nothing else.
type Check struct {
	File
}

// Execute runs the command.
func (cmd *Check) Execute(args []string) error {
	if err := NoArguments(args); err != nil {
		return err
	}
	c, v, err := cmd.Load()
	if err != nil {
		return err
	}
	defer v.Close()
	if err := c.Table(os.Stdout); err != nil {
		return fmt.Errorf("write the table: %w", err)
	}
	slog.Info("the policy is valid", Summary(c, v)...)
	return nil
}

// Summary is a policy in the attributes of a line in the log.
func Summary(c config.Config, v *guard.Verified) []any {
	return []any{"mode", c.Mode, "addresses", len(c.Addresses()), "grants", v.Count, "io_uring", c.IOUring.Mode}
}

// NoArguments refuses what follows the options, as a mistyped option would
// otherwise be ignored in silence.
func NoArguments(args []string) error {
	if len(args) == 0 {
		return nil
	}
	return &flags.Error{Type: flags.ErrUnknown, Message: fmt.Sprintf("unexpected argument %q", args[0])}
}
