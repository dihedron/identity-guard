//go:build linux

// Package config holds the commands about the configuration.
package config

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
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

// Read reads the configuration, and also returns its text. The text is nil if the
// file cannot be read, and not if what it says is wrong.
func (f File) Read() (config.Config, []byte, error) {
	file, err := identity.OpenProtected(f.Path)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("open the configuration: %w", err)
	}
	defer func() { _ = file.Close() }()
	text, err := io.ReadAll(file)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("read the configuration: %w", err)
	}
	c, err := config.Parse(bytes.NewReader(text))
	if err != nil {
		return c, text, fmt.Errorf("%s: %w", f.Path, err)
	}
	return c, text, nil
}

// Verify checks the configuration against this machine: its users, the programs and
// its addresses. The caller closes what it returns.
func Verify(c config.Config) (*guard.Verified, error) {
	own, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("find the addresses of this machine: %w", err)
	}
	if err := c.CheckLocal(own); err != nil {
		return nil, err
	}
	return guard.Verify(c, nil)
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
	c, _, err := cmd.Read()
	if err != nil {
		return err
	}
	v, err := Verify(c)
	if err != nil {
		return err
	}
	v.Close()
	if err := c.Table(os.Stdout); err != nil {
		return fmt.Errorf("write the table: %w", err)
	}
	slog.Info("the configuration is valid", Summary(c)...)
	return nil
}

// Summary is a policy in the attributes of a line in the log.
func Summary(c config.Config) []any {
	return []any{"mode", c.Mode, "addresses", len(c.Addresses()), "policies", len(c.Policies), "io_uring", c.IOUring.Mode}
}

// NoArguments refuses what follows the options, as a mistyped option would
// otherwise be ignored in silence.
func NoArguments(args []string) error {
	if len(args) == 0 {
		return nil
	}
	return &flags.Error{Type: flags.ErrUnknown, Message: fmt.Sprintf("unexpected argument %q", args[0])}
}
