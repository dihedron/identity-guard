//go:build linux

// Package policy holds the commands about the policies in the kernel.
package policy

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	command "github.com/dihedron/identity-guard/internal/command/config"
	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
	"github.com/dihedron/identity-guard/internal/sums"
)

// Policy is the object of its commands.
type Policy struct {
	Show   Show   `command:"show" description:"Show the policies that are in force, as the kernel has them"`
	Remove Remove `command:"remove" description:"Take all policies out of the kernel: what they protect is open to everyone then"`
}

// Show is the command that shows what is in force.
type Show struct {
	command.File
}

// Execute runs the command.
func (cmd *Show) Execute(args []string) error {
	if err := command.NoArguments(args); err != nil {
		return err
	}
	sets, err := guard.Current()
	if err != nil {
		return fmt.Errorf("read the policies: %w", err)
	}
	if len(sets) == 0 {
		return errors.New("no policies are in force")
	}
	c, text, _ := cmd.Read() // also without a file there is something to show
	packaged, _ := sums.Of(c.Packaged())
	for _, state := range sets {
		if err := show(os.Stdout, state, text, packaged); err != nil {
			return fmt.Errorf("write the policies: %w", err)
		}
	}
	return nil
}

// show writes one set. Text is the configuration as the file has it now, or nil, and
// packaged are the sums that packages bring now.
func show(w io.Writer, state guard.State, text []byte, packaged map[string]string) error {
	mode := config.Enforce
	if state.Observe {
		mode = config.Observe
	}
	note := ""
	if !state.Complete {
		note += "\nThis is what is left of a change that did not end. It refuses, and allows nothing by itself. Restart the service."
	}
	if text != nil && guard.Digest(text, packaged) != state.Sum {
		note += "\nThe configuration has changed since, or the sum that a package brings. Restart the service to put it into force."
	}
	if _, err := fmt.Fprintf(w, "In force since %s. Mode: %s, io_uring: %s, refusals: %d.%s\n\n",
		state.Since.Format(time.RFC3339), mode, state.IOUring, state.Refused, note); err != nil {
		return err
	}
	return state.Table(w)
}

// Remove is the command that takes the policies away.
type Remove struct{}

// Execute runs the command.
func (*Remove) Execute(args []string) error {
	if err := command.NoArguments(args); err != nil {
		return err
	}
	sets, err := guard.Open()
	if err != nil {
		return err
	}
	defer func() { _ = sets.Close() }()
	if err := sets.Remove(); err != nil {
		return fmt.Errorf("remove the policies: %w", err)
	}
	slog.Warn("removed: nothing is protected any more")
	return nil
}
