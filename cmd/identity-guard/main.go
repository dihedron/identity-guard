//go:build linux

// Command identity-guard lets only chosen users, running verified programs, reach
// chosen addresses, such as the metadata service of a cloud machine.
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/jessevdk/go-flags"

	"github.com/dihedron/identity-guard/internal/command"
)

// Exit statuses of the command line.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 3
)

func main() {
	os.Exit(run())
}

// run parses the command line and runs the command; it returns the exit
// status, for main to exit with.
func run() int {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	options := command.Commands{}
	_, err := flags.NewParser(&options, flags.HelpFlag|flags.PassDoubleDash).Parse()
	if err == nil {
		return exitOK
	}
	var flagsErr *flags.Error
	if errors.As(err, &flagsErr) {
		if flagsErr.Type == flags.ErrHelp {
			_, _ = fmt.Fprintln(os.Stdout, flagsErr.Message)
			return exitOK
		}
		_, _ = fmt.Fprintln(os.Stderr, err)
		return exitUsage
	}
	_, _ = fmt.Fprintln(os.Stderr, "identity-guard:", err)
	return exitFailed
}
