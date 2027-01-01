//go:build linux

package main

import (
	"os"
	"testing"
)

func TestExitStatus(t *testing.T) {
	was := os.Args
	defer func() { os.Args = was }()
	for _, c := range []struct {
		want int
		args []string
	}{
		{exitOK, []string{"--help"}},
		{exitOK, []string{"version"}},
		{exitUsage, []string{"nonsense"}},
		{exitUsage, []string{"config", "check", "extra"}},
		{exitFailed, []string{"config", "check", "--config", "/nowhere/config.yaml"}},
		{exitFailed, []string{"service", "start", "--config", "relative.yaml"}},
	} {
		os.Args = append([]string{"identity-guard"}, c.args...)
		if got := run(); got != c.want {
			t.Errorf("%v: exit status %d, want %d", c.args, got, c.want)
		}
	}
}
