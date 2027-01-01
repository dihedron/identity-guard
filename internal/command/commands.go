//go:build linux

// Package command is the command line of identity-guard.
package command

import (
	"github.com/dihedron/identity-guard/internal/command/config"
	"github.com/dihedron/identity-guard/internal/command/policy"
	"github.com/dihedron/identity-guard/internal/command/process"
	"github.com/dihedron/identity-guard/internal/command/service"
	"github.com/dihedron/identity-guard/internal/command/version"
)

// Commands is the set of top-level commands.
type Commands struct {
	Config  config.Config   `command:"config" description:"Check the configuration"`
	Policy  policy.Policy   `command:"policy" description:"Show or remove the policies that are in force"`
	Process process.Process `command:"process" description:"Prepare a program for the configuration"`
	Service service.Service `command:"service" description:"Run the guard"`
	Version version.Version `command:"version" description:"Show the version and exit"`
}
