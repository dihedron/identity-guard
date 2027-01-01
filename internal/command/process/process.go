//go:build linux

// Package process holds the commands about programs.
package process

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"

	"github.com/dihedron/identity-guard/internal/identity"
)

// Process is the object of its commands.
type Process struct {
	Seal Seal `command:"seal" description:"Seal a program with fs-verity, so that it can only be replaced, and print its line for processes"`
}

// Seal is the command that seals a program.
type Seal struct {
	Args struct {
		File string `positional-arg-name:"FILE" description:"The program: an absolute path, of a file and directories that only root writes"`
	} `positional-args:"yes" required:"yes"`
}

// Execute runs the command.
func (cmd *Seal) Execute(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument %q: one program at a time", args[0])
	}
	sum, dynamic, err := identity.Seal(cmd.Args.File)
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if dynamic {
		slog.Warn("the program loads shared libraries, which are not verified: one that is linked statically is better")
	}
	if _, err := fmt.Println(line(cmd.Args.File, sum, dynamic)); err != nil {
		return fmt.Errorf("write the line: %w", err)
	}
	return nil
}

// plain matches the text that YAML takes without quotes, also between braces.
var plain = regexp.MustCompile(`^[A-Za-z/][A-Za-z0-9/._-]*$`)

// line is a program as the configuration has it, with the name of its file.
func line(path, sum string, dynamic bool) string {
	text := func(s string) string {
		if plain.MatchString(s) {
			return s
		}
		quoted, _ := json.Marshal(s) // a string always works, and YAML reads it
		return string(quoted)
	}
	more := ""
	if dynamic {
		more = ", dynamic: true"
	}
	return fmt.Sprintf("%s: {path: %s, sha256: %q%s}", text(filepath.Base(path)), text(path), sum, more)
}
