//go:build linux

package service

import (
	"os"
	"path/filepath"
	"testing"

	command "github.com/dihedron/identity-guard/internal/command/config"
)

func TestKeep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.yaml")
	for _, text := range []string{"one", "two"} {
		if err := keep(path, []byte(text)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != text { //nolint:gosec // its own
			t.Errorf("got %q, %v", got, err)
		}
	}
	if err := keep("/proc/nowhere/config.yaml", nil); err == nil {
		t.Error("kept it nowhere")
	}
}

// What an ordinary user can try: nothing in a directory of the user is trusted. The
// lab has the rest.
func TestChooseWithoutConfiguration(t *testing.T) {
	nowhere := command.File{Path: "/nowhere/config.yaml"}
	for _, inForce := range []bool{false, true} {
		if _, _, _, err := choose(nowhere, nowhere, inForce, nil); err == nil {
			t.Errorf("in force %v: accepted", inForce)
		}
	}
}
