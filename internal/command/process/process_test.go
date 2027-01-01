//go:build linux

package process

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/dihedron/identity-guard/internal/config"
)

// TestLine reads each line back, as the configuration would.
func TestLine(t *testing.T) {
	sum := strings.Repeat("0", 64)
	for path, name := range map[string]string{
		"/opt/agent": "agent", "/opt/a, b: {c}": "a, b: {c}", "/opt/12": "12", "/opt/ü\"": "ü\"", "/opt/#x": "#x",
	} {
		for _, dynamic := range []bool{false, true} {
			var got map[string]config.Process
			text := line(path, sum, dynamic)
			if err := yaml.Unmarshal([]byte(text), &got); err != nil {
				t.Fatalf("%s: %v", text, err)
			}
			if want := (config.Process{Path: path, SHA256: sum, Dynamic: dynamic}); got[name] != want || len(got) != 1 {
				t.Errorf("%s: %+v", text, got)
			}
		}
	}
	if got, want := line("/opt/agent", sum, false), `agent: {path: /opt/agent, sha256: "`+sum+`"}`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestSealRefuses(t *testing.T) {
	var cmd Seal
	cmd.Args.File = "/etc/passwd"
	if err := cmd.Execute(nil); err == nil || !strings.Contains(err.Error(), "must be executable") {
		t.Errorf("a file that is no program: %v", err)
	}
	if err := cmd.Execute([]string{"another"}); err == nil || !strings.Contains(err.Error(), "one program") {
		t.Errorf("two files: %v", err)
	}
}
