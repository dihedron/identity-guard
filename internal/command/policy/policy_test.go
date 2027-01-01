//go:build linux

package policy

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
)

func TestShow(t *testing.T) {
	text, packaged := []byte("mode: observe"), map[string]string{"/a": "1"}
	state := guard.State{Since: time.Unix(0, 0).UTC(), Complete: true, Observe: true, IOUring: config.UringAudit, Sum: guard.Digest(text, packaged), Refused: 7}
	for name, c := range map[string]struct {
		change func(*guard.State)
		text   []byte
		want   string
		not    string
	}{
		"as the file":  {func(*guard.State) {}, text, "In force since 1970-01-01T00:00:00Z. Mode: observe, io_uring: audit, refusals: 7.\n\n", "changed"},
		"without file": {func(s *guard.State) { s.Observe = false }, nil, "Mode: enforce", "changed"},
		"changed":      {func(*guard.State) {}, []byte("x"), "The configuration has changed", "did not end"},
		"unfinished":   {func(s *guard.State) { s.Complete = false }, text, "did not end", "changed"},
	} {
		changed := state
		c.change(&changed)
		var out bytes.Buffer
		if err := show(&out, changed, c.text, packaged); err != nil || !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), c.not) {
			t.Errorf("%s: %v, %s", name, err, &out)
		}
	}
	var out bytes.Buffer
	if err := show(&out, state, text, map[string]string{"/a": "2"}); err != nil || !strings.Contains(out.String(), "or the sum that a package brings") {
		t.Errorf("another sum: %v, %s", err, &out)
	}
}
