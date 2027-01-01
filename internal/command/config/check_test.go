//go:build linux

package config

import (
	"fmt"
	"testing"

	"github.com/dihedron/identity-guard/internal/config"
)

func TestSummary(t *testing.T) {
	c := config.Config{
		Mode:         config.Observe,
		Destinations: map[string][]config.Place{"a": {{Address: "192.0.2.1"}, {Address: "fd00::1"}}, "b": {{Address: "192.0.2.1"}}},
		Policies:     make([]config.Policy, 3),
	}
	c.IOUring.Mode = config.UringAudit
	if got := fmt.Sprint(Summary(c)); got != "[mode observe addresses 2 policies 3 io_uring audit]" {
		t.Error(got)
	}
}
