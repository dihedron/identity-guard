//go:build linux

package config

import (
	"fmt"
	"testing"

	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/guard"
)

func TestSummary(t *testing.T) {
	c := config.Config{Mode: config.Observe, Destinations: map[string]config.Destination{
		"a": {Addresses: []string{"192.0.2.1", "fd00::1"}}, "b": {Addresses: []string{"192.0.2.1"}},
	}}
	c.IOUring.Mode = config.UringAudit
	got := fmt.Sprint(Summary(c, &guard.Verified{Count: 3}))
	if got != "[mode observe addresses 2 grants 3 io_uring audit]" {
		t.Error(got)
	}
}
