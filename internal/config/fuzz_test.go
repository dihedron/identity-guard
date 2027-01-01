package config

import (
	"io"
	"strings"
	"testing"
)

// FuzzParse looks for a configuration that makes the parser panic, or that it
// accepts and then cannot describe.
func FuzzParse(f *testing.F) {
	f.Add(policy)
	f.Add("a: &a [*a]")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		c, err := Parse(strings.NewReader(text))
		if err != nil {
			return
		}
		if err := c.Validate(); err != nil {
			t.Fatalf("accepted, and then refused: %v", err)
		}
		if len(c.Addresses()) == 0 {
			t.Fatal("accepted without an address")
		}
		if err := c.Table(io.Discard); err != nil {
			t.Fatal(err)
		}
		// each policy has something to write out
		if rules, err := c.resolve(accounts); err == nil && len(rules) < len(c.Policies) {
			t.Fatal("a policy is lost")
		}
	})
}
