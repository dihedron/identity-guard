package config

import (
	"strings"
	"testing"
)

// FuzzParse looks for a configuration that makes the parser panic, or that it
// accepts and then cannot describe.
func FuzzParse(f *testing.F) {
	f.Add(yamlPolicy())
	f.Add("target: {address: 10.0.0.1, port: 0}\n" + yamlPolicy())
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
		if !c.TargetAddr().IsValid() || c.TargetDescription() == "" {
			t.Fatal("accepted without a target")
		}
	})
}
