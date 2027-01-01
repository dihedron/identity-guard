//go:build linux

package sums

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/identity-guard/internal/identity"
)

var one, two = strings.Repeat("1", 64), strings.Repeat("ab", 32)

// own opens a file of the test, which root does not own.
func own(path string) (*os.File, error) { return os.Open(path) } //nolint:gosec // its own

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestOf(t *testing.T) {
	dir := t.TempDir()
	// try compares the sum of /usr/bin/a, or the words of its error
	try := func(when, want string) {
		t.Helper()
		found, bad := of(dir, own, []string{"/usr/bin/a"})
		got, err := found["/usr/bin/a"], bad["/usr/bin/a"]
		if (err == nil) != (got != "") || got != want && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %q, %v", when, got, err)
		}
	}
	try("no file", "has the sum of /usr/bin/a")
	write(t, dir, "b", one+"  /usr/bin/b\n")
	try("another program", "has the sum of /usr/bin/a")
	write(t, dir, "a", "# of the package a\n\n"+strings.ToUpper(two)+" */usr/bin/a\n")
	try("there", two)
	write(t, dir, "again", two+"  /usr/bin/a\n")
	try("twice the same", two)
	for _, name := range []string{"a.dpkg-new", ".a.swp", "a~", "a;65a1b2c3"} {
		write(t, dir, name, "not yet complete")
	}
	try("files of a moment", two)
	write(t, dir, "again", one+"  /usr/bin/a\n")
	try("two that differ", "2 different sums")
	write(t, dir, "again", "garbage")
	try("garbage", "again: line 1 is not one of sha256sum")
	write(t, dir, "again", strings.Repeat("#", maxSize+1))
	try("too big", "more than 65536 bytes")
	write(t, dir, "again", "")
	for i := range maxFiles {
		write(t, dir, fmt.Sprint(i), "")
	}
	try("too many", "more than 1024 files")
}

func TestOfWithoutDirectory(t *testing.T) {
	if found, bad := of("/nowhere", own, []string{"/a"}); len(found) != 0 || !strings.Contains(fmt.Sprint(bad["/a"]), "has the sum of /a") {
		t.Errorf("%v %v", found, bad)
	}
	// it is not even looked at if nobody asks for a sum
	if found, bad := of("/etc/passwd", own, nil); len(found)+len(bad) != 0 {
		t.Errorf("%v %v", found, bad)
	}
	if _, bad := of("/etc/passwd", own, []string{"/a"}); bad["/a"] == nil {
		t.Error("read a file as a directory")
	}
	// for real, a file has to be of root
	dir := t.TempDir()
	write(t, dir, "a", one+"  /a\n")
	if os.Getuid() != 0 {
		if _, bad := of(dir, identity.OpenProtected, []string{"/a"}); bad["/a"] == nil {
			t.Error("a file of somebody else was read")
		}
	}
	if _, bad := Of([]string{"/nowhere/program"}); bad["/nowhere/program"] == nil {
		t.Error("a sum for a program that is not there")
	}
}

func TestParseRefuses(t *testing.T) {
	for _, line := range []string{
		one, one + " ", one + "  ", one + " /a", one + "  a", one + "  /a/../b", one[1:] + "  /a", "x" + one[1:] + "  /a",
		`\` + one + `  /a\nb`, one + "  /a\n" + one,
	} {
		if err := parse([]byte(line), map[string]map[string]bool{}); err == nil {
			t.Errorf("accepted: %q", line)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(one + "  /usr/bin/a\n"))
	f.Add([]byte("# no\n\n" + two + " */b"))
	f.Fuzz(func(t *testing.T, text []byte) {
		all := map[string]map[string]bool{}
		if err := parse(text, all); err != nil {
			return
		}
		for path, sums := range all {
			for sum := range sums {
				if len(sum) != 64 || !filepath.IsAbs(path) {
					t.Fatalf("%q for %q", sum, path)
				}
			}
		}
	})
}
