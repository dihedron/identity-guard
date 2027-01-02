//go:build linux

package guard

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/identity"
)

// open makes sets in a directory of the test, where files stand for what is pinned.
func open(t *testing.T) *Sets {
	t.Helper()
	s, err := openSets(filepath.Join(t.TempDir(), "sets"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// pins is what a load does that gets as far as n of its names.
func pins(t *testing.T, n int, err error) func(string) error {
	return func(dir string) error {
		names := append([]string{mapPrefix + "policies"}, basePrograms...)
		for i, name := range names[:n] {
			if i > 0 {
				name = linkPrefix + name
			}
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return err
	}
}

func sets(t *testing.T, s *Sets) []string {
	t.Helper()
	all, err := list(s.root)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func inForce(t *testing.T, s *Sets, want bool) {
	t.Helper()
	if got, err := s.InForce(); err != nil || got != want {
		t.Errorf("in force: %v, %v", got, err)
	}
}

func TestReplace(t *testing.T) {
	s := open(t)
	log := slog.New(slog.DiscardHandler)
	all := len(basePrograms) + 1
	inForce(t, s, false)
	if err := s.replace(log, pins(t, all, nil)); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, true)
	first := sets(t, s)

	// wherever a change fails, the one before stays, and nothing of the new one
	failed := errors.New("no")
	for n := range all + 1 {
		if err := s.replace(log, pins(t, n, failed)); !errors.Is(err, failed) {
			t.Errorf("step %d: %v", n, err)
		}
		if got := sets(t, s); len(got) != 1 || got[0] != first[0] {
			t.Errorf("step %d: %v", n, got)
		}
	}

	// while the new one comes, the old one is there; then it is not
	err := s.replace(log, func(dir string) error {
		if !complete(first[0]) {
			t.Error("the old set went before the new one was there")
		}
		return pins(t, all, nil)(dir)
	})
	if got := sets(t, s); err != nil || len(got) != 1 || got[0] == first[0] {
		t.Errorf("after the change: %v, %v", got, err)
	}

	if err := s.Remove(); err != nil || len(sets(t, s)) != 0 {
		t.Errorf("removed: %v, %v", err, sets(t, s))
	}
	// the process was killed during a change
	left := filepath.Join(s.root, "1")
	if err := os.Mkdir(left, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = pins(t, 3, nil)(left)
	inForce(t, s, false)
	if err := s.replace(log, pins(t, all, nil)); err != nil || len(sets(t, s)) != 1 || sets(t, s)[0] == left {
		t.Errorf("after a change that did not end: %v, %v", err, sets(t, s))
	}
}

func TestOnlyOneChanges(t *testing.T) {
	s := open(t)
	if _, err := openSets(s.root); err == nil || !strings.Contains(err.Error(), "stop it first") {
		t.Errorf("a second one: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if again, err := openSets(s.root); err != nil {
		t.Errorf("after the first: %v", err)
	} else {
		_ = again.Close()
	}
	if _, err := openSets("/nowhere/sets"); err == nil {
		t.Error("made sets nowhere")
	}
	if all, err := list("/nowhere"); err != nil || all != nil {
		t.Errorf("no directory is no set: %v, %v", all, err)
	}
	if _, err := read("/nowhere/x"); err == nil {
		t.Error("read a set without a time")
	}
	if _, err := read("/nowhere/1"); err == nil {
		t.Error("read a set that is not there")
	}
}

func TestStateTable(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fd00::1")
	program := identity.FileID{Ino: 5, Dev: 3, Gen: 9}
	s := State{
		addresses: []netip.Addr{v6, v4, netip.MustParseAddr("192.0.2.2")},
		paths:     map[identity.FileID]string{program: "/opt/a"},
		keys: keys([]config.Rule{
			{Process: "a", UID: 0, Proto: "tcp", Address: v4, Port: 80, Action: config.Allow},
			{Process: "b", UID: 4294967294, Proto: "tcp", Address: v4, Port: 80, Action: config.Allow},
			{UID: config.AnyUser, Proto: "udp", Address: v6, Action: config.Deny},
		}, map[string]identity.FileID{"a": program, "b": {Ino: 6}}),
	}
	const want = `ADDRESS    PROTO  PORT  USER            PROCESS    ACTION
192.0.2.1  tcp    80    root            /opt/a     allow
192.0.2.1  tcp    80    uid 4294967294  not known  allow
fd00::1    udp    any   any             any        deny
192.0.2.2  any    any   (everyone)                 closed
fd00::1    any    any   (everyone)                 closed
`
	var out bytes.Buffer
	if err := s.Table(&out); err != nil || out.String() != want {
		t.Errorf("%v, got\n%swant\n%s", err, &out, want)
	}
}
