package config

import (
	"fmt"
	"os/user"
	"strings"
	"testing"
)

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func yamlPolicy() string {
	return fmt.Sprintf(`
executables:
  a: {path: /opt/clients/a, sha256: "%s"}
  b: {path: /opt/clients/b, sha256: "%s"}
  c: {path: /opt/clients/c, sha256: "%s"}
users:
  root: [a, b, c]
  developer: [c]
  admin: [b, c]
`, digest, digest, digest)
}

func TestUserMatrixAndDefaults(t *testing.T) {
	c, err := Parse(strings.NewReader(yamlPolicy()))
	if err != nil {
		t.Fatal(err)
	}
	if c.TargetAddr().String() != "169.254.169.254:80" || c.IOUring.Mode != UringCompatible {
		t.Fatal("wrong defaults")
	}
	rules, err := c.resolve(func(name string) (*user.User, error) {
		uids := map[string]string{"root": "0", "developer": "1000", "admin": "1001"}
		return &user.User{Username: name, Uid: uids[name]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint32]map[string]bool{}
	for _, r := range rules {
		if got[r.UID] == nil {
			got[r.UID] = map[string]bool{}
		}
		got[r.UID][r.ID] = true
	}
	expected := map[uint32][]string{0: {"a", "b", "c"}, 1000: {"c"}, 1001: {"b", "c"}}
	for uid, allowed := range expected {
		if len(got[uid]) != len(allowed) {
			t.Fatalf("UID %d unexpected rules: %v", uid, got[uid])
		}
		for _, id := range allowed {
			if !got[uid][id] {
				t.Fatalf("UID %d missing %q", uid, id)
			}
		}
	}
}

func TestInvalidConfig(t *testing.T) {
	base := yamlPolicy()
	cases := map[string]string{
		"unknown target":     base + "\ntarget: {adress: 192.0.2.1}\n",
		"wrong digest":       strings.Replace(base, digest, "bad", 1),
		"relative path":      strings.Replace(base, "/opt/clients/a", "a", 1),
		"missing grant":      strings.Replace(base, "developer: [c]", "developer: [x]", 1),
		"duplicate grant":    strings.Replace(base, "developer: [c]", "developer: [c, c]", 1),
		"duplicate path":     strings.Replace(base, "/opt/clients/b", "/opt/clients/a", 1),
		"ipv6":               base + "\ntarget: {address: '::ffff:169.254.169.254'}\n",
		"obsolete proxy":     base + "\nproxy: {port: 18081}\n",
		"multicast":          base + "\ntarget: {address: 224.0.0.1}\n",
		"bad port":           base + "\ntarget: {port: 65536}\n",
		"extra document":     base + "\n---\n{}\n",
		"duplicate yaml key": base + "\nusers: {}\n",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(input)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestResolveFailsClosed(t *testing.T) {
	c, err := Parse(strings.NewReader(yamlPolicy()))
	if err != nil {
		t.Fatal(err)
	}
	fns := []func(string) (*user.User, error){
		func(string) (*user.User, error) { return nil, fmt.Errorf("unknown account") },
		func(string) (*user.User, error) { return &user.User{Uid: "not-an-id"}, nil },
		func(string) (*user.User, error) { return &user.User{Uid: "1"}, nil },
	}
	for i, lookup := range fns {
		if _, err := c.resolve(lookup); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestAllPortsAndLoopback(t *testing.T) {
	c, err := Parse(strings.NewReader(yamlPolicy() + "\ntarget: {address: 127.0.0.1, port: 0}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Target.Port != 0 || c.TargetDescription() != "127.0.0.1 (all TCP ports)" {
		t.Fatalf("unexpected all-ports policy: %+v", c.Target)
	}
}

func TestUringModes(t *testing.T) {
	for _, mode := range []UringMode{UringCompatible, UringAudit, UringStrict} {
		c, err := Parse(strings.NewReader(yamlPolicy() + "\nio_uring: {mode: " + string(mode) + "}\n"))
		if err != nil || c.IOUring.Mode != mode {
			t.Fatalf("mode %q: got %q, err=%v", mode, c.IOUring.Mode, err)
		}
	}
	for _, override := range []string{
		"io_uring: {mode: unknown}", "io_uring: {mode: ''}",
		"io_uring: {mdoe: strict}", "io_uring: strict",
	} {
		if _, err := Parse(strings.NewReader(yamlPolicy() + "\n" + override + "\n")); err == nil {
			t.Fatalf("invalid io_uring config accepted: %s", override)
		}
	}
}

func TestModes(t *testing.T) {
	for text, want := range map[string]Mode{"": Enforce, "mode: enforce": Enforce, "mode: observe": Observe,
		"mode: observe\nio_uring: {mode: audit}": Observe} {
		if c, err := Parse(strings.NewReader(yamlPolicy() + "\n" + text + "\n")); err != nil || c.Mode != want {
			t.Errorf("%q: %q, %v", text, c.Mode, err)
		}
	}
	for _, text := range []string{"mode: ''", "mode: off", "mode: [observe]", "mode: observe\nio_uring: {mode: strict}"} {
		if _, err := Parse(strings.NewReader(yamlPolicy() + "\n" + text + "\n")); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}
