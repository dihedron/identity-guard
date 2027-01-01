package config

import (
	"bytes"
	_ "embed"
	"fmt"
	"os/user"
	"slices"
	"strings"
	"testing"
)

//go:embed testdata/policy.yaml
var policy string

//go:embed testdata/table.txt
var table string

//go:embed testdata/old.yaml
var old string

const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func parse(t *testing.T, text string) Config {
	t.Helper()
	c, err := Parse(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// change replaces a text that has to be in the policy.
func change(t *testing.T, from, to string) string {
	t.Helper()
	if !strings.Contains(policy, from) {
		t.Fatalf("%q is not in the policy", from)
	}
	return strings.Replace(policy, from, to, 1)
}

func TestResolveWritesOutTheGrants(t *testing.T) {
	c := parse(t, policy)
	if c.Mode != Enforce || c.IOUring.Mode != UringCompatible {
		t.Error("wrong defaults")
	}
	rules, err := c.resolve(func(name string) (*user.User, error) {
		return &user.User{Uid: map[string]string{"root": "0", "developer": "1000"}[name]}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rules {
		got = append(got, fmt.Sprintf("%d %s %s %d", r.UID, r.Program, r.Address, r.Port))
	}
	slices.Sort(got)
	want := []string{
		"0 a 169.254.169.254 80", "0 a fd00:ec2::254 80", "0 a fe80::a9fe:a9fe 80",
		"0 b 169.254.169.254 80", "0 b 169.254.170.2 80", "0 b 169.254.170.2 8080", "0 b fd00:ec2::254 80", "0 b fe80::a9fe:a9fe 80",
		"1000 b 169.254.170.2 80", "1000 b 169.254.170.2 8080",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := fmt.Sprint(c.Addresses()); got != "[169.254.169.254 169.254.170.2 192.0.2.1 fd00:ec2::254 fe80::a9fe:a9fe]" {
		t.Errorf("protected: %s", got)
	}
	if got := c.Closed(); !slices.Equal(got, []string{"closed"}) {
		t.Errorf("closed: %q", got)
	}
	if got := writeOut(0, "a", c.Destinations["closed"]); len(got) != 1 || got[0].Port != 0 {
		t.Errorf("any port: %v", got)
	}
}

func TestTable(t *testing.T) {
	var out bytes.Buffer
	if err := parse(t, policy).Table(&out); err != nil || out.String() != table {
		t.Errorf("%v, got\n%swant\n%s", err, &out, table)
	}
}

// TestInvalid has a change of the policy for each error, and a part of its text.
func TestInvalid(t *testing.T) {
	for name, c := range map[string]struct{ from, to, want string }{
		"field":                {"tcp: any", "tcp: any\n    udp: [53]", "udp"},
		"digest":               {digest, "bad", "64 hex"},
		"relative path":        {"/opt/clients/a", "a", "absolute"},
		"same path":            {"/opt/clients/b", "/opt/clients/a", "same path"},
		"unknown program":      {"    a: [metadata]", "    x: [metadata]", `unknown executable "x"`},
		"unused program":       {"    a: [metadata]\n", "", `"a" is not assigned`},
		"unknown destination":  {"a: [metadata]", "a: [matadata]", `unknown destination "matadata"`},
		"destination twice":    {"a: [metadata]", "a: [metadata, metadata]", "twice"},
		"no destination":       {"a: [metadata]", "a: []", "at least one destination"},
		"user without program": {"\n    b: [containers]\n", " {}\n", "at least one program"},
		"list of programs":     {"\n    b: [containers]\n", " [b]\n", "line 18: a user has programs"},
		"user twice":           {"  developer:", "  root:", "already defined"},
		"name":                 {"192.0.2.1", "example.org", "not an IP address"},
		"network":              {"192.0.2.1", "192.0.2.0/24", "not an IP address"},
		"zone":                 {"fe80::a9fe:a9fe", "fe80::a9fe:a9fe%eth0", "without %eth0"},
		"mapped":               {"fd00:ec2::254", "::ffff:192.0.2.9", "write 192.0.2.9"},
		"multicast":            {"192.0.2.1", "224.0.0.1", "one machine"},
		"broadcast":            {"192.0.2.1", "255.255.255.255", "one machine"},
		"unspecified":          {"fd00:ec2::254", "::", "one machine"},
		"no address":           {"[192.0.2.1]", "[]", "needs a name, addresses"},
		"no port":              {"tcp: any", "tcp: []", "needs a name, addresses"},
		"port 0":               {"tcp: [80]", "tcp: [0]", "tcp: any"},
		"port too large":       {"tcp: [80]", "tcp: [65536]", "65536"},
		"port as a word":       {"tcp: any", "tcp: all", "the word any"},
		"port twice":           {"tcp: [80]", "tcp: [80, 80]", "port 80"},
		"address twice":        {"192.0.2.1", "192.0.2.1, 192.0.2.1", "any port"},
		"any beside a port":    {"169.254.170.2", "192.0.2.1", "any port"},
		"any after a port":     {"192.0.2.1", "192.0.2.7, 192.0.2.1]\n    tcp: any\n  zero:\n    addresses: [192.0.2.1", "any port"},
		"any last":             {"closed:", "zero:", ""},
		"extra document":       {"users:", "---\nusers:", "exactly one YAML document"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(change(t, c.from, c.to)))
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
	for _, text := range []string{"", policy + "\n---\n{}\n", policy + "\nproxy: {port: 18081}\n", "a: [", "mode: observe\n"} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Errorf("accepted: %q", text)
		}
	}
}

// An address can have a place in two destinations, if the ports are others.
func TestOneAddressInTwoDestinations(t *testing.T) {
	c := parse(t, change(t, "[192.0.2.1]\n    tcp: any", "[169.254.170.2]\n    tcp: [443]"))
	if len(c.Addresses()) != 4 {
		t.Errorf("protected: %v", c.Addresses())
	}
	_, err := Parse(strings.NewReader(change(t, "192.0.2.1", "169.254.170.2")))
	if err == nil || !strings.Contains(err.Error(), "any port") {
		t.Errorf("any port beside others: %v", err)
	}
}

func TestOldConfiguration(t *testing.T) {
	for _, text := range []string{old, "target: {adress: x}\n" + policy, "target:\n" + policy} {
		if _, err := Parse(strings.NewReader(text)); err == nil || !strings.Contains(err.Error(), "line 1: target is now destinations") {
			t.Errorf("got %v", err)
		}
	}
}

func TestLimits(t *testing.T) {
	list := func(n int, format string) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(format, (i+1)/256, (i+1)%256))
		}
		return strings.Join(out, ", ")
	}
	// the policy has four more
	parse(t, change(t, "192.0.2.1", list(MaxAddresses-4, "10.0.%d.%d")))
	_, err := Parse(strings.NewReader(change(t, "192.0.2.1", list(MaxAddresses-3, "10.0.%d.%d"))))
	if err == nil || !strings.Contains(err.Error(), "257 addresses") {
		t.Errorf("got %v", err)
	}
	var ports []string
	for i := range MaxGrants / 2 {
		ports = append(ports, fmt.Sprint(i+1))
	}
	_, err = Parse(strings.NewReader(change(t, "[80, 8080]", "["+strings.Join(ports, ",")+"]")))
	if err == nil || !strings.Contains(err.Error(), "the most are 16384") {
		t.Errorf("got %v", err)
	}
}

func TestResolveFails(t *testing.T) {
	c := parse(t, policy)
	for i, lookup := range []func(string) (*user.User, error){
		func(string) (*user.User, error) { return nil, fmt.Errorf("unknown account") },
		func(string) (*user.User, error) { return &user.User{Uid: "not-an-id"}, nil },
		func(string) (*user.User, error) { return &user.User{Uid: "4294967295"}, nil },
		func(string) (*user.User, error) { return &user.User{Uid: "1"}, nil }, // two with one number
	} {
		if _, err := c.resolve(lookup); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestUringModes(t *testing.T) {
	for _, mode := range []UringMode{UringCompatible, UringAudit, UringStrict} {
		if c := parse(t, policy+"\nio_uring: {mode: "+string(mode)+"}\n"); c.IOUring.Mode != mode {
			t.Errorf("mode %q: got %q", mode, c.IOUring.Mode)
		}
	}
	for _, override := range []string{
		"io_uring: {mode: unknown}", "io_uring: {mode: ''}",
		"io_uring: {mdoe: strict}", "io_uring: strict",
	} {
		if _, err := Parse(strings.NewReader(policy + "\n" + override + "\n")); err == nil {
			t.Errorf("invalid io_uring config accepted: %s", override)
		}
	}
}

func TestModes(t *testing.T) {
	for text, want := range map[string]Mode{"": Enforce, "mode: enforce": Enforce, "mode: observe": Observe,
		"mode: observe\nio_uring: {mode: audit}": Observe} {
		if c := parse(t, policy+"\n"+text+"\n"); c.Mode != want {
			t.Errorf("%q: %q", text, c.Mode)
		}
	}
	for _, text := range []string{"mode: ''", "mode: off", "mode: [observe]", "mode: observe\nio_uring: {mode: strict}"} {
		if _, err := Parse(strings.NewReader(policy + "\n" + text + "\n")); err == nil {
			t.Errorf("%q was accepted", text)
		}
	}
}
