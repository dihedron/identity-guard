package config

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os/user"
	"slices"
	"strings"
	"testing"
)

//go:embed testdata/policy.yaml
var policy string

//go:embed testdata/table.txt
var table string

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

// accounts are the users of a machine.
func accounts(name string) (*user.User, error) {
	if uid, ok := map[string]string{"root": "0", "spire": "500"}[name]; ok {
		return &user.User{Uid: uid}, nil
	}
	return nil, user.UnknownUserError(name)
}

func TestWriteOut(t *testing.T) {
	c := parse(t, policy)
	if c.Mode != Enforce || c.IOUring.Mode != UringCompatible {
		t.Error("wrong defaults")
	}
	uids, errs := c.uids(accounts)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	rules := c.WriteOut(uids)
	var got []string
	for _, r := range rules {
		got = append(got, fmt.Sprintf("%s %q %d %s %s %d", r.Action, r.Process, r.UID, r.Proto, r.Address, r.Port))
	}
	want := []string{
		`allow "plugin" 500 tcp 169.254.169.254 80`, `allow "plugin" 500 tcp fe80::a9fe:a9fe 80`,
		`allow "tool" 4294967295 tcp 169.254.170.2 80`, `allow "tool" 4294967295 tcp 169.254.170.2 8080`,
		`deny "tool" 998 tcp 169.254.170.2 80`, `deny "tool" 998 tcp 169.254.170.2 8080`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if got := fmt.Sprint(c.Addresses()); got != "[169.254.169.254 169.254.170.2 192.0.2.1 fe80::a9fe:a9fe]" {
		t.Errorf("protected: %s", got)
	}
	if got := c.Closed(); !slices.Equal(got, []string{"closed"}) {
		t.Errorf("closed: %q", got)
	}
	if got := c.Wide(); len(got) != 1 || got[0].Process != "tool" {
		t.Errorf("wide: %v", got)
	}

	// any process, at any port
	c = parse(t, change(t, "{process: plugin, user: spire, destination: metadata", "{process: plugin, user: spire, destination: metadata, action: allow}\n  - {process: any, user: spire, destination: closed"))
	if rules = c.WriteOut(uids); rules[2].Process != "" || rules[2].Port != 0 {
		t.Errorf("%v", rules)
	}
}

// TestOpenOverUDP has names for everyone beside the service that is closed.
func TestOpenOverUDP(t *testing.T) {
	names := func(ports string) string {
		text := change(t, "  closed:", "  names:\n    - {proto: udp, address: 169.254.169.254, ports: "+ports+"}\n  closed:")
		return strings.Replace(text, "policies:", "policies:\n  - {process: any, user: any, destination: names, action: allow}", 1)
	}
	c := parse(t, names("[53, 123]"))
	rules := c.WriteOut(nil)
	if r := rules[0]; r.Proto != "udp" || r.Process != "" || r.UID != AnyUser || r.Port != 53 || rules[1].Port != 123 || rules[2].Proto != "tcp" {
		t.Errorf("%v", rules)
	}
	if len(c.Wide()) != 2 {
		t.Errorf("no warning of what is open: %v", c.Wide())
	}
	if _, err := Parse(strings.NewReader(names("any"))); err == nil || !strings.Contains(err.Error(), "without protection") {
		t.Errorf("got %v", err)
	}
}

func TestTable(t *testing.T) {
	var out bytes.Buffer
	if err := parse(t, policy).Table(&out); err != nil || out.String() != table {
		t.Errorf("%v, got\n%swant\n%s", err, &out, table)
	}
}

// TestInvalid has a change of the policy for each error, and a part of its text.
func TestPackaged(t *testing.T) {
	if got := parse(t, policy).Packaged(); got != nil {
		t.Errorf("none says so: %v", got)
	}
	c := parse(t, change(t, digest, Packaged))
	if got := c.Packaged(); len(got) != 1 {
		t.Errorf("one says so: %v", got)
	}
	if _, err := Parse(strings.NewReader(change(t, digest, "Packaged"))); err == nil || !strings.Contains(err.Error(), "or the word packaged") {
		t.Errorf("another word: %v", err)
	}
}

func TestInvalid(t *testing.T) {
	const last = "user: backup, destination: containers, action: deny}"
	for name, c := range map[string]struct{ from, to, want string }{
		"field":                {"ports: any}", "ports: any, port: 1}", "port not found"},
		"digest":               {digest, "bad", "64 hex"},
		"relative path":        {"/opt/clients/tool", "tool", "absolute"},
		"same path":            {"/opt/clients/tool", "/opt/clients/plugin", "same path"},
		"process called any":   {"  tool: {path", "  any: {path", `"any" is not a name`},
		"user called any":      {"  backup:", "  any:", `"any" is not a name`},
		"place called any":     {"  closed:", "  any:", `"any" is not a name`},
		"no destinations":      {policy, "mode: observe", "nothing to protect"},
		"user twice":           {"  backup:", "  spire:", "already defined"},
		"name and uid":         {"{uid: 998}", "{name: x, uid: 998}", "a name or a uid"},
		"no name, no uid":      {"{uid: 998}", "{}", "a name or a uid"},
		"uid of nobody":        {"uid: 998", "uid: 4294967295", "no account"},
		"uid too large":        {"uid: 998", "uid: 4294967296", "4294967296"},
		"name as address":      {"192.0.2.1", "example.org", "not an IP address"},
		"network":              {"192.0.2.1", "192.0.2.0/24", "not an IP address"},
		"zone":                 {"fe80::a9fe:a9fe", "fe80::a9fe:a9fe%eth0", "without %eth0"},
		"mapped":               {"fe80::a9fe:a9fe", "::ffff:192.0.2.9", "write 192.0.2.9"},
		"multicast":            {"192.0.2.1", "224.0.0.1", "one machine"},
		"broadcast":            {"192.0.2.1", "255.255.255.255", "one machine"},
		"unspecified":          {"fe80::a9fe:a9fe", "::", "one machine"},
		"no address":           {"closed:\n    - {proto: tcp, address: 192.0.2.1, ports: any}", "closed: []", "at least one address"},
		"udp":                  {"{proto: tcp, address: 192.0.2.1", "{proto: udp, address: 192.0.2.1", ""},
		"another proto":        {"{proto: tcp, address: 192.0.2.1", "{proto: icmp, address: 192.0.2.1", "proto must be tcp or udp"},
		"no proto":             {"{proto: tcp, address: 192.0.2.1", "{address: 192.0.2.1", "proto must be tcp or udp"},
		"same port, udp":       {"{proto: tcp, address: 192.0.2.1, ports: any}", "{proto: udp, address: 169.254.169.254, ports: [80]}", ""},
		"udp beside any":       {"{proto: tcp, address: 192.0.2.1, ports: any}", "{proto: udp, address: 169.254.169.254, ports: any}", ""},
		"udp twice":            {"{proto: tcp, address: 192.0.2.1, ports: any}", "{proto: udp, address: 192.0.2.1, ports: [53, 53]}", "twice with udp port 53"},
		"no port":              {"ports: any", "ports: []", "needs ports"},
		"port 0":               {"[80, 8080]", "[0]", "ports: any"},
		"port too large":       {"[80, 8080]", "[65536]", "65536"},
		"port as a word":       {"ports: any", "ports: all", "the word any"},
		"port twice":           {"[80, 8080]", "[80, 80]", "twice with tcp port 80"},
		"address and port":     {"address: 169.254.170.2, ports: [80", "address: 169.254.169.254, ports: [80", "twice with tcp port 80"},
		"any beside a port":    {"address: 169.254.170.2", "address: 192.0.2.1", "once with any port"},
		"any after a port":     {"192.0.2.1", "169.254.169.254", "once with any port"},
		"another port":         {"{proto: tcp, address: 192.0.2.1, ports: any}", "{proto: tcp, address: 169.254.170.2, ports: [443]}", ""},
		"unknown process":      {"{process: plugin", "{process: plugins", `unknown process "plugins"`},
		"unknown user":         {"user: spire", "user: root", `unknown user "root"`},
		"unknown destination":  {"destination: metadata", "destination: matadata", `unknown destination "matadata"`},
		"action":               {"action: deny", "action: reject", "allow or deny"},
		"no action":            {", action: deny", "", "allow or deny"},
		"unused user":          {"user: spire", "user: any", `user "spire" has no policy`},
		"unused process":       {"{process: plugin", "{process: any", `process "plugin" has no policy`},
		"policy twice":         {last, "user: any, destination: containers, action: allow}", "there are two"},
		"both actions":         {last, "user: any, destination: containers, action: deny}", "there are two"},
		"deny beside any":      {last, last + "\n  - {process: any, user: backup, destination: containers, action: allow}", "a copy of the program"},
		"deny beside any, any": {last, last + "\n  - {process: any, user: any, destination: containers, action: allow}", "a copy of the program"},
		"deny beside another":  {last, last + "\n  - {process: any, user: spire, destination: containers, action: allow}", ""},
		"deny a user":          {last, last + "\n  - {process: any, user: spire, destination: metadata, action: deny}", ""},
		"no protection":        {last, last + "\n  - {process: any, user: any, destination: closed, action: allow}", "without protection"},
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
	for _, text := range []string{"", "a: [", policy + "\nproxy: {port: 18081}\n"} {
		if _, err := Parse(strings.NewReader(text)); err == nil {
			t.Errorf("accepted: %q", text)
		}
	}
}

func TestLimits(t *testing.T) {
	list := func(n int) string {
		var out strings.Builder
		for i := range n {
			fmt.Fprintf(&out, "- {proto: tcp, address: 10.0.%d.%d, ports: [1]}\n    ", (i+1)/256, (i+1)%256)
		}
		return out.String()
	}
	const line = "- {proto: tcp, address: 192.0.2.1, ports: any}"
	parse(t, change(t, line, list(MaxAddresses-3))) // the policy has three more
	_, err := Parse(strings.NewReader(change(t, line, list(MaxAddresses-2))))
	if err == nil || !strings.Contains(err.Error(), "257 addresses") {
		t.Errorf("got %v", err)
	}
	var ports []string
	for i := range MaxPolicies / 2 {
		ports = append(ports, fmt.Sprint(i+1))
	}
	_, err = Parse(strings.NewReader(change(t, "[80, 8080]", "["+strings.Join(ports, ",")+"]")))
	if err == nil || !strings.Contains(err.Error(), "the most are 16384") {
		t.Errorf("got %v", err)
	}
}

func TestUIDsFail(t *testing.T) {
	c := parse(t, policy)
	for want, lookup := range map[string]func(string) (*user.User, error){
		"unknown account":          func(string) (*user.User, error) { return nil, errors.New("unknown account") },
		"not-an-id":                func(string) (*user.User, error) { return &user.User{Uid: "not-an-id"}, nil },
		"4294967295":               func(string) (*user.User, error) { return &user.User{Uid: "4294967295"}, nil },
		`"backup" has the UID 998`: func(string) (*user.User, error) { return &user.User{Uid: "998"}, nil },
	} {
		uids, errs := c.uids(lookup)
		if len(uids) != 1 || len(errs) != 1 || !strings.Contains(errs["spire"].Error(), want) {
			t.Errorf("%v, %v, want %q", uids, errs, want)
		}
	}
}

func TestWithout(t *testing.T) {
	c := parse(t, policy)
	bad := errors.New("bad")
	for name, test := range map[string]struct {
		users, processes map[string]error
		left             []string
	}{
		"nothing":        {nil, nil, []string{"plugin spire", "tool any", "tool backup"}},
		"a user":         {map[string]error{"spire": bad}, nil, []string{"tool any", "tool backup"}},
		"a program":      {nil, map[string]error{"plugin": bad}, []string{"tool any", "tool backup"}},
		"who is denied":  {map[string]error{"backup": bad}, nil, []string{"plugin spire"}},
		"what is denied": {nil, map[string]error{"tool": bad}, []string{"plugin spire"}},
		"all at once":    {map[string]error{"spire": bad}, map[string]error{"tool": bad}, nil},
	} {
		got := c.Without(test.users, test.processes)
		var left []string
		for _, p := range got.Policies {
			left = append(left, p.Process+" "+p.User)
		}
		if !slices.Equal(left, test.left) {
			t.Errorf("%s: left %q, want %q", name, left, test.left)
		}
		if len(got.Addresses()) != 4 {
			t.Errorf("%s: an address is open", name)
		}
	}
	if len(c.Policies) != 3 {
		t.Error("the configuration itself has changed")
	}
}

func TestCheckLocal(t *testing.T) {
	_, mine, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	mine.IP = net.ParseIP("192.0.2.1")
	c := parse(t, policy)
	if err := c.CheckLocal(nil); err != nil {
		t.Errorf("no address is local: %v", err)
	}
	if err := c.CheckLocal([]net.Addr{mine}); err == nil || !strings.Contains(err.Error(), "local: true") {
		t.Errorf("one of this machine: %v", err)
	}
	if err := parse(t, change(t, "192.0.2.1, ports: any", "192.0.2.1, ports: any, local: true")).CheckLocal([]net.Addr{mine}); err != nil {
		t.Errorf("meant to be: %v", err)
	}
	if err := parse(t, change(t, "192.0.2.1", "127.3.3.3")).CheckLocal(nil); err == nil {
		t.Error("the loopback was accepted")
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
