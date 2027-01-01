package config

import (
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"go.yaml.in/yaml/v3"
)

// The sizes of the tables in the kernel.
const (
	MaxAddresses = 256
	MaxGrants    = 16384 // written out: a user, a program, an address and a port
)

// Mode says whether the policy refuses, or only reports what it would refuse.
type Mode string

// The values of Mode.
const (
	Enforce Mode = "enforce"
	Observe Mode = "observe"
)

type UringMode string

const (
	UringCompatible UringMode = "compatible"
	UringAudit      UringMode = "audit"
	UringStrict     UringMode = "strict"
)

type Executable struct {
	Path   string `yaml:"path"`
	SHA256 string `yaml:"sha256"`
}

// Destination is what a grant is for: some addresses, and the same ports at each.
type Destination struct {
	Addresses []string `yaml:"addresses"`
	TCP       Ports    `yaml:"tcp"`
}

// Ports is a list of ports, or the word "any".
type Ports struct {
	Any  bool
	List []uint16
}

// UnmarshalYAML reads either form.
func (p *Ports) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == "any" {
		p.Any = true
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return typeError(node, "tcp is a list of ports, or the word any")
	}
	return node.Decode(&p.List)
}

// String is the ports for people.
func (p Ports) String() string {
	if p.Any {
		return "any"
	}
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(p.List), " ", ", "), "[]")
}

// Programs are the programs of a user, each with the names of its destinations.
type Programs map[string][]string

// UnmarshalYAML explains the form to those who have a list of programs.
func (p *Programs) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return typeError(node, "a user has programs, and each program a list of destinations: root: {agent: [metadata]}")
	}
	return node.Decode((*map[string][]string)(p))
}

// typeError is an error that does not keep the decoder from finding more.
func typeError(node *yaml.Node, message string) error {
	return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: %s", node.Line, message)}}
}

type Config struct {
	Mode    Mode `yaml:"mode"`
	IOUring struct {
		Mode UringMode `yaml:"mode"`
	} `yaml:"io_uring"`
	Destinations map[string]Destination `yaml:"destinations"`
	Executables  map[string]Executable  `yaml:"executables"`
	Users        map[string]Programs    `yaml:"users"`

	// Target is how the only destination was once written. It is here for its error.
	Target yaml.Node `yaml:"target"`
}

// Rule is a grant that is written out: one user, program, address and port.
type Rule struct {
	UID     uint32
	Program string
	Address netip.Addr
	Port    uint16 // 0 is any
}

func Parse(r io.Reader) (Config, error) {
	var c Config
	c.Mode = Enforce
	c.IOUring.Mode = UringCompatible
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	err := d.Decode(&c)
	if c.Target.Kind != 0 {
		return c, fmt.Errorf("line %d: target is now destinations: write destinations: {metadata: {addresses: [169.254.169.254], tcp: [80]}}, and for each user the programs with their destinations: root: {agent: [metadata]}", c.Target.Line)
	}
	if err != nil {
		return c, fmt.Errorf("decode YAML: %w", err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return c, fmt.Errorf("expected exactly one YAML document")
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

func (c Config) Validate() error {
	switch c.Mode {
	case Enforce, Observe:
	default:
		return fmt.Errorf("mode must be enforce or observe (got %q)", c.Mode)
	}
	if c.Mode == Observe && c.IOUring.Mode == UringStrict {
		return fmt.Errorf("io_uring.mode strict refuses, and mode observe refuses nothing: use io_uring.mode audit")
	}
	switch c.IOUring.Mode {
	case UringCompatible, UringAudit, UringStrict:
	default:
		return fmt.Errorf("io_uring.mode must be compatible, audit, or strict (got %q)", c.IOUring.Mode)
	}
	if len(c.Destinations) == 0 || len(c.Executables) == 0 || len(c.Users) == 0 {
		return fmt.Errorf("destinations, executables and users need at least one entry each")
	}
	if err := c.validateDestinations(); err != nil {
		return err
	}
	paths := map[string]string{}
	for id, e := range c.Executables {
		if id == "" || !filepath.IsAbs(e.Path) || filepath.Clean(e.Path) != e.Path || e.Path == "/" {
			return fmt.Errorf("executable %q: path must be a clean absolute file path", id)
		}
		if previous, ok := paths[e.Path]; ok {
			return fmt.Errorf("executables %q and %q specify the same path", previous, id)
		}
		paths[e.Path] = id
		if b, err := hex.DecodeString(e.SHA256); err != nil || len(b) != 32 {
			return fmt.Errorf("executable %q: sha256 must be exactly 64 hex characters", id)
		}
	}
	return c.validateGrants()
}

// parseAddress reads an address of one machine.
func parseAddress(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	switch {
	case err != nil:
		return ip, fmt.Errorf("%q is not an IP address", text)
	case ip.Zone() != "":
		return ip, fmt.Errorf("%q: write it without %%%s: it is protected on every interface", text, ip.Zone())
	case ip.Is4In6():
		return ip, fmt.Errorf("%q: write %s, which covers both forms", text, ip.Unmap())
	case ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return ip, fmt.Errorf("%q is not the address of one machine", text)
	}
	return ip, nil
}

// validateDestinations refuses addresses and ports that are wrong, or there twice.
func (c Config) validateDestinations() error {
	type place struct {
		ip   netip.Addr
		port uint16 // 0 is any
	}
	ports := map[place]string{} // the destination that has it
	protected := map[netip.Addr]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Destinations)) {
		d := c.Destinations[name]
		if name == "" || len(d.Addresses) == 0 || !d.TCP.Any && len(d.TCP.List) == 0 {
			return fmt.Errorf("destination %q: it needs a name, addresses, and ports in tcp (or the word any)", name)
		}
		list := d.TCP.List
		if d.TCP.Any {
			list = []uint16{0}
		} else if slices.Contains(list, 0) {
			return fmt.Errorf("destination %q: 0 is not a port; for all of them write tcp: any", name)
		}
		for _, text := range d.Addresses {
			ip, err := parseAddress(text)
			if err != nil {
				return fmt.Errorf("destination %q: %w", name, err)
			}
			if other, ok := ports[place{ip, 0}]; ok {
				return fmt.Errorf("destinations %q and %q both have %s, and the first has any port", other, name, ip)
			}
			if other, ok := protected[ip]; ok && d.TCP.Any {
				return fmt.Errorf("destinations %q and %q both have %s, and the second has any port", other, name, ip)
			}
			for _, port := range list {
				if other, ok := ports[place{ip, port}]; ok {
					return fmt.Errorf("destinations %q and %q both have %s with port %d", other, name, ip, port)
				}
				ports[place{ip, port}] = name
			}
			protected[ip] = name
		}
	}
	if len(protected) > MaxAddresses {
		return fmt.Errorf("%d addresses: the most are %d", len(protected), MaxAddresses)
	}
	return nil
}

// validateGrants refuses names that are not known, grants that come twice, and
// programs without one.
func (c Config) validateGrants() error {
	count := 0
	used := map[string]bool{}
	for user, programs := range c.Users {
		if user == "" || len(programs) == 0 {
			return fmt.Errorf("user %q: it needs a name and at least one program", user)
		}
		for program, destinations := range programs {
			if _, ok := c.Executables[program]; !ok {
				return fmt.Errorf("user %q: unknown executable %q", user, program)
			}
			if len(destinations) == 0 {
				return fmt.Errorf("user %q, executable %q: it needs at least one destination", user, program)
			}
			used[program] = true
			seen := map[string]bool{}
			for _, name := range destinations {
				d, ok := c.Destinations[name]
				if !ok {
					return fmt.Errorf("user %q, executable %q: unknown destination %q", user, program, name)
				}
				if seen[name] {
					return fmt.Errorf("user %q, executable %q: destination %q is there twice", user, program, name)
				}
				seen[name] = true
				count += len(d.Addresses) * max(1, len(d.TCP.List))
			}
		}
	}
	if count > MaxGrants {
		return fmt.Errorf("%d grants, counted for each user, program, address and port: the most are %d", count, MaxGrants)
	}
	for id := range c.Executables {
		if !used[id] {
			return fmt.Errorf("executable %q is not assigned to a user", id)
		}
	}
	return nil
}

// Addresses are all that is protected, in order.
func (c Config) Addresses() []netip.Addr {
	seen := map[netip.Addr]bool{}
	for _, d := range c.Destinations {
		for _, text := range d.Addresses {
			seen[netip.MustParseAddr(text)] = true // Validate has read it
		}
	}
	return slices.SortedFunc(maps.Keys(seen), netip.Addr.Compare)
}

// Closed are the destinations that nobody has a grant for, in order.
func (c Config) Closed() []string {
	open := map[string]bool{}
	for _, programs := range c.Users {
		for _, destinations := range programs {
			for _, name := range destinations {
				open[name] = true
			}
		}
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(c.Destinations)), func(name string) bool { return open[name] })
}

// Table writes who may reach what, and with what, for people to check.
func (c Config) Table(w io.Writer) error {
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	// a write that fails shows in Flush
	row := func(user, program, name string) {
		d := c.Destinations[name]
		_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", user, program, name, strings.Join(d.Addresses, ", "), d.TCP)
	}
	_, _ = fmt.Fprintln(t, "USER\tPROGRAM\tDESTINATION\tADDRESSES\tTCP")
	for _, user := range slices.Sorted(maps.Keys(c.Users)) {
		for _, program := range slices.Sorted(maps.Keys(c.Users[user])) {
			for _, name := range c.Users[user][program] {
				row(user, c.Executables[program].Path, name)
			}
		}
	}
	for _, name := range c.Closed() {
		row("(nobody)", "", name)
	}
	return t.Flush()
}

// Resolve writes out the grants, with the numbers that the accounts of this machine
// have for the users.
func (c Config) Resolve() ([]Rule, error) {
	return c.resolve(user.Lookup)
}

func (c Config) resolve(lookup func(string) (*user.User, error)) ([]Rule, error) {
	var rules []Rule
	seen := map[uint32]string{}
	for name, programs := range c.Users {
		u, err := lookup(name)
		if err != nil {
			return nil, fmt.Errorf("resolve user %q: %w", name, err)
		}
		n, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil || n == 4294967295 {
			return nil, fmt.Errorf("user %q has invalid Linux UID %q", name, u.Uid)
		}
		uid := uint32(n)
		if previous, ok := seen[uid]; ok {
			return nil, fmt.Errorf("accounts %q and %q share UID %d", previous, name, uid)
		}
		seen[uid] = name
		for program, destinations := range programs {
			for _, destination := range destinations {
				rules = append(rules, writeOut(uid, program, c.Destinations[destination])...)
			}
		}
	}
	return rules, nil
}

// writeOut makes the grants for each address and port of a destination.
func writeOut(uid uint32, program string, d Destination) (rules []Rule) {
	ports := d.TCP.List
	if d.TCP.Any {
		ports = []uint16{0}
	}
	for _, text := range d.Addresses {
		for _, port := range ports {
			rules = append(rules, Rule{UID: uid, Program: program, Address: netip.MustParseAddr(text), Port: port})
		}
	}
	return rules
}
