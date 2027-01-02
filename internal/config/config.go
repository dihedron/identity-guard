package config

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"net"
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
	MaxPolicies  = 16384 // written out for each address and port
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

// Any is the word for every user, every process or every port.
const Any = "any"

// Action is what a policy does.
type Action string

// The values of Action.
const (
	Allow Action = "allow"
	Deny  Action = "deny"
)

// Place is an address with some of its ports.
type Place struct {
	Proto   string `yaml:"proto"`
	Address string `yaml:"address"`
	Ports   Ports  `yaml:"ports"`
	Local   bool   `yaml:"local"` // it is meant to be an address of this machine
}

// User is an account, by its name or its number.
type User struct {
	Name string  `yaml:"name"`
	UID  *uint32 `yaml:"uid"`
}

// Packaged stands for a sum that the package of the program brings.
const Packaged = "packaged"

// Packaged are the paths of the programs whose sums come with their packages.
func (c Config) Packaged() []string {
	var paths []string
	for _, p := range c.Processes {
		if p.SHA256 == Packaged {
			paths = append(paths, p.Path)
		}
	}
	slices.Sort(paths)
	return paths
}

// Process is a program, and the sum that its file must have.
type Process struct {
	Path    string `yaml:"path"`
	SHA256  string `yaml:"sha256"`  // or Packaged
	Dynamic bool   `yaml:"dynamic"` // it loads shared libraries, and that is accepted
}

// Policy says whether a process of a user may reach a destination. Each is a name
// from the lists of the configuration; the process and the user can be Any.
type Policy struct {
	Process     string `yaml:"process"`
	User        string `yaml:"user"`
	Destination string `yaml:"destination"`
	Action      Action `yaml:"action"`
}

// Ports is a list of ports, or the word "any".
type Ports struct {
	Any  bool
	List []uint16
}

// UnmarshalYAML reads either form.
func (p *Ports) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == Any {
		p.Any = true
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return typeError(node, "ports is a list, or the word any")
	}
	return node.Decode(&p.List)
}

// String is the ports for people.
func (p Ports) String() string {
	if p.Any {
		return Any
	}
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(p.List), " ", ", "), "[]")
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
	Destinations map[string][]Place `yaml:"destinations"`
	Users        map[string]User    `yaml:"users"`
	Processes    map[string]Process `yaml:"processes"`
	Policies     []Policy           `yaml:"policies"`
}

// AnyUser is the number for every user in a Rule. No account can have it.
const AnyUser = 1<<32 - 1

// Rule is a policy that is written out: one protocol, address and port.
type Rule struct {
	Process string // empty is any
	UID     uint32 // AnyUser is any
	Proto   string // tcp or udp
	Address netip.Addr
	Port    uint16 // 0 is any
	Action  Action
}

func Parse(r io.Reader) (Config, error) {
	var c Config
	c.Mode = Enforce
	c.IOUring.Mode = UringCompatible
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("decode YAML: %w", err)
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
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
	if len(c.Destinations) == 0 {
		return fmt.Errorf("destinations: there is nothing to protect")
	}
	for _, check := range []func() error{c.validateDestinations, c.validateUsers, c.validateProcesses, c.validatePolicies} {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

// checkName refuses names that a policy could not use.
func checkName(list, name string) error {
	if name == "" || name == Any {
		return fmt.Errorf("%s: %q is not a name that one can give", list, name)
	}
	return nil
}

func (c Config) validateUsers() error {
	for _, name := range slices.Sorted(maps.Keys(c.Users)) {
		if err := checkName("users", name); err != nil {
			return err
		}
		u := c.Users[name]
		if (u.Name == "") == (u.UID == nil) {
			return fmt.Errorf("user %q: it needs a name or a uid, and not both", name)
		}
		if u.UID != nil && *u.UID == AnyUser {
			return fmt.Errorf("user %q: no account can have the uid %d", name, *u.UID)
		}
	}
	return nil
}

func (c Config) validateProcesses() error {
	paths := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Processes)) {
		if err := checkName("processes", name); err != nil {
			return err
		}
		p := c.Processes[name]
		if !filepath.IsAbs(p.Path) || filepath.Clean(p.Path) != p.Path || p.Path == "/" {
			return fmt.Errorf("process %q: path must be a clean absolute file path", name)
		}
		if other, ok := paths[p.Path]; ok {
			return fmt.Errorf("processes %q and %q have the same path", other, name)
		}
		paths[p.Path] = name
		if b, err := hex.DecodeString(p.SHA256); p.SHA256 != Packaged && (err != nil || len(b) != 32) {
			return fmt.Errorf("process %q: sha256 must be exactly 64 hex characters, or the word %s", name, Packaged)
		}
	}
	return nil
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

// check refuses a place that is wrong by itself, and returns its address.
func (p Place) check() (netip.Addr, error) {
	if p.Proto != "tcp" && p.Proto != "udp" {
		return netip.Addr{}, fmt.Errorf("proto must be tcp or udp (got %q)", p.Proto)
	}
	ip, err := parseAddress(p.Address)
	switch {
	case err != nil:
		return ip, err
	case !p.Ports.Any && len(p.Ports.List) == 0:
		return ip, fmt.Errorf("%s needs ports, or the word any", ip)
	case slices.Contains(p.Ports.List, 0):
		return ip, fmt.Errorf("0 is not a port; for all of them write ports: any")
	}
	return ip, nil
}

// endpoint is what a destination protects: a port of an address.
type endpoint struct {
	proto string
	ip    netip.Addr
	port  uint16 // 0 is any
}

// endpoints are those that are in a configuration so far.
type endpoints struct {
	ports map[endpoint]bool
	used  map[endpoint]bool // with port 0: an address that has ports of this protocol
}

// add takes the ports of a place, and refuses those that are there.
func (e endpoints) add(place Place, ip netip.Addr) error {
	whole := endpoint{place.Proto, ip, 0}
	if e.ports[whole] || e.used[whole] && place.Ports.Any {
		return fmt.Errorf("%s is there twice, and once with any port of %s", ip, place.Proto)
	}
	for _, port := range place.Ports.orZero() {
		one := endpoint{place.Proto, ip, port}
		if e.ports[one] {
			return fmt.Errorf("%s is there twice with %s port %d", ip, place.Proto, port)
		}
		e.ports[one] = true
	}
	e.used[whole] = true
	return nil
}

// validateDestinations refuses addresses and ports that are wrong, or there twice.
func (c Config) validateDestinations() error {
	all := endpoints{ports: map[endpoint]bool{}, used: map[endpoint]bool{}}
	for _, name := range slices.Sorted(maps.Keys(c.Destinations)) {
		if err := checkName("destinations", name); err != nil {
			return err
		}
		if len(c.Destinations[name]) == 0 {
			return fmt.Errorf("destination %q: it needs at least one address", name)
		}
		for _, place := range c.Destinations[name] {
			ip, err := place.check()
			if err == nil {
				err = all.add(place, ip)
			}
			if err != nil {
				return fmt.Errorf("destination %q: %w", name, err)
			}
		}
	}
	if n := len(c.Addresses()); n > MaxAddresses {
		return fmt.Errorf("%d addresses: the most are %d", n, MaxAddresses)
	}
	return nil
}

// orZero is the list of ports, or 0 for any.
func (p Ports) orZero() []uint16 {
	if p.Any {
		return []uint16{0}
	}
	return p.List
}

// String is a policy for messages.
func (p Policy) String() string {
	return fmt.Sprintf("policy {process: %s, user: %s, destination: %s, action: %s}", p.Process, p.User, p.Destination, p.Action)
}

// covers says whether two names, of which one can be Any, have something in common.
func covers(a, b string) bool { return a == b || a == Any || b == Any }

// checkNames refuses a policy with an action or a name that is not known.
func (c Config) checkNames(p Policy) error {
	if p.Action != Allow && p.Action != Deny {
		return fmt.Errorf("%s: action must be allow or deny", p)
	}
	if _, ok := c.Destinations[p.Destination]; !ok {
		return fmt.Errorf("%s: unknown destination %q", p, p.Destination)
	}
	if _, ok := c.Users[p.User]; !ok && p.User != Any {
		return fmt.Errorf("%s: unknown user %q", p, p.User)
	}
	if _, ok := c.Processes[p.Process]; !ok && p.Process != Any {
		return fmt.Errorf("%s: unknown process %q", p, p.Process)
	}
	return nil
}

// checkOpen refuses a policy that leaves nothing of the protection of an address.
func (c Config) checkOpen(p Policy) error {
	if p.Process != Any || p.User != Any || p.Action != Allow {
		return nil
	}
	for _, place := range c.Destinations[p.Destination] {
		if place.Ports.Any {
			return fmt.Errorf("%s: this leaves %s without protection over %s: take it out of the destinations", p, place.Address, place.Proto)
		}
	}
	return nil
}

// checkCopies refuses a policy that denies a program what a copy of it may do.
func (c Config) checkCopies(p Policy) error {
	if p.Action != Deny || p.Process == Any {
		return nil
	}
	for _, other := range c.Policies {
		if other.Action == Allow && other.Process == Any && other.Destination == p.Destination && covers(other.User, p.User) {
			return fmt.Errorf("%s: a copy of the program would get through, as another policy allows any process", p)
		}
	}
	return nil
}

// checkUsed refuses a name that no policy has. Kind is what the names are for.
func checkUsed[T any](kind string, names map[string]T, used map[string]bool) error {
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if !used[name] {
			return fmt.Errorf("%s %q has no policy", kind, name)
		}
	}
	return nil
}

// validatePolicies refuses names that are not known, policies that come twice or
// promise what they do not keep, and users and processes without one.
func (c Config) validatePolicies() error {
	count := 0
	seen := map[Policy]bool{}
	users, processes := map[string]bool{}, map[string]bool{}
	for _, p := range c.Policies {
		if err := c.checkNames(p); err != nil {
			return err
		}
		who := p
		who.Action = ""
		if seen[who] {
			return fmt.Errorf("%s: there are two for the same process, user and destination", p)
		}
		seen[who], users[p.User], processes[p.Process] = true, true, true
		if err := cmp.Or(c.checkOpen(p), c.checkCopies(p)); err != nil {
			return err
		}
		for _, place := range c.Destinations[p.Destination] {
			count += len(place.Ports.orZero())
		}
	}
	if count > MaxPolicies {
		return fmt.Errorf("%d policies, counted for each address and port: the most are %d", count, MaxPolicies)
	}
	return cmp.Or(checkUsed("user", c.Users, users), checkUsed("process", c.Processes, processes))
}

// Addresses are all that is protected, in order.
func (c Config) Addresses() []netip.Addr {
	seen := map[netip.Addr]bool{}
	for _, places := range c.Destinations {
		for _, place := range places {
			seen[netip.MustParseAddr(place.Address)] = true // Validate has read it
		}
	}
	return slices.SortedFunc(maps.Keys(seen), netip.Addr.Compare)
}

// Closed are the destinations that nobody is allowed to reach, in order.
func (c Config) Closed() []string {
	open := map[string]bool{}
	for _, p := range c.Policies {
		if p.Action == Allow {
			open[p.Destination] = true
		}
	}
	return slices.DeleteFunc(slices.Sorted(maps.Keys(c.Destinations)), func(name string) bool { return open[name] })
}

// Wide are the policies that allow any process or any user.
func (c Config) Wide() []Policy {
	return slices.DeleteFunc(slices.Clone(c.Policies), func(p Policy) bool {
		return p.Action == Deny || p.Process != Any && p.User != Any
	})
}

// Table writes the policies for people to check, and what is closed.
func (c Config) Table(w io.Writer) error {
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	// a write that fails shows in Flush
	row := func(action Action, user, process, destination string) {
		for _, place := range c.Destinations[destination] {
			_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", destination, user, process, action, place.Proto, place.Address, place.Ports)
		}
	}
	_, _ = fmt.Fprintln(t, "DESTINATION\tUSER\tPROCESS\tACTION\tPROTO\tADDRESS\tPORTS")
	policies := slices.SortedFunc(slices.Values(c.Policies), func(a, b Policy) int {
		return cmp.Or(cmp.Compare(a.Destination, b.Destination), cmp.Compare(a.User, b.User), cmp.Compare(a.Process, b.Process))
	})
	for _, p := range policies {
		user, process := Any, Any
		if p.User != Any {
			user = c.Users[p.User].String()
		}
		if p.Process != Any {
			process = c.Processes[p.Process].Path
		}
		row(p.Action, user, process, p.Destination)
	}
	for _, name := range c.Closed() {
		row("closed", "(everyone)", "", name)
	}
	return t.Flush()
}

// String is the account, and not its name in the configuration.
func (u User) String() string {
	if u.UID != nil {
		return "uid " + strconv.FormatUint(uint64(*u.UID), 10)
	}
	return u.Name
}

// UIDs looks up the numbers of the users on this machine. Those that have none are
// not in the result, and have an error instead.
func (c Config) UIDs() (map[string]uint32, map[string]error) {
	return c.uids(user.Lookup)
}

func (c Config) uids(lookup func(string) (*user.User, error)) (map[string]uint32, map[string]error) {
	uids, errs := map[string]uint32{}, map[string]error{}
	seen := map[uint32]string{}
	for _, name := range slices.Sorted(maps.Keys(c.Users)) {
		uid, err := c.Users[name].number(lookup)
		if other, ok := seen[uid]; err == nil && ok {
			err = fmt.Errorf("%q has the UID %d, too", other, uid)
		}
		if err != nil {
			errs[name] = fmt.Errorf("user %q: %w", name, err)
			continue
		}
		seen[uid], uids[name] = name, uid
	}
	return uids, errs
}

// Without leaves out the policies for users and processes that are not known here.
// To leave out one that denies would open something: then nobody is allowed to
// reach its destination.
func (c Config) Without(users, processes map[string]error) Config {
	unknown := func(p Policy) bool { return users[p.User] != nil || processes[p.Process] != nil }
	closed := map[string]bool{}
	for _, p := range c.Policies {
		if unknown(p) && p.Action == Deny {
			closed[p.Destination] = true
		}
	}
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p Policy) bool {
		return unknown(p) || closed[p.Destination] && p.Action == Allow
	})
	return c
}

// WriteOut makes a rule of each policy, protocol, address and port, with the numbers of the users.
func (c Config) WriteOut(uids map[string]uint32) []Rule {
	var rules []Rule
	for _, p := range c.Policies {
		process, uid := p.Process, uids[p.User]
		if process == Any {
			process = ""
		}
		if p.User == Any {
			uid = AnyUser
		}
		for _, place := range c.Destinations[p.Destination] {
			for _, port := range place.Ports.orZero() {
				rules = append(rules, Rule{Process: process, UID: uid, Proto: place.Proto, Address: netip.MustParseAddr(place.Address), Port: port, Action: p.Action})
			}
		}
	}
	return rules
}

// CheckLocal refuses to protect an address of this machine, unless the configuration
// says that it is meant: it is the mistake that could lock somebody out. Own are the
// addresses that the machine has.
func (c Config) CheckLocal(own []net.Addr) error {
	mine := map[netip.Addr]bool{}
	for _, a := range own {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			mine[prefix.Addr()] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(c.Destinations)) {
		for _, place := range c.Destinations[name] {
			ip := netip.MustParseAddr(place.Address)
			if !place.Local && (mine[ip] || ip.IsLoopback()) {
				return fmt.Errorf("destination %q: %s is an address of this machine; if that is meant, add local: true", name, ip)
			}
		}
	}
	return nil
}

// number is the UID of an account.
func (u User) number(lookup func(string) (*user.User, error)) (uint32, error) {
	if u.UID != nil {
		return *u.UID, nil
	}
	account, err := lookup(u.Name)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || n == AnyUser {
		return 0, fmt.Errorf("account %q has the invalid UID %q", u.Name, account.Uid)
	}
	return uint32(n), nil
}
