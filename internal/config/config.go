package config

import (
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os/user"
	"path/filepath"
	"strconv"

	"go.yaml.in/yaml/v3"
)

const MaxRules = 4096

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

type Config struct {
	Mode   Mode `yaml:"mode"`
	Target struct {
		Address string `yaml:"address"`
		Port    uint16 `yaml:"port"`
	} `yaml:"target"`
	IOUring struct {
		Mode UringMode `yaml:"mode"`
	} `yaml:"io_uring"`
	Executables map[string]Executable `yaml:"executables"`
	Users       map[string][]string   `yaml:"users"`
}

type Rule struct {
	User string
	UID  uint32
	ID   string
}

func Parse(r io.Reader) (Config, error) {
	var c Config
	c.Mode = Enforce
	c.Target.Address = "169.254.169.254"
	c.Target.Port = 80
	c.IOUring.Mode = UringCompatible
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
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
	ip, err := netip.ParseAddr(c.Target.Address)
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("target.address must be a unicast IPv4 address")
	}
	if len(c.Executables) == 0 || len(c.Executables) > MaxRules || len(c.Users) == 0 || len(c.Users) > MaxRules {
		return fmt.Errorf("executables and users must contain 1–%d entries", MaxRules)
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
	count := 0
	used := map[string]bool{}
	for name, ids := range c.Users {
		if name == "" || len(ids) == 0 {
			return fmt.Errorf("each named user must reference at least one executable")
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if _, ok := c.Executables[id]; !ok {
				return fmt.Errorf("user %q: unknown executable %q", name, id)
			}
			if seen[id] {
				return fmt.Errorf("user %q: duplicate executable %q", name, id)
			}
			seen[id], used[id] = true, true
			count++
		}
	}
	if count > MaxRules {
		return fmt.Errorf("too many user/executable rules (maximum %d)", MaxRules)
	}
	for id := range c.Executables {
		if !used[id] {
			return fmt.Errorf("executable %q is not assigned to a user", id)
		}
	}
	return nil
}

// Resolve uses host accounts to obtain numeric UIDs before enforcement starts.
func (c Config) Resolve() ([]Rule, error) {
	return c.resolve(user.Lookup)
}

func (c Config) resolve(lookup func(string) (*user.User, error)) ([]Rule, error) {
	var rules []Rule
	seen := map[uint32]string{}
	for name, ids := range c.Users {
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
		for _, id := range ids {
			rules = append(rules, Rule{User: name, UID: uid, ID: id})
		}
	}
	return rules, nil
}

func (c Config) TargetAddr() netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(c.Target.Address), c.Target.Port)
}

// TargetDescription describes port 0 as a deliberate all-TCP-ports policy.
func (c Config) TargetDescription() string {
	if c.Target.Port == 0 {
		return c.Target.Address + " (all TCP ports)"
	}
	return c.TargetAddr().String()
}
