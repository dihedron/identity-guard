//go:build linux

package guard

import (
	"bytes"
	"context"
	_ "embed" // the compiled policy
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/identity"
)

// object is the compiled policy: "make bpf" makes it of bpf/guard.bpf.c.
//
//go:embed guard.bpf.o
var object []byte

// Key is what a policy is for: a program, by its inode, a user, an address and a
// port. Like settings, it has the layout of the map in C.
type Key struct {
	Ino      uint64 // zero, with Dev, for any program
	Dev      uint32
	UID      uint32   // config.AnyUser for any
	Address  [16]byte // IPv4 as ::ffff:a.b.c.d
	Port     uint32
	Protocol uint32
}

const tcp = 6

// The values of a policy, as in C. There is always an entry with port 0, which is
// for any port or says that the ports have their own.
const (
	allow     = 1
	deny      = 2
	allowSome = 3
	denySome  = 4
)

type settings struct {
	Observe uint32 // not zero: nothing is refused
}

// Verified holds the policies of a configuration, and its programs, which stay open
// so that no other file can get their inodes.
type Verified struct {
	Files []*os.File
	Keys  map[Key]uint8 // what goes into the map of policies
}

// Close closes the programs: only after the policy has ended.
func (v *Verified) Close() {
	for _, f := range v.Files {
		_ = f.Close()
	}
}

// Verify resolves account names and validates every program.
// No eBPF program is attached until every entry has passed.
func Verify(c config.Config) (*Verified, error) {
	rules, err := c.Resolve()
	if err != nil {
		return nil, err
	}
	v := &Verified{}
	ids := map[string]identity.FileID{}
	seen := map[identity.FileID]string{}
	for id, spec := range c.Processes {
		f, fid, err := identity.Verify(spec.Path, spec.SHA256)
		if err != nil {
			v.Close()
			return nil, fmt.Errorf("verify process %q: %w", id, err)
		}
		v.Files = append(v.Files, f)
		if previous, ok := seen[fid]; ok {
			v.Close()
			return nil, fmt.Errorf("processes %q and %q are the same inode", previous, id)
		}
		seen[fid] = id
		ids[id] = fid
	}
	v.Keys = keys(rules, ids)
	return v, nil
}

// keys makes the entries of the map of policies.
func keys(rules []config.Rule, ids map[string]identity.FileID) map[Key]uint8 {
	out := map[Key]uint8{}
	for _, r := range rules {
		fid := ids[r.Process] // zero for any
		k := Key{Ino: fid.Ino, Dev: fid.Dev, UID: r.UID, Address: r.Address.As16(), Protocol: tcp}
		one, some := uint8(allow), uint8(allowSome)
		if r.Action == config.Deny {
			one, some = deny, denySome
		}
		if r.Port != 0 {
			out[k] = some // never over any: no address has both
			k.Port = uint32(r.Port)
		}
		out[k] = one
	}
	return out
}

// Preflight fails, with what to do, on a machine that cannot load the policy.
func Preflight() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return fmt.Errorf("run as root in the initial host user namespace")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return fmt.Errorf("kernel BTF unavailable: %w", err)
	}
	lsms, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return fmt.Errorf("cannot read active LSMs (mount securityfs): %w", err)
	}
	found := false
	for _, name := range strings.Split(strings.TrimSpace(string(lsms)), ",") {
		if name == "bpf" {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("BPF LSM is not enabled; check CONFIG_BPF_LSM and boot lsm= list")
	}

	return nil
}

// Guard is a policy that is in force.
type Guard struct {
	collection  *ebpf.Collection
	links       []link.Link
	mode        config.UringMode
	observe     bool
	uringReader *ringbuf.Reader
	refusals    *ringbuf.Reader
	log         *slog.Logger
}

// Close takes the policy out of the kernel.
func (g *Guard) Close() error {
	var errs []error
	for i := len(g.links) - 1; i >= 0; i-- {
		if err := g.links[i].Close(); err != nil {
			errs = append(errs, err)
		}
	}
	for _, reader := range []*ringbuf.Reader{g.uringReader, g.refusals} {
		if reader != nil {
			if err := reader.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if g.collection != nil {
		g.collection.Close()
	}
	return errors.Join(errs...)
}

// Wait reports to the log until ctx is canceled. The policy is in force before it,
// during it and after it, until Close.
func (g *Guard) Wait(ctx context.Context) {
	var wg sync.WaitGroup
	if g.mode != config.UringCompatible {
		wg.Go(func() { g.watchUring(ctx) })
	}
	maps := g.collection.Maps
	newReporter(kernel{refusals: maps["refusals"], refused: maps["refused"]}, g.observe, g.log).watch(ctx, g.refusals)
	wg.Wait()
}

// Attach loads the compiled policy and installs all hooks. The caller must keep both
// the returned Guard and Verified alive and close Guard before Verified. What the
// guard has to say while it runs goes to log.
func Attach(c config.Config, v *Verified, log *slog.Logger) (_ *Guard, err error) {
	if err := Preflight(); err != nil {
		return nil, err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise BPF memlock: %w", err)
	}
	g := &Guard{mode: c.IOUring.Mode, observe: c.Mode == config.Observe, log: log}
	defer func() {
		if err != nil {
			_ = g.Close()
		}
	}()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("parse BPF object: %w", err)
	}
	names, err := selectPrograms(spec, c.IOUring.Mode)
	if err != nil {
		return nil, err
	}
	g.collection, err = ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load BPF programs for io_uring mode %s (verifier; audit/strict require io_uring LSM hooks): %+v", c.IOUring.Mode, err)
	}

	settingsMap, protected, policies := g.collection.Maps["settings"], g.collection.Maps["protected"], g.collection.Maps["policies"]
	var p settings
	if g.observe {
		p.Observe = 1
	}
	if err := settingsMap.Put(uint32(0), p); err != nil {
		return nil, fmt.Errorf("populate settings: %w", err)
	}
	for _, ip := range c.Addresses() {
		if err := protected.Put(ip.As16(), uint8(1)); err != nil {
			return nil, fmt.Errorf("populate protected map: %w", err)
		}
	}
	for key, value := range v.Keys {
		if err := policies.Put(key, value); err != nil {
			return nil, fmt.Errorf("populate policies map: %w", err)
		}
	}
	for _, m := range []*ebpf.Map{settingsMap, protected, policies} {
		if err := m.Freeze(); err != nil {
			return nil, fmt.Errorf("freeze policy map: %w", err)
		}
	}

	g.refusals, err = ringbuf.NewReader(g.collection.Maps["refusal_events"])
	if err != nil {
		return nil, fmt.Errorf("open the reader of refusals: %w", err)
	}

	if c.IOUring.Mode != config.UringCompatible {
		modeMap := g.collection.Maps["uring_mode"]
		if modeMap == nil || g.collection.Maps["uring_stats"] == nil || g.collection.Maps["uring_events"] == nil {
			return nil, fmt.Errorf("BPF object missing optional io_uring maps")
		}
		// Configure before any optional hook can run. Audit/strict cannot
		// be silently downgraded and maps are immutable from userspace.
		mode := uint32(uringAuditValue)
		if c.IOUring.Mode == config.UringStrict {
			mode = uringStrictValue
		}
		if err := modeMap.Put(uint32(0), mode); err != nil {
			return nil, fmt.Errorf("configure io_uring mode: %w", err)
		}
		if err := modeMap.Freeze(); err != nil {
			return nil, fmt.Errorf("freeze io_uring mode: %w", err)
		}
		g.uringReader, err = ringbuf.NewReader(g.collection.Maps["uring_events"])
		if err != nil {
			return nil, fmt.Errorf("open io_uring audit reader: %w", err)
		}
	}

	// All selected links must be attached before reporting readiness.
	for _, name := range names {
		prog := g.collection.Programs[name]
		if prog == nil {
			return nil, fmt.Errorf("BPF program %s missing", name)
		}
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			return nil, fmt.Errorf("attach %s: %w", name, err)
		}
		g.links = append(g.links, l)
	}
	return g, nil
}
