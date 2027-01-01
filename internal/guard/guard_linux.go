//go:build linux

package guard

import (
	"bytes"
	"context"
	_ "embed" // the compiled policy
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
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

// Key is what a policy is for: a program, a user, a protocol, an address and a port. Like
// settings, it has the layout of the map in C.
type Key struct {
	File     identity.FileID // zero for any program
	Address  [16]byte        // IPv4 as ::ffff:a.b.c.d
	UID      uint32          // config.AnyUser for any
	Port     uint32
	Protocol uint32
	_        uint32
}

// protocols are the numbers that the kernel has for what a policy can be about.
var protocols = map[string]uint32{"tcp": 6, "udp": 17}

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
	_       uint32
	Sum     [32]byte // of the configuration
}

// Verified holds the policies of a configuration as the kernel takes them.
type Verified struct {
	config config.Config
	keys   map[Key]uint8
	paths  map[identity.FileID]string
	files  []*os.File // open, so that no other file can get their inodes meanwhile
}

// Close closes the programs, when the policies are in the kernel.
func (v *Verified) Close() {
	for _, f := range v.files {
		_ = f.Close()
	}
}

// Verify looks up the users and verifies every program. If one of them fails and
// drop is nil, that is the end. Else drop gets the error, and the policies for this
// user or program are left out, as config.Without says.
func Verify(c config.Config, drop func(error)) (*Verified, error) {
	uids, badUsers := c.UIDs()
	v := &Verified{paths: map[identity.FileID]string{}}
	ids, badProcesses := map[string]identity.FileID{}, map[string]error{}
	for _, name := range slices.Sorted(maps.Keys(c.Processes)) {
		p := c.Processes[name]
		f, id, err := identity.Verify(p.Path, p.SHA256, p.Dynamic)
		if err != nil {
			badProcesses[name] = fmt.Errorf("process %q: %w", name, err)
			continue
		}
		v.files = append(v.files, f)
		v.paths[id], ids[name] = p.Path, id // one link each, so no two have the same
	}
	for _, bad := range []map[string]error{badUsers, badProcesses} {
		for _, name := range slices.Sorted(maps.Keys(bad)) {
			if drop == nil {
				v.Close()
				return nil, bad[name]
			}
			drop(bad[name])
		}
	}
	v.config = c.Without(badUsers, badProcesses)
	v.keys = keys(v.config.WriteOut(uids), ids)
	return v, nil
}

// keys makes the entries of the map of policies.
func keys(rules []config.Rule, ids map[string]identity.FileID) map[Key]uint8 {
	out := map[Key]uint8{}
	for _, r := range rules {
		k := Key{File: ids[r.Process], UID: r.UID, Address: r.Address.As16(), Protocol: protocols[r.Proto]}
		one, some := uint8(allow), uint8(allowSome)
		if r.Action == config.Deny {
			one, some = deny, denySome
		}
		if r.Port != 0 {
			out[k] = some // never over any: no address has both for one protocol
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

// Guard reports what the policies in force refuse.
type Guard struct {
	collection  *ebpf.Collection
	mode        config.UringMode
	observe     bool
	uringReader *ringbuf.Reader
	refusals    *ringbuf.Reader
	log         *slog.Logger
}

// Close ends the reports. The policies stay in force.
func (g *Guard) Close() error {
	var errs []error
	for _, reader := range []*ringbuf.Reader{g.uringReader, g.refusals} {
		if reader != nil {
			errs = append(errs, reader.Close())
		}
	}
	if g.collection != nil {
		g.collection.Close()
	}
	return errors.Join(errs...)
}

// Wait reports to the log until ctx is canceled.
func (g *Guard) Wait(ctx context.Context) {
	var wg sync.WaitGroup
	if g.mode != config.UringCompatible {
		wg.Go(func() { g.watchUring(ctx) })
	}
	maps := g.collection.Maps
	newReporter(kernel{refusals: maps["refusals"], refused: maps["refused"]}, g.observe, g.log).watch(ctx, g.refusals)
	wg.Wait()
}

// Install puts the policies into force in the place of those of before, without a
// moment between them. They stay when the process ends. Sum is that of the
// configuration, and the reports go to log.
func (s *Sets) Install(v *Verified, sum [32]byte, log *slog.Logger) (_ *Guard, err error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("raise BPF memlock: %w", err)
	}
	g := &Guard{mode: v.config.IOUring.Mode, observe: v.config.Mode == config.Observe, log: log}
	defer func() {
		if err != nil {
			_ = g.Close()
		}
	}()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, fmt.Errorf("parse BPF object: %w", err)
	}
	names, err := selectPrograms(spec, g.mode)
	if err != nil {
		return nil, err
	}
	g.collection, err = ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load BPF programs for io_uring mode %s (verifier; audit/strict require io_uring LSM hooks): %+v", g.mode, err)
	}
	if err := g.fill(v, sum); err != nil {
		return nil, err
	}
	// before the hooks, so that the log has the first refusal
	g.refusals, err = ringbuf.NewReader(g.collection.Maps["refusal_events"])
	if err != nil {
		return nil, fmt.Errorf("open the reader of refusals: %w", err)
	}
	if g.mode != config.UringCompatible {
		g.uringReader, err = ringbuf.NewReader(g.collection.Maps["uring_events"])
		if err != nil {
			return nil, fmt.Errorf("open io_uring audit reader: %w", err)
		}
	}
	if err := s.replace(log, func(dir string) error { return g.pin(dir, names, v.paths) }); err != nil {
		return nil, err
	}
	return g, nil
}

// fill puts the policies into the maps, and freezes them: nothing can change a set
// that is in force, and a change is a new one.
func (g *Guard) fill(v *Verified, sum [32]byte) error {
	m := g.collection.Maps
	p := settings{Sum: sum}
	if g.observe {
		p.Observe = 1
	}
	if err := m["settings"].Put(uint32(0), p); err != nil {
		return fmt.Errorf("populate settings: %w", err)
	}
	for _, ip := range v.config.Addresses() {
		if err := m["protected"].Put(ip.As16(), uint8(1)); err != nil {
			return fmt.Errorf("populate protected map: %w", err)
		}
	}
	for key, value := range v.keys {
		if err := m["policies"].Put(key, value); err != nil {
			return fmt.Errorf("populate policies map: %w", err)
		}
	}
	frozen := []string{"settings", "protected", "policies"}
	if g.mode != config.UringCompatible {
		mode := uint32(uringAuditValue)
		if g.mode == config.UringStrict {
			mode = uringStrictValue
		}
		if err := m["uring_mode"].Put(uint32(0), mode); err != nil {
			return fmt.Errorf("configure io_uring mode: %w", err)
		}
		frozen = append(frozen, "uring_mode")
	}
	for _, name := range frozen {
		if err := m[name].Freeze(); err != nil {
			return fmt.Errorf("freeze the map %s: %w", name, err)
		}
	}
	return nil
}

// pathSize is the room for a path in the map of programs, which only "policy show" reads.
const pathSize = 256

// pin attaches the hooks, and gives them and the maps a name in dir: with it they
// stay when the process ends.
func (g *Guard) pin(dir string, hooks []string, paths map[identity.FileID]string) error {
	programs, err := ebpf.NewMap(&ebpf.MapSpec{Name: "programs", Type: ebpf.Hash,
		KeySize: uint32(binary.Size(identity.FileID{})), ValueSize: pathSize, MaxEntries: uint32(len(paths) + 1)}) //nolint:gosec // there are few
	if err != nil {
		return fmt.Errorf("make the map of programs: %w", err)
	}
	defer func() { _ = programs.Close() }()
	for id, path := range paths {
		var value [pathSize]byte
		copy(value[:], path)
		if err := programs.Put(id, value); err != nil {
			return fmt.Errorf("populate the map of programs: %w", err)
		}
	}
	if err := programs.Pin(filepath.Join(dir, mapPrefix+"programs")); err != nil {
		return err
	}
	for name, m := range g.collection.Maps {
		if err := m.Pin(filepath.Join(dir, mapPrefix+name)); err != nil {
			return err
		}
	}
	for _, name := range hooks {
		l, err := link.AttachLSM(link.LSMOptions{Program: g.collection.Programs[name]})
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		err = l.Pin(filepath.Join(dir, linkPrefix+name))
		if err := errors.Join(err, l.Close()); err != nil {
			return fmt.Errorf("pin %s: %w", name, err)
		}
	}
	return nil
}
