//go:build linux

package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed" // the compiled policy
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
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
	"github.com/dihedron/identity-guard/internal/sums"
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
	Sum     [32]byte // the Digest of the configuration
}

// Verified is a configuration whose users and programs are known on this machine.
type Verified struct {
	config   config.Config     // as it was written, with sums in the place of config.Packaged
	sums     map[string]string // those from packages, by path
	uids     map[string]uint32
	programs map[string]program // the good ones, by the name of the process
	// what is left out
	badUsers, badProcesses map[string]error
}

// program is the file of a process, open, so that no other file can get its inode.
type program struct {
	id   identity.FileID
	file *os.File
}

// Close closes the programs, when the policies are in the kernel.
func (v *Verified) Close() {
	for _, p := range v.programs {
		_ = p.file.Close()
	}
}

// Verify looks up the users and verifies every program. If one of them fails and
// drop is nil, that is the end. Else drop gets the error, and the policies for this
// user or program are left out, as config.Without says.
func Verify(c config.Config, drop func(error)) (*Verified, error) {
	v := &Verified{config: c, programs: map[string]program{}, badProcesses: map[string]error{}}
	v.uids, v.badUsers = c.UIDs()
	v.config.Processes = maps.Clone(c.Processes)
	var missing map[string]error
	v.sums, missing = sums.Of(c.Packaged())
	for _, name := range slices.Sorted(maps.Keys(c.Processes)) {
		p := c.Processes[name]
		if err := missing[p.Path]; err != nil {
			v.badProcesses[name] = fmt.Errorf("process %q: %w", name, err)
			continue
		}
		if p.SHA256 == config.Packaged {
			p.SHA256 = v.sums[p.Path]
			v.config.Processes[name] = p
		}
		f, id, err := identity.Verify(p.Path, p.SHA256, p.Dynamic)
		if err != nil {
			v.badProcesses[name] = fmt.Errorf("process %q: %w", name, err)
			continue
		}
		v.programs[name] = program{id, f} // one link each, so no two have the same
	}
	for _, bad := range []map[string]error{v.badUsers, v.badProcesses} {
		for _, name := range slices.Sorted(maps.Keys(bad)) {
			if drop == nil {
				v.Close()
				return nil, bad[name]
			}
			drop(bad[name])
		}
	}
	return v, nil
}

// Sums are those that came from packages, by the path of the program.
func (v *Verified) Sums() map[string]string { return v.sums }

// Digest is a sum of all that decides about the policies: the text of the configuration,
// and the sums from packages. "policy show" compares it with what is there now.
func Digest(text []byte, packaged map[string]string) [32]byte {
	h := sha256.New()
	_, _ = h.Write(text) // it never fails
	for _, path := range slices.Sorted(maps.Keys(packaged)) {
		_, _ = fmt.Fprintf(h, "\x00%s  %s", packaged[path], path)
	}
	return [32]byte(h.Sum(nil))
}

// recheck looks at each program once more, now that nobody can begin to write one: only
// from here on a sum stays true. What it does with one that fails is as in Verify, and
// release lets this one be written again, so that somebody can repair it.
func (v *Verified) recheck(drop func(error), release func(identity.FileID) error) error {
	for _, name := range slices.Sorted(maps.Keys(v.programs)) {
		p := v.programs[name]
		err := identity.Unchanged(p.file, v.config.Processes[name].SHA256)
		if err == nil {
			continue
		}
		err = fmt.Errorf("process %q: %s: %w", name, v.config.Processes[name].Path, err)
		if drop == nil {
			return err
		}
		drop(err)
		if err := release(p.id); err != nil {
			return fmt.Errorf("release the program of process %q: %w", name, err)
		}
		_ = p.file.Close()
		delete(v.programs, name)
		v.badProcesses[name] = err
	}
	return nil
}

// policies are what the kernel takes: the addresses, and the entries of the map.
func (v *Verified) policies() ([]netip.Addr, map[Key]uint8) {
	c := v.config.Without(v.badUsers, v.badProcesses)
	ids := map[string]identity.FileID{}
	for name, p := range v.programs {
		ids[name] = p.id
	}
	return c.Addresses(), keys(c.WriteOut(v.uids), ids)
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
	newReporter(kernel{refusals: maps["refusals"], refused: maps["refused"], programs: maps["programs"]}, g.observe, g.log).watch(ctx, g.refusals)
	wg.Wait()
}

// Install puts the policies into force in the place of those of before, without a
// moment between them. They stay when the process ends. Text is that of the
// configuration, drop is as for Verify, and the reports go to log.
func (s *Sets) Install(v *Verified, text []byte, drop func(error), log *slog.Logger) (_ *Guard, err error) {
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
	spec.Maps["programs"].MaxEntries = uint32(len(v.programs) + 1) //nolint:gosec // there are few
	g.collection, err = ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load BPF programs for io_uring mode %s (verifier; audit/strict require io_uring LSM hooks): %+v", g.mode, err)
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
	if err := s.replace(log, func(dir string) error { return g.load(dir, names, v, Digest(text, v.sums), drop) }); err != nil {
		return nil, err
	}
	return g, nil
}

// load brings the set into force, and gives its maps and hooks a name in dir: with it
// they stay when the process ends. The order matters. First nobody can write to the
// programs any more, then their sums are computed, and then come the policies. The maps
// are frozen before the hooks for connections are there.
func (g *Guard) load(dir string, hooks []string, v *Verified, sum [32]byte, drop func(error)) error {
	for name, m := range g.collection.Maps {
		if err := m.Pin(filepath.Join(dir, mapPrefix+name)); err != nil {
			return err
		}
	}
	programs := g.collection.Maps["programs"]
	if err := g.protect(v, sum); err != nil {
		return err
	}
	if err := g.attach(dir, writePrograms); err != nil {
		return err
	}
	if err := v.recheck(drop, func(id identity.FileID) error { return programs.Delete(id) }); err != nil {
		return err
	}
	if err := g.fill(v); err != nil {
		return err
	}
	if err := g.attach(dir, slices.DeleteFunc(hooks, func(name string) bool { return slices.Contains(writePrograms, name) })); err != nil {
		return err
	}
	// their names keep them: if this process held them too, they would still be there when
	// it replaces them, and it waits until they are gone
	for name, p := range g.collection.Programs {
		if err := p.Close(); err != nil {
			return fmt.Errorf("close the program %s: %w", name, err)
		}
		delete(g.collection.Programs, name)
	}
	return nil
}

// protect writes what the hooks for the programs need: which files they are, and whether
// the policies only observe.
func (g *Guard) protect(v *Verified, sum [32]byte) error {
	m := g.collection.Maps
	p := settings{Sum: sum}
	if g.observe {
		p.Observe = 1
	}
	if err := m["settings"].Put(uint32(0), p); err != nil {
		return fmt.Errorf("populate settings: %w", err)
	}
	for name, p := range v.programs {
		var path [pathSize]byte
		copy(path[:], v.config.Processes[name].Path)
		if err := m["programs"].Put(p.id, path); err != nil {
			return fmt.Errorf("populate the map of programs: %w", err)
		}
	}
	return nil
}

// fill puts the policies into the maps, and freezes them: nothing can change a set
// that is in force, and a change is a new one.
func (g *Guard) fill(v *Verified) error {
	m := g.collection.Maps
	addresses, keys := v.policies()
	for _, ip := range addresses {
		if err := m["protected"].Put(ip.As16(), uint8(1)); err != nil {
			return fmt.Errorf("populate protected map: %w", err)
		}
	}
	for key, value := range keys {
		if err := m["policies"].Put(key, value); err != nil {
			return fmt.Errorf("populate policies map: %w", err)
		}
	}
	frozen := []string{"programs", "settings", "protected", "policies"}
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

// pathSize is the room for a path in the map of programs, which only people read.
const pathSize = 256

// attach attaches hooks, and gives them a name in dir.
func (g *Guard) attach(dir string, hooks []string) error {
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
