//go:build linux

package guard

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Root is where the policies are pinned. Each set has a directory there, whose name
// is the time when it came into force, in nanoseconds: the file system of eBPF takes
// no name with a dot.
const Root = "/sys/fs/bpf/identity-guard"

// What the names in the directory of a set begin with.
const (
	mapPrefix  = "map-"
	linkPrefix = "link-"
)

// Sets are the policies in the kernel. There is one set, except during a change, or
// after one that did not end. All that are there are asked, and one refusal is enough.
type Sets struct {
	root string
	lock *os.File
}

// Open makes sure that nobody else changes the sets until Close.
func Open() (*Sets, error) {
	if err := Preflight(); err != nil {
		return nil, err
	}
	return openSets(Root)
}

func openSets(root string) (*Sets, error) {
	if err := os.Mkdir(root, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	lock, err := os.Open(root) //nolint:gosec // a constant, or that of a test
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New("the service runs: stop it first")
		}
		return nil, fmt.Errorf("lock %s: %w", root, err)
	}
	return &Sets{root: root, lock: lock}, nil
}

// Close lets others change the sets. They stay in force.
func (s *Sets) Close() error { return s.lock.Close() }

// list has the directories of all sets, the oldest first.
func list(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sets []string
	for _, e := range entries {
		sets = append(sets, filepath.Join(root, e.Name()))
	}
	return sets, nil
}

// complete says whether a set has all the hooks that every set needs.
func complete(set string) bool {
	for _, name := range basePrograms {
		if _, err := os.Lstat(filepath.Join(set, linkPrefix+name)); err != nil {
			return false
		}
	}
	return true
}

// InForce says whether there is a complete set.
func (s *Sets) InForce() (bool, error) {
	sets, err := list(s.root)
	for _, set := range sets {
		if complete(set) {
			return true, nil
		}
	}
	return false, err
}

// replace lets load make a new set in a directory, and then removes the others. If
// load fails, what it made is removed, and the others stay. It returns when the kernel
// asks only the new set: until then something that only this one allows is refused.
func (s *Sets) replace(log *slog.Logger, load func(dir string) error) error {
	old, err := list(s.root)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.root, strconv.FormatInt(time.Now().UnixNano(), 10))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if err := load(dir); err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	var hooks []ebpf.ProgramID
	for _, set := range old {
		hooks = append(hooks, hooksOf(set)...)
		if state, err := read(set); err == nil && state.Refused > 0 {
			log.Info("refusals of the policies before", "count", state.Refused, "since", state.Since.Format(time.RFC3339))
		}
		if err := os.RemoveAll(set); err != nil {
			// both are in force, which refuses more and not less
			log.Error("the policies of before are still there", "error", err)
			return nil
		}
	}
	if err := gone(hooks); err != nil {
		log.Error("the policies of before are still asked, too", "error", err)
	}
	return nil
}

// Remove takes all policies out of the kernel, and returns when they are gone.
func (s *Sets) Remove() error {
	sets, err := list(s.root)
	if err != nil {
		return err
	}
	var hooks []ebpf.ProgramID
	for _, set := range sets {
		hooks = append(hooks, hooksOf(set)...)
		err = errors.Join(err, os.RemoveAll(set))
	}
	if err != nil {
		return err
	}
	return gone(hooks)
}

// gone waits for the kernel to remove hooks that have no name any more, which it does
// an instant later. Until then the policies of before are asked too, so nothing is open.
func gone(hooks []ebpf.ProgramID) error {
	if len(hooks) == 0 {
		return nil
	}
	programs, err := newLister()
	if err != nil {
		return err
	}
	defer programs.close()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		there, err := programs.list()
		if err != nil {
			return err
		}
		hooks = slices.DeleteFunc(hooks, func(id ebpf.ProgramID) bool { return !there[id] })
		if len(hooks) == 0 {
			return nil
		}
		if time.Now().After(end) {
			return fmt.Errorf("the kernel still has %d of the hooks", len(hooks))
		}
	}
}

// hooksOf are the programs in the kernel that a set has attached. Those that cannot
// be read are left out: they are removed all the same.
func hooksOf(set string) []ebpf.ProgramID {
	names, _ := filepath.Glob(filepath.Join(set, linkPrefix+"*")) // the pattern is right
	var ids []ebpf.ProgramID
	for _, name := range names {
		l, err := link.LoadPinnedLink(name, nil)
		if err != nil {
			continue
		}
		if info, err := l.Info(); err == nil {
			ids = append(ids, info.Program)
		}
		_ = l.Close()
	}
	return ids
}
