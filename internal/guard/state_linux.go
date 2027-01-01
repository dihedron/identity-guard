//go:build linux

package guard

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/cilium/ebpf"

	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/identity"
)

// State is a set of policies as the kernel has it.
type State struct {
	Since    time.Time
	Complete bool // false for what is left of a change that did not end
	Observe  bool
	IOUring  config.UringMode
	Sum      [32]byte // the Digest of the configuration
	Refused  uint64

	addresses []netip.Addr
	keys      map[Key]uint8
	paths     map[identity.FileID]string
}

// Current are the sets in the kernel, the oldest first. It needs root.
func Current() ([]State, error) {
	sets, err := list(Root)
	if err != nil {
		return nil, err
	}
	var out []State
	for _, set := range sets {
		state, err := read(set)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", set, err)
		}
		out = append(out, state)
	}
	return out, nil
}

// read asks the kernel for the set in a directory.
func read(set string) (State, error) {
	nanoseconds, err := strconv.ParseInt(filepath.Base(set), 10, 64)
	if err != nil {
		return State{}, errors.New("this is not a set of policies")
	}
	state := State{Since: time.Unix(0, nanoseconds), Complete: complete(set), IOUring: config.UringCompatible,
		keys: map[Key]uint8{}, paths: map[identity.FileID]string{}}

	var conf settings
	var ip [16]byte
	var key Key
	var id identity.FileID
	var path [pathSize]byte
	var value uint8
	err = errors.Join(
		look(set, "settings", &conf),
		look(set, "refused", &state.Refused),
		each(set, "protected", &ip, &value, func() {
			state.addresses = append(state.addresses, netip.AddrFrom16(ip).Unmap())
		}),
		each(set, "policies", &key, &value, func() { state.keys[key] = value }),
		each(set, "programs", &id, &path, func() {
			text, _, _ := bytes.Cut(path[:], []byte{0})
			state.paths[id] = string(text)
		}),
	)
	if err != nil {
		return State{}, err
	}
	state.Observe, state.Sum = conf.Observe != 0, conf.Sum
	var mode uint32
	if err := look(set, "uring_mode", &mode); err == nil {
		state.IOUring = config.UringAudit
		if mode == uringStrictValue {
			state.IOUring = config.UringStrict
		}
	}
	return state, nil
}

// look reads the only entry of a pinned map.
func look(set, name string, value any) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(set, mapPrefix+name), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	return m.Lookup(uint32(0), value)
}

// each reads a pinned map into key and value, and calls do for each entry.
func each(set, name string, key, value any, do func()) error {
	m, err := ebpf.LoadPinnedMap(filepath.Join(set, mapPrefix+name), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	entries := m.Iterate()
	for entries.Next(key, value) {
		do()
	}
	return entries.Err()
}

// Table writes the policies for people, and the addresses that nobody may reach.
func (s State) Table(w io.Writer) error {
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	// a write that fails shows in Flush
	_, _ = fmt.Fprintln(t, "ADDRESS\tPROTO\tPORT\tUSER\tPROCESS\tACTION")
	open := map[netip.Addr]bool{}
	var rows [][]string
	for key, value := range s.keys {
		action := config.Allow
		switch value {
		case allow:
		case deny:
			action = config.Deny
		default:
			continue // the ports have their own
		}
		ip := netip.AddrFrom16(key.Address).Unmap()
		open[ip] = open[ip] || action == config.Allow
		port, user, process := config.Any, config.Any, config.Any
		if key.Port != 0 {
			port = strconv.FormatUint(uint64(key.Port), 10)
		}
		if key.UID != config.AnyUser {
			user = cmp.Or(userName(key.UID), "uid "+strconv.FormatUint(uint64(key.UID), 10))
		}
		if key.File != (identity.FileID{}) {
			process = cmp.Or(s.paths[key.File], "not known")
		}
		rows = append(rows, []string{ip.String(), protocolName(key.Protocol), port, user, process, string(action)})
	}
	slices.SortFunc(rows, slices.Compare)
	for _, r := range rows {
		_, _ = fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\n", r[0], r[1], r[2], r[3], r[4], r[5])
	}
	for _, ip := range slices.SortedFunc(slices.Values(s.addresses), netip.Addr.Compare) {
		if !open[ip] {
			_, _ = fmt.Fprintf(t, "%s\tany\tany\t(everyone)\t\tclosed\n", ip)
		}
	}
	return t.Flush()
}
