//go:build linux

package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/dihedron/identity-guard/internal/config"
	"github.com/dihedron/identity-guard/internal/identity"
)

func TestMapABI(t *testing.T) {
	for name, c := range map[string]struct {
		value any
		want  int
	}{"policy_key": {Key{}, 48}, "settings": {settings{}, 40}, "refusal_key": {refusalKey{}, 56}, "refusal": {refusal{}, 88}, "file_id": {identity.FileID{}, 16}} {
		if got := binary.Size(c.value); got != c.want {
			t.Errorf("%s has %d bytes, and %d in C", name, got, c.want)
		}
	}
}

func TestKeys(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fd00::1")
	got := keys([]config.Rule{
		{UID: 7, Process: "a", Proto: "tcp", Address: v4, Port: 80, Action: config.Allow},
		{UID: 7, Process: "a", Proto: "tcp", Address: v4, Port: 81, Action: config.Allow},
		{UID: 7, Process: "a", Proto: "tcp", Address: v6, Action: config.Allow},
		{UID: 7, Process: "a", Proto: "udp", Address: v4, Action: config.Allow},
		{UID: config.AnyUser, Proto: "tcp", Address: v4, Port: 80, Action: config.Deny},
		{UID: config.AnyUser, Proto: "udp", Address: v6, Action: config.Deny},
	}, map[string]identity.FileID{"a": {Ino: 5, Dev: 3, Gen: 9}})
	want := map[Key]uint8{}
	add := func(k Key, protocol uint32, ip netip.Addr, port uint32, value uint8) {
		k.Address, k.Port, k.Protocol = ip.As16(), port, protocol
		want[k] = value
	}
	a, anyone := Key{File: identity.FileID{Ino: 5, Dev: 3, Gen: 9}, UID: 7}, Key{UID: 1<<32 - 1}
	add(a, 6, v4, 0, allowSome)
	add(a, 6, v4, 80, allow)
	add(a, 6, v4, 81, allow)
	add(a, 6, v6, 0, allow)
	add(a, 17, v4, 0, allow)
	add(anyone, 6, v4, 0, denySome)
	add(anyone, 6, v4, 80, deny)
	add(anyone, 17, v6, 0, deny)
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if v4.As16() != [16]byte{10: 0xff, 11: 0xff, 12: 192, 14: 2, 15: 1} {
		t.Error("IPv4 has another form than in C")
	}
}

func TestDigest(t *testing.T) {
	text := []byte("mode: observe")
	if Digest(text, nil) != sha256.Sum256(text) {
		t.Error("without packages it is the sum of the text")
	}
	seen := map[[32]byte]bool{}
	for _, packaged := range []map[string]string{nil, {"/a": "1"}, {"/a": "2"}, {"/b": "1"}, {"/a": "1", "/b": "1"}} {
		seen[Digest(text, packaged)] = true
	}
	if len(seen) != 5 {
		t.Errorf("%d that differ, want 5", len(seen))
	}
}

// TestVerifyPackaged has a program whose package brings no sum.
func TestVerifyPackaged(t *testing.T) {
	c := config.Config{Processes: map[string]config.Process{"a": {Path: "/nowhere/program", SHA256: config.Packaged}}}
	if _, err := Verify(c, nil); err == nil || !strings.Contains(err.Error(), `process "a": no file in /usr/lib/identity-guard/sums.d has the sum of /nowhere/program`) {
		t.Errorf("a change: %v", err)
	}
	var dropped []error
	v, err := Verify(c, func(err error) { dropped = append(dropped, err) })
	if err != nil || len(dropped) != 1 || len(v.Sums()) != 0 {
		t.Errorf("at boot: %v, dropped %v", err, dropped)
	}
	if c.Processes["a"].SHA256 != config.Packaged {
		t.Error("the configuration of the caller was changed")
	}
}

// TestRecheck has a program that changed between the two looks at it, at a change and at
// boot, where the other one keeps its policy.
func TestRecheck(t *testing.T) {
	verified := func() (*Verified, string) {
		dir := t.TempDir()
		v := &Verified{programs: map[string]program{}, badProcesses: map[string]error{}, uids: map[string]uint32{"u": 7},
			config: config.Config{
				Destinations: map[string][]config.Place{"d": {{Proto: "tcp", Address: "192.0.2.1", Ports: config.Ports{List: []uint16{80}}}}},
				Users:        map[string]config.User{"u": {}}, Processes: map[string]config.Process{},
			}}
		for i, name := range []string{"a", "b"} {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path) //nolint:gosec // its own
			if err != nil {
				t.Fatal(err)
			}
			v.programs[name] = program{identity.FileID{Ino: uint64(i + 1)}, f} //nolint:gosec // 1 and 2
			v.config.Processes[name] = config.Process{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(name)))}
			v.config.Policies = append(v.config.Policies, config.Policy{Process: name, User: "u", Destination: "d", Action: config.Allow})
		}
		t.Cleanup(v.Close)
		return v, filepath.Join(dir, "b")
	}
	var dropped []error
	var released []identity.FileID
	drop := func(err error) { dropped = append(dropped, err) }
	release := func(id identity.FileID) error { released = append(released, id); return nil }

	v, b := verified()
	if err := v.recheck(nil, release); err != nil {
		t.Fatalf("nothing changed: %v", err)
	}
	if _, keys := v.policies(); len(keys) != 4 { // two, each with its entry for port 0
		t.Errorf("both programs: %v", keys)
	}
	if err := os.WriteFile(b, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := v.recheck(nil, release); err == nil || !strings.Contains(err.Error(), `process "b"`) || released != nil {
		t.Errorf("a change: %v, released %v", err, released)
	}
	if err := v.recheck(drop, release); err != nil || len(dropped) != 1 || len(released) != 1 || released[0].Ino != 2 {
		t.Errorf("at boot: %v, dropped %v, released %v", err, dropped, released)
	}
	addresses, keys := v.policies()
	if len(addresses) != 1 || len(keys) != 2 {
		t.Errorf("at boot: %v %v", addresses, keys)
	}
	for k := range keys {
		if k.File.Ino != 1 {
			t.Errorf("a policy for the program that changed: %+v", k)
		}
	}

	v, b = verified()
	if err := os.WriteFile(b, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	no := errors.New("no")
	if err := v.recheck(drop, func(identity.FileID) error { return no }); !errors.Is(err, no) {
		t.Errorf("it cannot be released: %v", err)
	}
}

// TestObjectABI compares the compiled policy with what the loader expects. Whether
// the kernel takes it, and attaches it, only the lab can tell.
func TestObjectABI(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]struct {
		key, value, max uint32
		typ             ebpf.MapType
	}{
		"programs":       {16, pathSize, 1, ebpf.Hash},
		"settings":       {4, 40, 1, ebpf.Array},
		"protected":      {16, 1, config.MaxAddresses, ebpf.Hash},
		"refusals":       {56, 88, 4096, ebpf.LRUHash},
		"refused":        {4, 8, 1, ebpf.Array},
		"refusal_events": {0, 0, 65536, ebpf.RingBuf},
		"policies":       {48, 1, 2 * config.MaxPolicies, ebpf.Hash},
		"uring_mode":     {4, 4, 1, ebpf.Array},
		"uring_stats":    {4, 8, 3, ebpf.Array},
		"uring_events":   {0, 0, 65536, ebpf.RingBuf},
	} {
		m := spec.Maps[name]
		if m == nil || m.KeySize != expected.key || m.ValueSize != expected.value || m.MaxEntries != expected.max || m.Type != expected.typ {
			t.Fatalf("unexpected map %s: %+v", name, m)
		}
	}
	if len(spec.Programs) != 9 || len(spec.Maps) != 10 {
		t.Fatalf("expected nine LSM programs and ten maps; got %d programs, %d maps", len(spec.Programs), len(spec.Maps))
	}
	for name, attach := range map[string]ebpf.AttachType{
		"mg_file_open":       ebpf.AttachLSMMac,
		"mg_path_truncate":   ebpf.AttachLSMMac,
		"mg_connect":         ebpf.AttachLSMMac,
		"mg_sendmsg":         ebpf.AttachLSMMac,
		"mg_recvmsg":         ebpf.AttachLSMMac,
		"mg_file_receive":    ebpf.AttachLSMMac,
		"mg_file_permission": ebpf.AttachLSMMac,
		"mg_uring_sqpoll":    ebpf.AttachLSMMac,
		"mg_uring_override":  ebpf.AttachLSMMac,
	} {
		p := spec.Programs[name]
		if p == nil || p.AttachType != attach {
			t.Fatalf("unexpected program %s: %+v", name, p)
		}
	}
}

// TestSelectPrograms checks what is left of the compiled policy in each mode.
func TestSelectPrograms(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []config.UringMode{config.UringCompatible, config.UringAudit, config.UringStrict} {
		cloned := spec.Copy()
		names, err := selectPrograms(cloned, mode)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		wantPrograms, wantMaps := 9, 10
		if mode == config.UringCompatible {
			wantPrograms, wantMaps = 7, 7
			if slices.ContainsFunc(uringPrograms, func(name string) bool { return cloned.Programs[name] != nil }) {
				t.Fatal("compatible retained optional program")
			}
			if slices.ContainsFunc(uringMaps, func(name string) bool { return cloned.Maps[name] != nil }) {
				t.Fatal("compatible retained optional map")
			}
		}
		if len(names) != wantPrograms || len(cloned.Programs) != wantPrograms || len(cloned.Maps) != wantMaps {
			t.Fatalf("%s: unexpected selection", mode)
		}
	}
}

// No privileges or ELF object needed for this test.
func TestUringSelectionFailsClosed(t *testing.T) {
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{},
		Maps:     map[string]*ebpf.MapSpec{},
	}
	for _, name := range baseMaps {
		spec.Maps[name] = &ebpf.MapSpec{}
	}
	for _, name := range basePrograms {
		spec.Programs[name] = &ebpf.ProgramSpec{Type: ebpf.LSM, AttachType: ebpf.AttachLSMMac}
	}
	if _, err := selectPrograms(spec.Copy(), config.UringCompatible); err != nil {
		t.Fatalf("compatible should also work without the hooks of io_uring: %v", err)
	}
	for _, mode := range []config.UringMode{config.UringAudit, config.UringStrict, "unknown"} {
		if _, err := selectPrograms(spec.Copy(), mode); err == nil {
			t.Fatalf("%s silently accepted incomplete object", mode)
		}
	}
}

func TestUringEventABI(t *testing.T) {
	e := uringEvent{
		PidTgid: 123<<32 | 456, UID: 1000, EUID: 1000,
		RequestedUID: 0, RequestedEUID: 0, Kind: uringOverride, Denied: 1,
	}
	copy(e.Comm[:], "test-worker")
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, e); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 48 {
		t.Fatalf("event size %d", b.Len())
	}
	got, err := decodeUringEvent(b.Bytes())
	if err != nil || got != e {
		t.Fatalf("got %+v err=%v", got, err)
	}
	var line bytes.Buffer
	slog.New(slog.NewTextHandler(&line, nil)).Info("event", got.attrs()...)
	for _, field := range []string{"kind=override_creds", "action=deny", "tgid=123", "uid=1000", "comm=test-worker", "requested_uid=0"} {
		if !strings.Contains(line.String(), field) {
			t.Fatalf("missing %s: %s", field, line.String())
		}
	}
	if _, err := decodeUringEvent(b.Bytes()[:47]); err == nil {
		t.Fatal("truncated event accepted")
	}
	e.Kind = 9
	b.Reset()
	if err := binary.Write(&b, binary.NativeEndian, e); err != nil {
		t.Fatal(err)
	}
	if _, err := decodeUringEvent(b.Bytes()); err == nil {
		t.Fatal("invalid event accepted")
	}
}

// TestProgramsObject reads the second compiled object, and what its program writes.
func TestProgramsObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(programsObject))
	if err != nil {
		t.Fatal(err)
	}
	if p := spec.Programs["programs"]; p == nil || p.AttachType != ebpf.AttachTraceIter || p.AttachTo != "bpf_prog" || len(spec.Programs) != 1 {
		t.Errorf("unexpected programs: %+v", spec.Programs)
	}
	var written []byte
	for _, id := range []uint32{7, 1 << 20} {
		written = binary.NativeEndian.AppendUint32(written, id)
	}
	if got := parseIDs(written); len(got) != 2 || !got[7] || !got[1<<20] {
		t.Errorf("read %v", got)
	}
}

// TestUringLog fills the log: ten events, and the summary has the number of the rest.
func TestUringLog(t *testing.T) {
	var out bytes.Buffer
	stats, failed := uringStats{3, 2, 1}, error(nil)
	l := &uringLog{log: slog.New(slog.NewTextHandler(&out, nil)), stats: func() (uringStats, error) { return stats, failed }}
	lines := func(want int, text string) {
		t.Helper()
		if got := strings.Count(out.String(), "\n"); got != want || !strings.Contains(out.String(), text) {
			t.Errorf("%d lines, want %d with %q:\n%s", got, want, text, &out)
		}
		out.Reset()
	}
	l.event(nil)
	lines(1, "an event is not understood")
	for range maxUringSamples + 4 {
		l.event(make([]byte, binary.Size(uringEvent{})))
	}
	lines(maxUringSamples-1, "kind=sqpoll action=observe")
	l.summary()
	lines(1, "sqpoll=3 override_creds=2 ring_dropped=1 log_suppressed=5")
	l.summary() // nothing new
	lines(0, "")
	l.event(nil)
	lines(1, "an event is not understood")
	failed = errors.New("no")
	l.summary()
	lines(1, "the counters cannot be read")
}
