//go:build linux

package guard

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"maps"
	"net/netip"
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
	}{"policy_key": {Key{}, 48}, "settings": {settings{}, 40}, "refusal_key": {refusalKey{}, 56}, "refusal": {refusal{}, 88}} {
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
	if len(spec.Programs) != 7 || len(spec.Maps) != 9 {
		t.Fatalf("expected seven LSM programs and nine maps; got %d programs, %d maps", len(spec.Programs), len(spec.Maps))
	}
	for name, attach := range map[string]ebpf.AttachType{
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

	for _, mode := range []config.UringMode{config.UringCompatible, config.UringAudit, config.UringStrict} {
		cloned := spec.Copy()
		names, err := selectPrograms(cloned, mode)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		wantPrograms, wantMaps := 7, 9
		if mode == config.UringCompatible {
			wantPrograms, wantMaps = 5, 6
			for _, name := range uringPrograms {
				if cloned.Programs[name] != nil {
					t.Fatal("compatible retained optional program")
				}
			}
			for _, name := range uringMaps {
				if cloned.Maps[name] != nil {
					t.Fatal("compatible retained optional map")
				}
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
		t.Fatalf("compatible should also work with the old five-hook object: %v", err)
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
