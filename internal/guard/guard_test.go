//go:build linux

package guard

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/dihedron/identity-guard/internal/config"
)

func TestMapABI(t *testing.T) {
	if binary.Size(Key{}) != 16 || binary.Size(policy{}) != 12 || binary.Size(refusalKey{}) != 32 || binary.Size(refusal{}) != 88 {
		t.Fatal("Go structs no longer match C map layouts")
	}
	got := networkWord(netip.MustParseAddr("169.254.169.254"))
	var raw [4]byte
	binary.NativeEndian.PutUint32(raw[:], got)
	if raw != [4]byte{169, 254, 169, 254} {
		t.Fatalf("incorrect IPv4 bytes: %v", raw)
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
		"settings":       {4, 12, 1, ebpf.Array},
		"refusals":       {32, 88, 4096, ebpf.LRUHash},
		"refused":        {4, 8, 1, ebpf.Array},
		"refusal_events": {0, 0, 65536, ebpf.RingBuf},
		"allowed":        {16, 1, config.MaxRules, ebpf.Hash},
		"uring_mode":     {4, 4, 1, ebpf.Array},
		"uring_stats":    {4, 8, 3, ebpf.Array},
		"uring_events":   {0, 0, 65536, ebpf.RingBuf},
	} {
		m := spec.Maps[name]
		if m == nil || m.KeySize != expected.key || m.ValueSize != expected.value || m.MaxEntries != expected.max || m.Type != expected.typ {
			t.Fatalf("unexpected map %s: %+v", name, m)
		}
	}
	if len(spec.Programs) != 7 || len(spec.Maps) != 8 {
		t.Fatalf("expected seven LSM programs and eight maps; got %d programs, %d maps", len(spec.Programs), len(spec.Maps))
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
		wantPrograms, wantMaps := 7, 8
		if mode == config.UringCompatible {
			wantPrograms, wantMaps = 5, 5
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
