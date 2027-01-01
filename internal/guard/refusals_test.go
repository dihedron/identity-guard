//go:build linux

package guard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/dihedron/identity-guard/internal/identity"
)

// fake is a kernel with refusals that a test made.
type fake struct {
	total   uint64
	entries map[refusalKey]refusal
	err     error
}

func (f *fake) Total() (uint64, error) { return f.total, f.err }

func (f *fake) One(k refusalKey) (refusal, bool) {
	r, ok := f.entries[k]
	return r, ok
}

func (f *fake) Path(id identity.FileID) string {
	if id == (identity.FileID{Ino: 5, Dev: 3, Gen: 9}) {
		return "/opt/a"
	}
	return ""
}

func (f *fake) Each(do func(refusalKey, refusal)) error {
	for k, r := range f.entries {
		do(k, r)
	}
	return f.err
}

// refuse counts n refusals with this key, as the kernel does.
func (f *fake) refuse(k refusalKey, n uint64) {
	r := f.entries[k]
	r.Count += n
	f.entries[k] = r
	f.total += n
}

// try makes a reporter of a fake, and the text that it writes.
func try(observe bool) (*fake, *reporter, *bytes.Buffer) {
	f := &fake{entries: map[refusalKey]refusal{}}
	var out bytes.Buffer
	r := newReporter(f, observe, slog.New(slog.NewTextHandler(&out, nil)))
	r.who = func(refusalKey, refusal) string { return "/usr/bin/curl" }
	return f, r, &out
}

func key(port uint32) refusalKey {
	return refusalKey{Ino: 7, Dev: 1, UID: 4294967294, EUID: 4294967294, IP: netip.MustParseAddr("169.254.169.254").As16(), Port: port, Protocol: 6, Reason: 1}
}

// TestWriteLine has the file that somebody tried to write in the place of the address.
func TestWriteLine(t *testing.T) {
	for want, file := range map[string]identity.FileID{"target=/opt/a": {Ino: 5, Dev: 3, Gen: 9}, `target="not known"`: {Ino: 5, Dev: 3, Gen: 8}} {
		f, r, out := try(false)
		k := refusalKey{Ino: 7, Dev: 1, Reason: reasonWrite}
		if _, err := binary.Encode(k.IP[:], binary.NativeEndian, file); err != nil {
			t.Fatal(err)
		}
		f.refuse(k, 1)
		r.fresh(k)
		if line := out.String(); !strings.Contains(line, want+" reason=write count=1") || !strings.Contains(line, "msg=refused user=root uid=0 program=/usr/bin/curl") {
			t.Errorf("want %s, got %s", want, line)
		}
	}
}

// expect compares the lines without their time, and empties the text.
func expect(t *testing.T, out *bytes.Buffer, want ...string) {
	t.Helper()
	var got []string
	for line := range strings.Lines(out.String()) {
		_, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
		got = append(got, rest)
	}
	out.Reset()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestReportsOnceAndThenTheCount(t *testing.T) {
	f, r, out := try(false)
	line := `level=WARN msg=refused user="" uid=4294967294 program=/usr/bin/curl pid=0 target=169.254.169.254:80 protocol=tcp reason="no policy" count=`

	f.refuse(key(80), 1)
	r.fresh(key(80))
	expect(t, out, line+"1")

	f.refuse(key(80), 41)
	if err := r.summary(); err != nil {
		t.Fatal(err)
	}
	expect(t, out, line+"41", "level=INFO msg=refusals count=42 not_reported=0 since_start=42")

	if err := r.summary(); err != nil {
		t.Fatal(err)
	}
	expect(t, out) // nothing new, nothing said

	// the kernel pushed the entry out, and has a new one
	f.entries[key(80)] = refusal{Since: 9}
	f.refuse(key(80), 2)
	r.fresh(key(80))
	expect(t, out, line+"2")

	delete(f.entries, key(80))
	r.fresh(key(80))
	if err := r.summary(); err != nil {
		t.Fatal(err)
	}
	expect(t, out, "level=INFO msg=refusals count=2 not_reported=0 since_start=44")
	if len(r.reported) != 0 {
		t.Error("the reporter keeps what the kernel has no more")
	}
}

func TestReportSaysWhatItKnows(t *testing.T) {
	f, r, out := try(true)
	k := refusalKey{UID: 0, EUID: 4294967294, Reason: 4}
	f.refuse(k, 1)
	r.fresh(k)
	expect(t, out, `level=WARN msg="would be refused" user=root uid=0 euid=4294967294 program=/usr/bin/curl pid=0 target="not known" reason="real and effective user differ" count=1`)
	k.Reason = 77
	f.refuse(k, 1)
	r.fresh(k)
	k.IP = netip.MustParseAddr("fe80::a9fe:a9fe").As16()
	k.Port = 80
	k.Protocol = 17
	f.refuse(k, 1)
	r.fresh(k)
	k.Protocol = 1
	f.refuse(k, 1)
	r.fresh(k)
	for _, want := range []string{"protocol=udp", "protocol=1 "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %s: %s", want, out)
		}
	}
	if got := (&reporter{}).target(k); got != "[fe80::a9fe:a9fe]:80" {
		t.Errorf("an address of IPv6: %s", got)
	}
	if !strings.Contains(out.String(), "reason=77") {
		t.Errorf("a reason without words: %s", out)
	}
}

// TestFlood has one program that is refused at every port, and another one.
func TestFlood(t *testing.T) {
	f, r, out := try(false)
	for port := range uint32(3000) {
		f.refuse(key(port), 2)
		r.fresh(key(port))
	}
	other := key(80)
	other.Ino = 8
	f.refuse(other, 1)
	r.fresh(other)
	if n := strings.Count(out.String(), "msg=refused"); n != maxLinesOfOne+1 {
		t.Errorf("%d lines at once", n)
	}
	out.Reset()
	if err := r.summary(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "msg=refused"); n != maxLinesOfOne {
		t.Errorf("%d lines in the summary", n)
	}
	if !strings.Contains(out.String(), "count=6001 not_reported=5960 since_start=6001") {
		t.Errorf("the total is wrong: %s", out)
	}

	// many programs: the log as a whole has an end, too
	out.Reset()
	for i := range uint64(500) {
		k := key(80)
		k.Ino = 100 + i
		f.refuse(k, 1)
		r.fresh(k)
	}
	if n := strings.Count(out.String(), "msg=refused"); n != maxLines {
		t.Errorf("%d lines of many programs", n)
	}
}

func TestSummaryFails(t *testing.T) {
	f, r, _ := try(false)
	f.err = errors.New("gone")
	if err := r.summary(); !errors.Is(err, f.err) {
		t.Errorf("got %v", err)
	}
}

func TestProgram(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	id, err := identity.ID(f)
	if err != nil {
		t.Fatal(err)
	}
	r := refusal{PID: uint32(os.Getpid())} //nolint:gosec // a PID fits
	copy(r.Name[:], "curl")
	if got := whoever(refusalKey{Ino: id.Ino, Dev: id.Dev}, r); got != path {
		t.Errorf("got %q, want %q", got, path)
	}
	if got := whoever(refusalKey{Ino: id.Ino + 1, Dev: id.Dev}, r); got != "curl" {
		t.Errorf("a process that runs another program by now: %q", got)
	}
	if got := whoever(refusalKey{}, refusal{PID: 1 << 31}); got != "not known" {
		t.Errorf("a process that is gone: %q", got)
	}
}

func FuzzDecodeRefusal(f *testing.F) {
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, key(80)); err != nil {
		f.Fatal(err)
	}
	f.Add(b.Bytes())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, sample []byte) {
		k, err := decodeRefusal(sample)
		if (err == nil) != (len(sample) == 56) {
			t.Fatalf("%d bytes: %v", len(sample), err)
		}
		_ = (&reporter{source: &fake{}}).target(k)
	})
}
