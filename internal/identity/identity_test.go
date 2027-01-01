//go:build linux

package identity

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHash(t *testing.T) {
	const input = "verified executable contents"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
	if err := checkSHA256(strings.NewReader(input), digest); err != nil {
		t.Fatal(err)
	}
	if err := checkSHA256(strings.NewReader(input+"!"), digest); err == nil {
		t.Fatal("modified file accepted")
	}
	if err := checkSHA256(strings.NewReader(input), "bad"); err == nil {
		t.Fatal("invalid hash accepted")
	}
}

func TestDeviceEncoding(t *testing.T) {
	got, err := device(unix.Mkdev(253, 12345))
	if err != nil || got != 253<<20|12345 {
		t.Fatalf("incorrect kernel dev_t: %x %v", got, err)
	}
}

// TestOpenProtected has what an ordinary user can try: the files of the system,
// and files of the user's own, which are never trusted.
func TestOpenProtected(t *testing.T) {
	f, err := OpenProtected("/etc/passwd")
	if err != nil {
		t.Fatal(err)
	}
	if id, err := ID(f); err != nil || id.Ino == 0 {
		t.Errorf("the identity of /etc/passwd: %+v %v", id, err)
	}
	_ = f.Close()

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/etc/passwd", link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "/", "etc/passwd", "/etc/../etc/passwd", "/etc", "/etc/passwd/x", "/etc/nowhere", "/nowhere/x", link} {
		if f, err := OpenProtected(path); err == nil {
			_ = f.Close()
			t.Errorf("%q was accepted", path)
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	if _, _, err := Verify("/nowhere/program", "", false); err == nil {
		t.Error("a program that is not there was accepted")
	}
	if _, _, err := Verify("/etc/passwd", "", false); err == nil || !strings.Contains(err.Error(), "must be executable") {
		t.Errorf("a file that is not executable: %v", err)
	}
	for _, mode := range []os.FileMode{0o644, 0o755, 0o755 | os.ModeSetuid} {
		path := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(path, []byte("\x7fELF"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verify(f, fmt.Sprintf("%x", sha256.Sum256([]byte("\x7fELF"))), false); err == nil {
			t.Errorf("mode %v: accepted", mode)
		}
		_ = f.Close()
	}
}

// header is a small ELF file with the types of segments given, and no more.
func header(types ...elf.ProgType) []byte {
	var b bytes.Buffer
	h := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)},
		Type:  uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
		Phoff: 64, Ehsize: 64, Phentsize: 56, Phnum: uint16(len(types)),
	}
	_ = binary.Write(&b, binary.LittleEndian, h)
	for _, t := range types {
		_ = binary.Write(&b, binary.LittleEndian, elf.Prog64{Type: uint32(t)})
	}
	return b.Bytes()
}

func TestLoadsLibraries(t *testing.T) {
	for name, c := range map[string]struct {
		file []byte
		want bool
		err  string
	}{
		"static":     {header(elf.PT_LOAD), false, ""},
		"static PIE": {header(elf.PT_LOAD, elf.PT_DYNAMIC), false, ""},
		"dynamic":    {header(elf.PT_LOAD, elf.PT_INTERP, elf.PT_DYNAMIC), true, ""},
		"script":     {[]byte("#!/bin/sh\n"), false, "no scripts"},
		"empty":      {nil, false, "no scripts"},
		"cut off":    {header(elf.PT_LOAD)[:80], false, "ELF header"},
	} {
		got, err := loadsLibraries(bytes.NewReader(c.file))
		if got != c.want || (c.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

func FuzzLoadsLibraries(f *testing.F) {
	f.Add(header(elf.PT_LOAD, elf.PT_INTERP))
	f.Add([]byte("#!/bin/sh\n"))
	f.Fuzz(func(_ *testing.T, file []byte) { _, _ = loadsLibraries(bytes.NewReader(file)) })
}

// TestUnchanged needs a file system with leases, as all of Linux itself are.
func TestUnchanged(t *testing.T) {
	const text = "a program"
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(text)))
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // its own
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	expect := func(when, want string) {
		t.Helper()
		if err := Unchanged(f, sum); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", when, err)
		}
	}
	expect("nobody writes", "")
	expect("a second time", "")

	w, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // its own
	if err != nil {
		t.Fatal(err)
	}
	expect("open for writing", "open for writing")
	memory, err := unix.Mmap(int(w.Fd()), 0, len(text), unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	expect("only in memory", "open for writing")
	memory[0] = 'A'
	if err := unix.Munmap(memory); err != nil {
		t.Fatal(err)
	}
	expect("changed", "sha256 mismatch")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	// somebody who was there for an instant
	if w, err = os.OpenFile(path, os.O_RDWR, 0); err != nil { //nolint:gosec // its own
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = w.Close() })
	expect("open for an instant", "")
	_ = f.Close()
	expect("closed", "find out whether")
}

func TestSupported(t *testing.T) {
	for magic, want := range map[int64]bool{
		unix.EXT4_SUPER_MAGIC: true, unix.XFS_SUPER_MAGIC: true,
		unix.BTRFS_SUPER_MAGIC: false, unix.OVERLAYFS_SUPER_MAGIC: false, unix.NFS_SUPER_MAGIC: false, unix.TMPFS_MAGIC: false,
	} {
		if err := supported(magic); (err == nil) != want {
			t.Errorf("%x: %v", magic, err)
		}
	}
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFileSystem(f); err == nil || !strings.Contains(err.Error(), "neither ext4 nor XFS") {
		t.Errorf("/proc: %v", err)
	}
	_ = f.Close()
	if err := checkFileSystem(f); err == nil {
		t.Error("a closed file was accepted")
	}
}
