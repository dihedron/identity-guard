//go:build linux

package identity

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		// without fs-verity, as no test can switch it on everywhere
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

// TestSealError has the words that somebody can act on.
func TestSealError(t *testing.T) {
	for errno, want := range map[unix.Errno]string{
		unix.EOPNOTSUPP: "tune2fs -O verity", unix.ENOTTY: "XFS", unix.EINVAL: "-b 4096",
		unix.ETXTBSY: "writing", unix.EIO: "switch on fs-verity",
	} {
		if err := sealError(errno); !strings.Contains(err.Error(), want) || !errors.Is(err, errno) {
			t.Errorf("%v: %v", errno, err)
		}
	}
}

// TestSealRefuses has what needs no root: what Seal does is tried in the lab.
func TestSealRefuses(t *testing.T) {
	for path, want := range map[string]string{"program": "absolute", "/etc/passwd": "must be executable", "/nowhere/program": "no such file"} {
		if _, _, err := Seal(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
}
