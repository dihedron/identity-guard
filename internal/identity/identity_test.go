//go:build linux

package identity

import (
	"crypto/sha256"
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
	if _, _, err := Verify("/nowhere/program", ""); err == nil {
		t.Error("a program that is not there was accepted")
	}
	if _, _, err := Verify("/etc/passwd", ""); err == nil || !strings.Contains(err.Error(), "must be executable") {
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
		if _, err := verify(f, fmt.Sprintf("%x", sha256.Sum256([]byte("\x7fELF")))); err == nil {
			t.Errorf("mode %v: accepted", mode)
		}
		_ = f.Close()
	}
}
