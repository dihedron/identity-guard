//go:build linux

package identity

import (
	"crypto/sha256"
	"fmt"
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
