//go:build linux

package identity

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const mounts = `22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
36 22 0:45 /@home /home rw,relatime shared:9 master:1 - btrfs /dev/sda1 rw,subvolid=257
`

func TestMountDevice(t *testing.T) {
	for id, want := range map[uint64]uint64{22: unix.Mkdev(259, 2), 36: unix.Mkdev(0, 45)} {
		if got, err := mountDevice(strings.NewReader(mounts), id); err != nil || got != want {
			t.Errorf("mount %d: %d, %v", id, got, err)
		}
	}
	for name, text := range map[string]string{"no such mount": mounts, "nothing": "", "another text": "22 1 x:2 /\n", "a line without end": strings.Repeat("9", 1<<21)} {
		if _, err := mountDevice(strings.NewReader(text), 23); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestCheckDevice(t *testing.T) {
	// /proc is a file system with one device number on every machine
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDevice(f); err != nil {
		t.Error(err)
	}
	_ = f.Close()
	if err := checkDevice(f); err == nil {
		t.Error("a closed file was accepted")
	}
}

func FuzzMountDevice(f *testing.F) {
	f.Add(mounts)
	f.Fuzz(func(_ *testing.T, text string) { _, _ = mountDevice(strings.NewReader(text), 22) })
}
