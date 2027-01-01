//go:build linux

package identity

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// checkDevice fails for a file on a file system, such as btrfs, where stat gives
// another device number than the kernel has: a policy would never match there. The
// number of the kernel would not do either, as such file systems have the same
// inode number more than once.
func checkDevice(f *os.File) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	var stx unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &stx); err != nil {
		return fmt.Errorf("find its mount: %w", err)
	}
	if stx.Mask&unix.STATX_MNT_ID == 0 {
		return errors.New("find its mount: this kernel does not say")
	}
	mounts, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	defer func() { _ = mounts.Close() }()
	device, err := mountDevice(mounts, stx.Mnt_id)
	if err != nil {
		return err
	}
	if device != st.Dev {
		return errors.New("its file system has more than one device number, as btrfs does, and policies do not work there: use another one, such as ext4")
	}
	return nil
}

// mountDevice finds the device number of a mount in the text of mountinfo.
func mountDevice(mounts io.Reader, id uint64) (uint64, error) {
	lines := bufio.NewScanner(mounts)
	lines.Buffer(nil, 1<<20) // the options of an overlay are long
	for lines.Scan() {
		// 36 35 98:0 /root /mnt options...
		var number, parent uint64
		var major, minor uint32
		if _, err := fmt.Sscanf(lines.Text(), "%d %d %d:%d ", &number, &parent, &major, &minor); err != nil {
			return 0, fmt.Errorf("mountinfo: %q: %w", strings.ToValidUTF8(lines.Text(), "?"), err)
		}
		if number == id {
			return unix.Mkdev(major, minor), nil
		}
	}
	if err := lines.Err(); err != nil {
		return 0, fmt.Errorf("mountinfo: %w", err)
	}
	return 0, fmt.Errorf("mountinfo: no mount %d", id)
}
