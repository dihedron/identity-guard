//go:build linux

package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ioctlGeneration is FS_IOC_GETVERSION of linux/fs.h, on machines with 64 bits. x/sys
// does not have it.
const ioctlGeneration = 0x80087601

// FileID tells a file from every other one on the machine, as the kernel does.
type FileID struct {
	Ino uint64
	Dev uint32 // kernel dev_t: 12-bit major, 20-bit minor
	Gen uint32 // changes when the file system uses the inode again; only Verify sets it
}

// device turns the device number that stat gives into the one of the kernel.
func device(dev uint64) (uint32, error) {
	major, minor := unix.Major(dev), unix.Minor(dev)
	if major >= 1<<12 || minor >= 1<<20 {
		return 0, fmt.Errorf("device cannot be represented as kernel dev_t")
	}
	return major<<20 | minor, nil
}

// ID identifies an open file.
func ID(f *os.File) (FileID, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return FileID{}, err
	}
	d, err := device(uint64(st.Dev))
	return FileID{Ino: st.Ino, Dev: d}, err
}

// OpenProtected walks a root-owned path without following symlinks.
// Every directory and the file must be owned by root, not group/world writable.
// The returned fd refers to the same file that was checked.
func OpenProtected(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, fmt.Errorf("must be a clean absolute file path: %q", path)
	}
	dir, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dir) }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	check := func(fd int, kind uint32) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != kind || st.Uid != 0 || st.Mode&022 != 0 {
			return fmt.Errorf("expected root-owned %s with no group/world write permission", path)
		}
		return nil
	}
	if err := check(dir, unix.S_IFDIR); err != nil {
		return nil, err
	}
	for i, part := range parts {
		if i == len(parts)-1 {
			fd, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
			if err != nil {
				return nil, err
			}
			if err := check(fd, unix.S_IFREG); err != nil {
				_ = unix.Close(fd)
				return nil, err
			}
			return os.NewFile(uintptr(fd), path), nil
		}
		next, err := unix.Openat(dir, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		if err := check(next, unix.S_IFDIR); err != nil {
			_ = unix.Close(next)
			return nil, err
		}
		_ = unix.Close(dir)
		dir = next
	}
	return nil, fmt.Errorf("invalid file path")
}

// Verify checks that the program has the sum expected, and that nobody has it open for
// writing. It also fails unless dynamic says whether the program loads shared libraries.
// While the file is open, no other one can get its inode.
func Verify(path, expected string, dynamic bool) (*os.File, FileID, error) {
	f, err := OpenProtected(path)
	if err != nil {
		return nil, FileID{}, err
	}
	id, err := verify(f, expected, dynamic)
	if err != nil {
		_ = f.Close()
		return nil, FileID{}, fmt.Errorf("%s: %w", path, err)
	}
	return f, id, nil
}

// verify does the checks of Verify on the open file.
func verify(f *os.File, expected string, dynamic bool) (FileID, error) {
	p, err := inspect(f)
	if err != nil {
		return p.id, err
	}
	if p.dynamic && !dynamic {
		return p.id, fmt.Errorf("it loads shared libraries, which nobody verifies: use one that is linked statically, or accept it with dynamic: true")
	}
	if dynamic && !p.dynamic {
		return p.id, fmt.Errorf("it loads no shared libraries: take out dynamic: true")
	}
	return p.id, Unchanged(f, expected)
}

// Unchanged fails if somebody has the file open for writing, or has it in memory to write
// there, or if its sum is not the one expected. Where nobody can begin to write any more,
// what it says stays true.
func Unchanged(f *os.File, expected string) error {
	// The kernel gives this lease only if nobody can write at the moment. Somebody who tries
	// to, and is refused, counts as well for an instant: so it asks again for a while.
	_, err := unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_RDLCK)
	for end := time.Now().Add(time.Second); errors.Is(err, unix.EAGAIN) && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
		_, err = unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_RDLCK)
	}
	if errors.Is(err, unix.EAGAIN) {
		return errors.New("somebody has it open for writing")
	}
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_SETLEASE, unix.F_UNLCK)
	}
	if err != nil {
		return fmt.Errorf("find out whether somebody writes it: %w", err)
	}
	return checkSHA256(io.NewSectionReader(f, 0, math.MaxInt64), expected)
}

// program is what inspect finds out about a file.
type program struct {
	id      FileID
	dynamic bool // it loads shared libraries
}

// inspect fails for a file that no policy can be for, whatever its sum.
func inspect(f *os.File) (program, error) {
	var p program
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return p, err
	}
	if st.Mode&0111 == 0 || st.Nlink != 1 || st.Mode&(unix.S_ISUID|unix.S_ISGID) != 0 {
		return p, fmt.Errorf("must be executable, single-linked and not setuid/setgid")
	}
	var err error
	if p.dynamic, err = loadsLibraries(f); err != nil {
		return p, err
	}
	if err := checkFileSystem(f); err != nil {
		return p, err
	}
	if p.id, err = ID(f); err != nil {
		return p, err
	}
	if p.id.Gen, err = unix.IoctlGetUint32(int(f.Fd()), ioctlGeneration); err != nil {
		return p, fmt.Errorf("read the generation of its inode: %w", err)
	}
	return p, nil
}

// checkFileSystem fails unless the file is on ext4 or XFS. There stat gives the device
// number that the kernel has, and each use of an inode has a number of its own, so that a
// policy is for one file and no other. btrfs has neither, and elsewhere nobody tried.
func checkFileSystem(f *os.File) error {
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &st); err != nil {
		return fmt.Errorf("find its file system: %w", err)
	}
	return supported(int64(st.Type))
}

// supported says whether programs can be on a file system with this number.
func supported(magic int64) error {
	if magic == unix.EXT4_SUPER_MAGIC || magic == unix.XFS_SUPER_MAGIC {
		return nil
	}
	return errors.New("its file system is neither ext4 nor XFS, and policies work only there")
}

// loadsLibraries says whether a program names an interpreter: the kernel starts that
// one, and it loads the shared libraries. It fails for anything but an ELF file.
func loadsLibraries(r io.ReaderAt) (bool, error) {
	var magic [4]byte
	if _, err := r.ReadAt(magic[:], 0); err != nil || magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return false, fmt.Errorf("only ELF executables are supported (no scripts)")
	}
	file, err := elf.NewFile(r)
	if err != nil {
		return false, fmt.Errorf("read its ELF header: %w", err)
	}
	return slices.ContainsFunc(file.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP }), nil
}

// checkSHA256 fails unless r has the checksum expected, in hexadecimal digits.
func checkSHA256(r io.Reader, expected string) error {
	want, err := hex.DecodeString(expected)
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("invalid sha256")
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("read executable: %w", err)
	}
	if subtle.ConstantTimeCompare(want, h.Sum(nil)) != 1 {
		return fmt.Errorf("sha256 mismatch (computed %x)", h.Sum(nil))
	}
	return nil
}
