//go:build linux

// Package sums reads the checksums that packages bring for their programs.
package sums

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/dihedron/identity-guard/internal/identity"
)

// Dir is where packages put their files, each in the format of sha256sum.
const Dir = "/usr/lib/identity-guard/sums.d"

// What is read at most: only root writes there, but a mistake must not take the memory.
const (
	maxFiles = 1024
	maxSize  = 64 << 10
)

// Of finds the sums of programs in the files of Dir. A path without a sum has an error
// in the second result, which says why, and is not in the first.
func Of(paths []string) (map[string]string, map[string]error) {
	return of(Dir, identity.OpenProtected, paths)
}

// of is Of for any directory, and with another way to open a file in a test.
func of(dir string, open func(string) (*os.File, error), paths []string) (map[string]string, map[string]error) {
	found, bad := map[string]string{}, map[string]error{}
	if len(paths) == 0 {
		return found, bad
	}
	all, err := read(dir, open)
	for _, path := range paths {
		switch sums := all[path]; {
		case err != nil: // nobody knows what else the file says
			bad[path] = fmt.Errorf("read the sums of packages: %w", err)
		case len(sums) == 0:
			bad[path] = fmt.Errorf("no file in %s has the sum of %s", dir, path)
		case len(sums) > 1:
			bad[path] = fmt.Errorf("the files in %s have %d different sums for %s", dir, len(sums), path)
		default:
			for sum := range sums {
				found[path] = sum
			}
		}
	}
	return found, bad
}

// read collects the sums of all files, by path. No directory is one without files.
func read(dir string, open func(string) (*os.File, error)) (map[string]map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]map[string]bool{}
	files := 0
	for _, e := range entries {
		if temporary(e.Name()) {
			continue
		}
		if files++; files > maxFiles {
			return nil, fmt.Errorf("more than %d files in %s", maxFiles, dir)
		}
		if err := readFile(filepath.Join(dir, e.Name()), open, all); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// temporary says whether a name is none of a package, but one that a package manager or
// an editor uses for a moment: agent.dpkg-new, or agent;65a1b2c3 of rpm.
func temporary(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.Contains(name, ".dpkg-") || strings.Contains(name, ";")
}

// readFile adds the sums of one file to all.
func readFile(path string, open func(string) (*os.File, error), all map[string]map[string]bool) error {
	f, err := open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // it went since the directory was read
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return err
	}
	if len(text) > maxSize {
		return fmt.Errorf("%s has more than %d bytes", path, maxSize)
	}
	if err := parse(text, all); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// parse reads the lines that sha256sum writes: the sum, a space, another one or a star,
// and the path. Empty lines and those that begin with # say nothing.
func parse(text []byte, all map[string]map[string]bool) error {
	lines := bufio.NewScanner(bytes.NewReader(text))
	lines.Buffer(nil, maxSize+1)
	for number := 1; lines.Scan(); number++ {
		line := lines.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		sum, path, _ := strings.Cut(line, " ")
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size || len(path) < 2 || path[0] != ' ' && path[0] != '*' {
			return fmt.Errorf("line %d is not one of sha256sum", number)
		}
		path = path[1:]
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return fmt.Errorf("line %d: %q is not a clean absolute path", number, path)
		}
		if all[path] == nil {
			all[path] = map[string]bool{}
		}
		all[path][strings.ToLower(sum)] = true
	}
	return lines.Err()
}
