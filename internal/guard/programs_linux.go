//go:build linux

package guard

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// programsObject is bpf/programs.bpf.c, compiled by "make bpf".
//
//go:embed programs.bpf.o
var programsObject []byte

// lister tells which eBPF programs the kernel has. ebpf.NewProgramFromID would tell it
// as well, but needs CAP_SYS_ADMIN, which the service does not have.
type lister struct {
	program *ebpf.Program
	iter    *link.Iter
}

func newLister() (*lister, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(programsObject))
	if err != nil {
		return nil, fmt.Errorf("read the list of programs: %w", err)
	}
	program, err := ebpf.NewProgram(spec.Programs["programs"])
	if err != nil {
		return nil, fmt.Errorf("load the list of programs: %w", err)
	}
	iter, err := link.AttachIter(link.IterOptions{Program: program})
	if err != nil {
		_ = program.Close()
		return nil, fmt.Errorf("attach the list of programs: %w", err)
	}
	return &lister{program, iter}, nil
}

// list has the numbers of all programs that are loaded now.
func (l *lister) list() (map[ebpf.ProgramID]bool, error) {
	r, err := l.iter.Open()
	if err != nil {
		return nil, fmt.Errorf("open the list of programs: %w", err)
	}
	defer func() { _ = r.Close() }()
	all, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read the list of programs: %w", err)
	}
	return parseIDs(all), nil
}

// parseIDs reads what the program in the kernel writes: numbers of 32 bits.
func parseIDs(all []byte) map[ebpf.ProgramID]bool {
	ids := make(map[ebpf.ProgramID]bool, len(all)/4)
	for ; len(all) >= 4; all = all[4:] {
		ids[ebpf.ProgramID(binary.NativeEndian.Uint32(all))] = true
	}
	return ids
}

func (l *lister) close() {
	_ = l.iter.Close()
	_ = l.program.Close()
}
