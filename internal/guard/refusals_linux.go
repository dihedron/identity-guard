//go:build linux

package guard

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/dihedron/identity-guard/internal/identity"
)

const (
	// reportEvery is how long the same refusal stays quiet after it was reported.
	reportEvery = time.Minute
	// maxLines and maxLinesOfOne are how many refusals the log takes in that time:
	// of all programs, and of one program that one user runs.
	maxLines      = 100
	maxLinesOfOne = 10
)

// notKnown is for what the kernel could not read, or has no name.
const notKnown = "not known"

// reasons are the words for enum reason in C.
var reasons = map[uint32]string{
	1:           "no policy",
	2:           "port",
	3:           "protocol",
	4:           "real and effective user differ",
	5:           notKnown,
	6:           "denied",
	reasonWrite: "write",
}

// reasonWrite is that of a write to a program that has policies.
const reasonWrite = 7

// refusalKey is what makes refusals the same. Like refusal, it has the layout of
// the map in C.
type refusalKey struct {
	Ino      uint64
	Dev      uint32
	UID      uint32
	EUID     uint32
	IP       [16]byte // IPv4 as ::ffff:a.b.c.d, zero if not known, and for reasonWrite a FileID
	Port     uint32
	Reason   uint32
	Gen      uint32
	Protocol uint32 // 0 if not known
	_        uint32
}

// refusal is what the kernel keeps of refusals with the same key.
type refusal struct {
	Count uint64
	Since uint64 // tells an entry from an older one that was pushed out
	PID   uint32 // of the first
	_     uint32
	Name  [64]byte
}

// decodeRefusal reads the event of a new refusal.
func decodeRefusal(sample []byte) (refusalKey, error) {
	var k refusalKey
	if len(sample) != binary.Size(k) {
		return k, fmt.Errorf("unexpected length %d", len(sample))
	}
	_, err := binary.Decode(sample, binary.NativeEndian, &k)
	return k, err
}

// source is where a reporter learns of refusals: the maps in the kernel.
type source interface {
	// Total is the number of all refusals since the start.
	Total() (uint64, error)
	// One returns the refusals with this key, and false if there are none any more.
	One(k refusalKey) (refusal, bool)
	// Path is that of a program that has policies.
	Path(id identity.FileID) string
	// Each calls f for all that the kernel still has.
	Each(f func(refusalKey, refusal)) error
}

// origin is a program that a user runs.
type origin struct {
	dev, uid uint32
	ino      uint64
}

// reporter brings refusals into the log: a new one at once, and then each of them
// once in reportEvery with its count. No program can fill the log, and what has no
// room there is in the number of the summary.
type reporter struct {
	source  source
	message string
	log     *slog.Logger
	who     func(k refusalKey, r refusal) string // the program that was refused

	reported map[refusalKey]refusal // as they were when they were last reported
	total    uint64                 // at the last summary
	shown    uint64                 // refusals in lines since the last summary
	lines    int                    // since the last summary, as the next
	linesOf  map[origin]int
}

// newReporter makes the reporter of a policy, which is in force or only observes.
func newReporter(s source, observe bool, log *slog.Logger) *reporter {
	message := "refused"
	if observe {
		message = "would be refused"
	}
	return &reporter{source: s, message: message, log: log, who: whoever,
		reported: map[refusalKey]refusal{}, linesOf: map[origin]int{}}
}

// fresh reports a refusal that the kernel has for the first time.
func (r *reporter) fresh(k refusalKey) {
	if now, ok := r.source.One(k); ok {
		r.report(k, now)
	}
}

// report writes the line for what came since the last one with the same key, if
// there is room for it.
func (r *reporter) report(k refusalKey, now refusal) {
	count := now.Count
	if last, ok := r.reported[k]; ok && last.Since == now.Since {
		count -= min(last.Count, count)
	}
	from := origin{dev: k.Dev, uid: k.UID, ino: k.Ino}
	if count == 0 || r.lines >= maxLines || r.linesOf[from] >= maxLinesOfOne {
		return
	}
	r.lines++
	r.linesOf[from]++
	r.reported[k] = now
	r.shown += count

	attrs := []any{"user", userName(k.UID), "uid", k.UID}
	if k.EUID != k.UID {
		attrs = append(attrs, "euid", k.EUID)
	}
	reason := reasons[k.Reason]
	if reason == "" {
		reason = strconv.FormatUint(uint64(k.Reason), 10)
	}
	attrs = append(attrs, "program", r.who(k, now), "pid", now.PID, "target", r.target(k))
	if k.Protocol != 0 {
		attrs = append(attrs, "protocol", protocolName(k.Protocol))
	}
	r.log.Warn(r.message, append(attrs, "reason", reason, "count", count)...)
}

// summary reports what went on since the last one, and then the totals if
// anything was refused.
func (r *reporter) summary() error {
	// before the entries: the kernel counts there first, so that they are never
	// fewer than this total without a reason
	total, err := r.source.Total()
	if err != nil {
		return fmt.Errorf("count the refusals: %w", err)
	}
	r.lines, r.linesOf = 0, map[origin]int{}
	type entry struct {
		key refusalKey
		now refusal
	}
	var entries []entry
	known := map[refusalKey]bool{}
	err = r.source.Each(func(k refusalKey, now refusal) {
		known[k] = true
		if last, ok := r.reported[k]; !ok || last.Since != now.Since || last.Count != now.Count {
			entries = append(entries, entry{k, now})
		}
	})
	// the most frequent first, as there may not be room for all
	slices.SortStableFunc(entries, func(a, b entry) int { return cmp.Compare(b.now.Count, a.now.Count) })
	for _, e := range entries {
		r.report(e.key, e.now)
	}
	if err == nil {
		for k := range r.reported {
			if !known[k] {
				delete(r.reported, k)
			}
		}
	}
	if count := total - r.total; count > 0 {
		r.log.Info("refusals", "count", count, "not_reported", count-min(r.shown, count), "since_start", total)
	}
	r.total, r.shown = total, 0
	r.lines, r.linesOf = 0, map[origin]int{}
	if err != nil {
		return fmt.Errorf("read the refusals: %w", err)
	}
	return nil
}

// target is the address and port for people, or the file that was not to be written.
func (r *reporter) target(k refusalKey) string {
	if k.Reason == reasonWrite {
		var id identity.FileID
		_, _ = binary.Decode(k.IP[:], binary.NativeEndian, &id) // it has this size
		return cmp.Or(r.source.Path(id), notKnown)
	}
	ip := netip.AddrFrom16(k.IP).Unmap()
	if ip.IsUnspecified() {
		return notKnown
	}
	return netip.AddrPortFrom(ip, uint16(k.Port)).String() //nolint:gosec // the kernel has 16 bits
}

// protocolName is the word for a protocol, or its number.
func protocolName(number uint32) string {
	for name, n := range protocols {
		if n == number {
			return name
		}
	}
	return strconv.FormatUint(uint64(number), 10)
}

// userName is the name of a user in /etc/passwd, or nothing.
func userName(uid uint32) string {
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return ""
	}
	return u.Username
}

// whoever is the path of the program that was refused. The process may be gone, or
// run another program by now: then it is the name of the file as the kernel has it.
func whoever(k refusalKey, r refusal) string {
	link := filepath.Join("/proc", strconv.FormatUint(uint64(r.PID), 10), "exe")
	if path, err := os.Readlink(link); err == nil {
		if f, err := os.Open(link); err == nil { //nolint:gosec // only to ask what it is
			id, err := identity.ID(f)
			_ = f.Close()
			if err == nil && id == (identity.FileID{Ino: k.Ino, Dev: k.Dev}) {
				return path
			}
		}
	}
	name, _, _ := strings.Cut(string(r.Name[:]), "\x00")
	if name == "" {
		return notKnown
	}
	return name
}

// kernel is the source of a policy that is loaded.
type kernel struct {
	refusals, refused, programs *ebpf.Map
}

func (s kernel) Total() (n uint64, err error) {
	err = s.refused.Lookup(uint32(0), &n)
	return n, err
}

func (s kernel) One(k refusalKey) (r refusal, ok bool) {
	return r, s.refusals.Lookup(k, &r) == nil
}

func (s kernel) Path(id identity.FileID) string {
	var path [pathSize]byte
	_ = s.programs.Lookup(id, &path) // if it is not there, neither is its path
	text, _, _ := bytes.Cut(path[:], []byte{0})
	return string(text)
}

func (s kernel) Each(f func(refusalKey, refusal)) error {
	var k refusalKey
	var r refusal
	entries := s.refusals.Iterate()
	for entries.Next(&k, &r) {
		f(k, r)
	}
	// entries that go while it reads make it stop early; the rest comes next time
	if err := entries.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return err
	}
	return nil
}

// watch reports until ctx ends, and then once more.
func (r *reporter) watch(ctx context.Context, events *ringbuf.Reader) {
	summary := func() {
		if err := r.summary(); err != nil {
			r.log.Error("refusals are not reported; the policy is not affected", "error", err)
		}
	}
	defer summary()
	next := time.Now().Add(reportEvery)
	var record ringbuf.Record
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			summary()
			next = time.Now().Add(reportEvery)
		}
		events.SetDeadline(time.Now().Add(time.Second))
		if err := events.ReadInto(&record); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				// the summary still has all of them
				r.log.Error("refusals are no longer reported at once; the policy is not affected", "error", err)
				select {
				case <-ctx.Done():
				case <-time.After(reportEvery):
				}
			}
			continue
		}
		if k, err := decodeRefusal(record.RawSample); err == nil {
			r.fresh(k)
		} else {
			r.log.Error("a refusal is not understood", "error", err)
		}
	}
}
