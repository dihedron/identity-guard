//go:build linux

package guard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/dihedron/identity-guard/internal/config"
)

// Keep these values in sync with guard.bpf.c.
const (
	uringAuditValue  = 1
	uringStrictValue = 2
	uringSQPoll      = 0
	uringOverride    = 1
	uringDropped     = 2
)

// writePrograms keep the programs as they are. They come first, before the sums are computed.
var writePrograms = []string{"mg_file_open", "mg_path_truncate"}
var basePrograms = append(slices.Clone(writePrograms), "mg_file_permission", "mg_file_receive", "mg_recvmsg", "mg_sendmsg", "mg_connect")
var baseMaps = []string{"programs", "settings", "protected", "policies", "refusals", "refused", "refusal_events"}
var uringPrograms = []string{"mg_uring_sqpoll", "mg_uring_override"}
var uringMaps = []string{"uring_mode", "uring_stats", "uring_events"}

// selectPrograms removes BOTH optional programs and maps before kernel load in
// compatible mode. This also supports kernels whose BTF has no io_uring hooks.
// Audit and strict require the complete new object; never silently downgrade.
func selectPrograms(spec *ebpf.CollectionSpec, mode config.UringMode) ([]string, error) {
	names := append([]string(nil), basePrograms...)
	maps := slices.Clone(baseMaps)
	switch mode {
	case config.UringCompatible:
		for _, name := range uringPrograms {
			delete(spec.Programs, name)
		}
		for _, name := range uringMaps {
			delete(spec.Maps, name)
		}
	case config.UringAudit, config.UringStrict:
		names = append(names, uringPrograms...)
		maps = append(maps, uringMaps...)
	default:
		return nil, fmt.Errorf("unknown io_uring mode %q", mode)
	}
	for _, name := range names {
		if p := spec.Programs[name]; p == nil || p.Type != ebpf.LSM || p.AttachType != ebpf.AttachLSMMac {
			return nil, fmt.Errorf("missing/invalid LSM program %s for mode %s", name, mode)
		}
	}
	for _, name := range maps {
		if spec.Maps[name] == nil {
			return nil, fmt.Errorf("missing BPF map %s for mode %s", name, mode)
		}
	}
	if len(spec.Programs) != len(names) || len(spec.Maps) != len(maps) {
		return nil, fmt.Errorf("unexpected programs or maps in BPF object")
	}
	return names, nil
}

// uringEvent is what the kernel reports of a request, as in C: a u64, six u32s
// and 16 bytes of comm, 48 bytes.
type uringEvent struct {
	PidTgid       uint64
	UID           uint32
	EUID          uint32
	RequestedUID  uint32
	RequestedEUID uint32
	Kind          uint32
	Denied        uint32
	Comm          [16]byte
}

func decodeUringEvent(sample []byte) (uringEvent, error) {
	var event uringEvent
	if len(sample) != binary.Size(event) {
		return event, fmt.Errorf("unexpected io_uring event length %d", len(sample))
	}
	if err := binary.Read(bytes.NewReader(sample), binary.NativeEndian, &event); err != nil {
		return event, err
	}
	if event.Kind > uringOverride || event.Denied > 1 {
		return event, fmt.Errorf("invalid io_uring event type/decision")
	}
	return event, nil
}

// attrs are the fields of an event for the log.
func (e uringEvent) attrs() []any {
	kind := "sqpoll"
	if e.Kind == uringOverride {
		kind = "override_creds"
	}
	action := "observe"
	if e.Denied != 0 {
		action = "deny"
	}
	out := []any{
		"kind", kind, "action", action, "tgid", uint32(e.PidTgid >> 32), "tid", uint32(e.PidTgid), //nolint:gosec // the two halves
		"uid", e.UID, "euid", e.EUID, "comm", strings.TrimRight(string(e.Comm[:]), "\x00"),
	}
	if e.Kind == uringOverride {
		out = append(out, "requested_uid", e.RequestedUID, "requested_euid", e.RequestedEUID)
	}
	return out
}

// uringStats are the counters, by uringSQPoll, uringOverride and uringDropped.
type uringStats [3]uint64

func (g *Guard) readUringStats() (uringStats, error) {
	var stats uringStats
	m := g.collection.Maps["uring_stats"]
	if m == nil {
		return stats, fmt.Errorf("io_uring stats map missing")
	}
	for i := range stats {
		if err := m.Lookup(uint32(i), &stats[i]); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

// maxUringSamples is how many events the log takes between two summaries.
const maxUringSamples = 10

// uringLog brings the events of io_uring into the log: bounded samples plus
// cumulative kernel counts, so that noisy workloads cannot flood it.
type uringLog struct {
	log                 *slog.Logger // with the mode
	stats               func() (uringStats, error)
	previous            uringStats // at the last summary
	printed, suppressed uint64     // events since the last summary
}

// room says whether the log takes one more event, and counts it either way.
func (l *uringLog) room() bool {
	if l.printed >= maxUringSamples {
		l.suppressed++
		return false
	}
	l.printed++
	return true
}

// event writes the line for an event. One that is malformed is a diagnostic, not an
// authorization decision.
func (l *uringLog) event(sample []byte) {
	if !l.room() {
		return
	}
	event, err := decodeUringEvent(sample)
	if err != nil {
		l.log.Warn("io_uring: an event is not understood", "error", err)
		return
	}
	l.log.Info("io_uring event", event.attrs()...)
}

// summary writes the counters, if there is anything new.
func (l *uringLog) summary() {
	stats, err := l.stats()
	if err != nil {
		l.log.Error("io_uring: the counters cannot be read", "error", err)
	} else if stats != l.previous || l.suppressed != 0 {
		l.log.Info("io_uring summary", "sqpoll", stats[uringSQPoll], "override_creds", stats[uringOverride],
			"ring_dropped", stats[uringDropped], "log_suppressed", l.suppressed)
		l.previous = stats
	}
	l.printed, l.suppressed = 0, 0
}

// watchUring reports the events of io_uring until ctx is canceled. It is for the
// modes audit and strict: in the mode compatible the maps are not there.
func (g *Guard) watchUring(ctx context.Context) {
	const interval = 5 * time.Second
	l := &uringLog{log: g.log.With("mode", g.mode), stats: g.readUringStats}
	defer l.summary()
	reader := g.uringReader
	nextSummary := time.Now().Add(interval)
	var record ringbuf.Record
	for ctx.Err() == nil {
		if !time.Now().Before(nextSummary) {
			l.summary()
			nextSummary = time.Now().Add(interval)
		}
		if reader == nil {
			// A diagnostic reader error must not detach the socket guard or
			// relax strict mode. Keep reporting kernel counters.
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		reader.SetDeadline(time.Now().Add(time.Second))
		switch err := reader.ReadInto(&record); {
		case err == nil:
			l.event(record.RawSample)
		case !errors.Is(err, os.ErrDeadlineExceeded):
			l.log.Error("io_uring: no more single events, only the counters; the policy stays in force", "error", err)
			reader = nil
		}
	}
}
