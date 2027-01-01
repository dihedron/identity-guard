//go:build linux

package service

import (
	"context"
	"log/slog"
	"maps"
	"time"

	"github.com/dihedron/identity-guard/internal/sums"
)

// updates waits for packages that bring another sum for a program.
type updates struct {
	have     map[string]string // the sums that are in force, by path
	paths    []string          // the programs whose sums come with packages
	every    time.Duration     // how often it looks
	patience time.Duration     // how long it tries with sums that are not right
	log      *slog.Logger
}

// sumsOf reads the sums. A program without one is not in the result, which is a change too.
func sumsOf(paths []string) map[string]string {
	found, _ := sums.Of(paths) // whoever takes them says what is wrong
	return found
}

// follow returns as soon as take has put other sums into force, or when ctx ends. While a
// package manager works, a sum can be there before its program. So take is tried again
// until patience is over, and then only after the next change: meanwhile the policies of
// before are in force.
func (u updates) follow(ctx context.Context, read func([]string) map[string]string, take func() error) {
	if len(u.paths) == 0 {
		<-ctx.Done()
		return
	}
	tick := time.NewTicker(u.every)
	defer tick.Stop()
	tried, end, over := u.have, time.Time{}, true
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := read(u.paths)
		if !maps.Equal(now, tried) {
			tried, end, over = now, time.Now().Add(u.patience), maps.Equal(now, u.have)
		}
		if over {
			continue
		}
		err := take()
		if err == nil {
			u.log.Info("the packages have brought other sums: they are in force")
			return
		}
		if over = time.Now().After(end); over {
			u.log.Error("the packages have brought other sums, which do not fit: the policies of before stay in force", "error", err)
		}
	}
}
