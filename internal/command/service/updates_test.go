//go:build linux

package service

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestFollow plays what a package manager does, second by second. In the steps a sum
// stands for what is in the files, and good says whether the program fits.
func TestFollow(t *testing.T) {
	type step struct {
		sum  string
		good bool
	}
	wait := func(n int, s step) []step {
		var steps []step
		for range n {
			steps = append(steps, s)
		}
		return steps
	}
	for name, c := range map[string]struct {
		steps []step // the last one stays
		ends  int    // the second in which it has the new sums; 0 is never
		takes int
		log   string
	}{
		"nothing happens": {steps: wait(1, step{"old", true})},
		"at once":         {steps: []step{{"old", true}, {"new", true}}, ends: 2, takes: 1, log: "they are in force"},
		"the sum first":   {steps: []step{{"new", false}, {"new", false}, {"new", true}}, ends: 3, takes: 3, log: "they are in force"},
		"no sum for a while": {steps: []step{{"", false}, {"new", true}}, ends: 2, takes: 2,
			log: "they are in force"},
		"wrong": {steps: wait(1, step{"new", false}), takes: 11, log: "do not fit"},
		"wrong, and then the next one": {steps: append(wait(30, step{"new", false}), step{"newer", true}), ends: 31, takes: 12,
			log: "they are in force"},
		"wrong, and then back": {steps: append(wait(5, step{"new", false}), step{"old", true}), takes: 5},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var out bytes.Buffer
				begin := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second+time.Millisecond)
				defer cancel()
				now := func() step { return c.steps[min(int(time.Since(begin)/time.Second), len(c.steps))-1] }
				takes := 0
				u := updates{have: map[string]string{"/a": "old"}, paths: []string{"/a"}, every: time.Second, patience: 10*time.Second - time.Millisecond, log: slog.New(slog.NewTextHandler(&out, nil))}
				u.follow(ctx, func([]string) map[string]string { return map[string]string{"/a": now().sum} }, func() error {
					takes++
					if !now().good {
						return errors.New("it does not fit")
					}
					return nil
				})
				took := int(time.Since(begin) / time.Second)
				if c.ends == 0 {
					c.ends = 100
				}
				if took != c.ends || takes != c.takes || !strings.Contains(out.String(), c.log) || c.log == "" && out.Len() > 0 {
					t.Errorf("%d seconds and %d takes, want %d and %d; %s", took, takes, c.ends, c.takes, &out)
				}
			})
		})
	}
}

// Without such a program it reads nothing at all.
func TestFollowNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	updates{}.follow(ctx, nil, nil)
}
