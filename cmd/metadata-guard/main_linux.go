//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"example.com/metadata-guard/internal/config"
	"example.com/metadata-guard/internal/guard"
	"example.com/metadata-guard/internal/identity"
)

func main() {
	if err := run(); err != nil {
		log.Printf("metadata-guard: %v", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", "/etc/metadata-guard/config.yaml", "trusted absolute YAML configuration path")
	objectPath := flag.String("bpf-object", "/usr/local/lib/metadata-guard/guard.bpf.o", "trusted absolute eBPF object path")
	check := flag.Bool("check", false, "validate config, user UIDs and executable pins only; do not attach")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected argument")
	}

	f, err := identity.OpenProtected(*configPath)
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	c, err := config.Parse(f)
	f.Close()
	if err != nil {
		return err
	}
	v, err := guard.Verify(c)
	if err != nil {
		return err
	}
	defer v.Close()
	if *check {
		log.Printf("policy valid: %d user/executable grants; target %s; io_uring=%s", len(v.Keys), c.TargetDescription(), c.IOUring.Mode)
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g, err := guard.Attach(c, v, *objectPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := g.Close(); err != nil {
			log.Printf("detach hooks: %v", err)
		}
		log.Print("enforcement stopped; target is no longer protected by this service")
	}()

	log.Printf("enforcing %d user/executable grants for %s (direct TCP; io_uring=%s)", len(v.Keys), c.TargetDescription(), c.IOUring.Mode)
	if c.IOUring.Mode == config.UringStrict {
		log.Print("io_uring strict mode: new SQPOLL rings and explicit credential overrides are denied host-wide")
	} else if c.IOUring.Mode == config.UringAudit {
		log.Print("io_uring audit mode: observing SQPOLL and credential overrides host-wide without adding denials")
	}
	g.Wait(ctx)
	return nil
}
