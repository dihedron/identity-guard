//go:build linux

package service

import (
	"fmt"
	"net"
	"os"
)

// notify sends a word about its state to systemd, if systemd started the program
// and waits for one (Type=notify).
func notify(state string) error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return nil
	}
	c, err := net.Dial("unixgram", socket) //nolint:gosec // systemd says where
	if err != nil {
		return fmt.Errorf("tell systemd: %w", err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte(state)); err != nil {
		return fmt.Errorf("tell systemd: %w", err)
	}
	return nil
}
