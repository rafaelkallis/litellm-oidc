package testutil

import (
	"context"
	"fmt"
	"net"
)

// FreePort asks the kernel for an available TCP port by binding to
// 127.0.0.1:0 and immediately closing the listener. The port is released by
// the time this returns, so a small race exists between the call and the
// caller binding the port; prefer httptest servers (which pick their own
// port) when possible, and use FreePort only when a config file or flag
// needs a concrete address up front.
func FreePort() (int, error) {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("testutil: find free port: %w", err)
	}
	defer l.Close() //nolint:errcheck // best-effort close in test helper
	return l.Addr().(*net.TCPAddr).Port, nil
}

// MustFreePort is FreePort but panics on error. Intended for tests only.
func MustFreePort() int {
	p, err := FreePort()
	if err != nil {
		panic(err)
	}
	return p
}

// FreeListenAddr returns "127.0.0.1:<port>" for a currently free port.
func FreeListenAddr() (string, error) {
	p, err := FreePort()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("127.0.0.1:%d", p), nil
}
