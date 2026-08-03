package scanner

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// freePort binds to an ephemeral port, closes the listener, and returns
// the port number — nothing is listening there afterwards, so it should
// classify as closed (connection refused) on Linux/loopback.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestRunConnectScan(t *testing.T) {
	openLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer openLn.Close()
	openPort := openLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := openLn.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	closedPort := freePort(t)

	engine := NewEngine()
	req := ScanRequest{
		Target:      "127.0.0.1",
		PortSpec:    fmt.Sprintf("%d,%d", openPort, closedPort),
		Concurrency: 4,
		Timeout:     500 * time.Millisecond,
	}

	results := make(chan PortResult, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := engine.RunConnectScan(ctx, req, results); err != nil {
		t.Fatalf("RunConnectScan: %v", err)
	}
	close(results)

	got := map[int]PortState{}
	for r := range results {
		got[r.Port] = r.State
	}

	if got[openPort] != StateOpen {
		t.Errorf("port %d: got state %q, want %q", openPort, got[openPort], StateOpen)
	}
	if got[closedPort] != StateClosed {
		t.Errorf("port %d: got state %q, want %q", closedPort, got[closedPort], StateClosed)
	}
}

func TestRunConnectScanInvalidPortSpec(t *testing.T) {
	engine := NewEngine()
	req := ScanRequest{Target: "127.0.0.1", PortSpec: ""}
	results := make(chan PortResult, 1)
	if err := engine.RunConnectScan(context.Background(), req, results); err == nil {
		t.Error("expected error for empty port spec, got nil")
	}
}
