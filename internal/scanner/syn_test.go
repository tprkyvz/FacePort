package scanner

import (
	"context"
	"testing"
	"time"
)

// Manual sanity check for Phase 2 wiring, not part of the permanent suite —
// verifies RunSYNScan fails gracefully (no panic) when raw capture
// privileges are unavailable, exercising route resolution + pcap open.
func TestRunSYNScanNoPrivilegeGracefulError(t *testing.T) {
	if CheckRawCapability() {
		t.Skip("raw capability available in this environment; graceful-failure path not exercised")
	}
	engine := NewEngine()
	req := ScanRequest{Target: "127.0.0.1", PortSpec: "22", Timeout: 200 * time.Millisecond}
	results := make(chan PortResult, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := engine.RunSYNScan(ctx, req, results)
	if err == nil {
		t.Fatal("expected an error opening capture without privileges, got nil")
	}
	t.Logf("got expected error: %v", err)
}
