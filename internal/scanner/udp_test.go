package scanner

import (
	"context"
	"testing"
	"time"
)

// Manual sanity check for Phase 3 wiring, mirroring
// TestRunSYNScanNoPrivilegeGracefulError — verifies RunUDPScan fails
// gracefully (no panic) when raw capture privileges are unavailable.
func TestRunUDPScanNoPrivilegeGracefulError(t *testing.T) {
	if CheckRawCapability() {
		t.Skip("raw capability available in this environment; graceful-failure path not exercised")
	}
	engine := NewEngine()
	req := ScanRequest{Target: "127.0.0.1", PortSpec: "53", Timeout: 200 * time.Millisecond}
	results := make(chan PortResult, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := engine.RunUDPScan(ctx, req, results)
	if err == nil {
		t.Fatal("expected an error opening capture without privileges, got nil")
	}
	t.Logf("got expected error: %v", err)
}

func TestEmbeddedUDPDstPort(t *testing.T) {
	// A minimal IPv4 header (20 bytes, no options) with protocol=UDP (17),
	// followed by an 8-byte UDP header: srcport=40000, dstport=53.
	payload := make([]byte, 20+8)
	payload[0] = 0x45 // version 4, IHL 5 (20 bytes)
	payload[9] = 17    // protocol: UDP
	payload[20] = 0x9c // srcport high byte (40000 = 0x9C40)
	payload[21] = 0x40
	payload[22] = 0x00 // dstport high byte (53 = 0x0035)
	payload[23] = 0x35

	port, ok := embeddedUDPDstPort(payload)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if port != 53 {
		t.Fatalf("expected port 53, got %d", port)
	}
}

func TestEmbeddedUDPDstPortRejectsNonUDP(t *testing.T) {
	payload := make([]byte, 20+8)
	payload[0] = 0x45
	payload[9] = 6 // TCP, not UDP
	if _, ok := embeddedUDPDstPort(payload); ok {
		t.Fatal("expected ok=false for non-UDP embedded protocol")
	}
}

func TestEmbeddedUDPDstPortRejectsShortPayload(t *testing.T) {
	if _, ok := embeddedUDPDstPort([]byte{0x45, 0x00}); ok {
		t.Fatal("expected ok=false for too-short payload")
	}
}
