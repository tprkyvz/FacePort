package server

import (
	"context"
	"net"

	"portscanner/internal/scanner"
	"portscanner/internal/store"
)

// runScan executes a scan end to end: resolve target, run the engine,
// persist each result, and fan it out over the scan's WebSocket hub.
// It's launched in its own goroutine per scan by handleCreateScan.
func (s *Server) runScan(scanID int64, req scanner.ScanRequest) {
	ctx := context.Background()
	h := s.getOrCreateHub(scanID)

	ip, hostname := resolveTarget(req.Target)
	req.Target = ip

	hostID, err := s.db.GetOrCreateHost(ctx, scanID, ip, hostname)
	if err != nil {
		s.db.UpdateScanStatus(ctx, scanID, store.ScanStatusError, "failed to record host: "+err.Error())
		h.broadcast(wsMessage{Type: "scan_error", Message: err.Error()})
		return
	}

	results := make(chan scanner.PortResult, 100)
	errCh := make(chan error, 1)

	go func() {
		defer close(results)
		errCh <- s.runEngine(ctx, req, results)
	}()

	for r := range results {
		if err := s.db.InsertPortResult(ctx, hostID, r); err != nil {
			continue
		}
		h.broadcast(wsMessage{
			Type:      "port_result",
			Host:      r.Host,
			Port:      r.Port,
			Protocol:  r.Protocol,
			State:     string(r.State),
			Service:   r.Service,
			Banner:    r.Banner,
			LatencyMS: r.LatencyMS,
		})
	}

	if runErr := <-errCh; runErr != nil {
		s.db.UpdateScanStatus(ctx, scanID, store.ScanStatusError, runErr.Error())
		h.broadcast(wsMessage{Type: "scan_error", Message: runErr.Error()})
		return
	}

	s.db.UpdateScanStatus(ctx, scanID, store.ScanStatusCompleted, "")
	h.broadcast(wsMessage{Type: "scan_complete"})
}

// runEngine dispatches to the scanner engine method matching req.ScanType.
func (s *Server) runEngine(ctx context.Context, req scanner.ScanRequest, results chan<- scanner.PortResult) error {
	switch req.ScanType {
	case scanner.ScanTypeSYN:
		return s.engine.RunSYNScan(ctx, req, results)
	case scanner.ScanTypeUDP:
		return s.engine.RunUDPScan(ctx, req, results)
	default:
		return s.engine.RunConnectScan(ctx, req, results)
	}
}

// resolveTarget resolves a hostname to its first IP for storage/display
// purposes. If target is already an IP, or resolution fails, it's used
// as-is with no separate hostname.
func resolveTarget(target string) (ip, hostname string) {
	if net.ParseIP(target) != nil {
		return target, ""
	}
	addrs, err := net.LookupHost(target)
	if err != nil || len(addrs) == 0 {
		return target, ""
	}
	return addrs[0], target
}
