package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// RunConnectScan runs a TCP connect scan against req.Target over the ports
// in req.PortSpec, streaming a PortResult for every probed port on results.
// It respects ctx cancellation (the caller stops early) and closes no
// channel itself — the caller owns the channel lifecycle relative to other
// scans that may share it, but here each scan gets its own channel and the
// caller should close it after Run returns.
func (e *Engine) RunConnectScan(ctx context.Context, req ScanRequest, results chan<- PortResult) error {
	ports, err := ParsePortSpec(req.PortSpec)
	if err != nil {
		return fmt.Errorf("parse port spec: %w", err)
	}

	concurrency := resolveConcurrency(req.Concurrency)
	timeout := resolveTimeout(req.Timeout)

	jobs := make(chan int)
	var wg sync.WaitGroup

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				results <- probeTCP(req.Target, port, timeout)
			}
		}()
	}

feed:
	for _, port := range ports {
		select {
		case <-ctx.Done():
			break feed
		case jobs <- port:
		}
	}
	close(jobs)

	wg.Wait()
	return ctx.Err()
}

func probeTCP(host string, port int, timeout time.Duration) PortResult {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	start := time.Now()

	conn, err := net.DialTimeout("tcp", addr, timeout)
	latency := time.Since(start).Milliseconds()

	if err != nil {
		return PortResult{
			Host:      host,
			Port:      port,
			Protocol:  "tcp",
			State:     classifyDialError(err),
			LatencyMS: latency,
		}
	}
	defer conn.Close()

	banner, service := GrabBanner(conn, port, DefaultBannerTimeout)

	return PortResult{
		Host:      host,
		Port:      port,
		Protocol:  "tcp",
		State:     StateOpen,
		Service:   service,
		Banner:    banner,
		LatencyMS: latency,
	}
}

// classifyDialError maps a dial failure to closed (actively refused) or
// filtered (timed out / no response, likely dropped by a firewall).
func classifyDialError(err error) PortState {
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.ECONNREFUSED {
		return StateClosed
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return StateFiltered
	}
	return StateFiltered
}
