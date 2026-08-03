package scanner

import "time"

type ScanType string

const (
	ScanTypeConnect ScanType = "connect"
	ScanTypeSYN     ScanType = "syn"
	ScanTypeUDP     ScanType = "udp"
)

type PortState string

const (
	StateOpen           PortState = "open"
	StateClosed         PortState = "closed"
	StateFiltered       PortState = "filtered"
	StateOpenOrFiltered PortState = "open|filtered"
)

// ScanRequest describes a scan to run against a single target.
type ScanRequest struct {
	Target      string
	PortSpec    string
	ScanType    ScanType
	Concurrency int           // TCP connect scan: worker goroutines
	RatePPS     int           // SYN/UDP scan: packets per second
	Timeout     time.Duration
}

// PortResult is a single port's outcome, streamed as it becomes available.
type PortResult struct {
	Host      string
	Port      int
	Protocol  string
	State     PortState
	Service   string
	Banner    string
	LatencyMS int64
}
