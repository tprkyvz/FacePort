package server

type createScanRequest struct {
	Target      string `json:"target"`
	ScanType    string `json:"scan_type"`
	PortSpec    string `json:"port_spec"`
	Concurrency int    `json:"concurrency,omitempty"`
	RatePPS     int    `json:"rate_pps,omitempty"`
	TimeoutMS   int    `json:"timeout_ms,omitempty"`
}

type createScanResponse struct {
	ScanID int64 `json:"scan_id"`
}

type healthzResponse struct {
	SYN bool `json:"syn"`
	UDP bool `json:"udp"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// wsMessage is the frame type pushed over /ws/scans/{id} as a scan runs.
type wsMessage struct {
	Type      string `json:"type"` // "port_result" | "scan_complete" | "scan_error"
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	State     string `json:"state,omitempty"`
	Service   string `json:"service,omitempty"`
	Banner    string `json:"banner,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Message   string `json:"message,omitempty"`
}
