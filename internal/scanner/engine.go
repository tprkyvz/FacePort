package scanner

import "time"

const (
	DefaultConnectConcurrency = 500
	MaxConcurrency            = 4000
	DefaultDialTimeout        = 1500 * time.Millisecond
	DefaultBannerTimeout      = 2 * time.Second

	DefaultSYNRatePPS = 500
	MaxRatePPS        = 5000
	DefaultSYNTimeout = 2 * time.Second

	// UDP gets its own, lower default rate: the kernel rate-limits ICMP
	// port-unreachable generation (net.ipv4.icmp_ratelimit, default 1000/s
	// system-wide but often felt much sooner on small VMs), so blasting UDP
	// probes faster than replies can be generated misclassifies closed
	// ports as open|filtered.
	DefaultUDPRatePPS = 150
	MaxUDPRatePPS     = 1000
	DefaultUDPTimeout = 2 * time.Second
)

// Engine runs scans. It holds no state between scans; each Run* method is
// independently safe to call concurrently for different scans.
type Engine struct{}

func NewEngine() *Engine {
	return &Engine{}
}

// resolveConcurrency applies defaults/bounds to a user-requested concurrency.
func resolveConcurrency(requested int) int {
	if requested <= 0 {
		return DefaultConnectConcurrency
	}
	if requested > MaxConcurrency {
		return MaxConcurrency
	}
	return requested
}

// resolveTimeout applies a default dial timeout when none is given.
func resolveTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return DefaultDialTimeout
	}
	return requested
}

// resolveRate applies defaults/bounds to a user-requested send rate (pps).
func resolveRate(requested int) int {
	if requested <= 0 {
		return DefaultSYNRatePPS
	}
	if requested > MaxRatePPS {
		return MaxRatePPS
	}
	return requested
}

// resolveSYNTimeout applies a default per-probe wait window for SYN/UDP
// scans when none is given.
func resolveSYNTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return DefaultSYNTimeout
	}
	return requested
}

// resolveUDPRate applies defaults/bounds to a user-requested UDP send rate
// (pps), distinct from resolveRate because UDP needs a much lower default.
func resolveUDPRate(requested int) int {
	if requested <= 0 {
		return DefaultUDPRatePPS
	}
	if requested > MaxUDPRatePPS {
		return MaxUDPRatePPS
	}
	return requested
}

// resolveUDPTimeout applies a default per-probe wait window for UDP scans.
func resolveUDPTimeout(requested time.Duration) time.Duration {
	if requested <= 0 {
		return DefaultUDPTimeout
	}
	return requested
}
