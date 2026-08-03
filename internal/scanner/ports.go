package scanner

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// top100 is a curated list of commonly-seen ports in CTFs and general
// service enumeration, roughly analogous to nmap's --top-ports subset.
var top100 = []int{
	7, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 88, 100, 106, 109, 110,
	111, 113, 119, 135, 139, 143, 144, 179, 199, 254, 255, 264, 280, 311, 389,
	427, 443, 444, 445, 465, 497, 513, 514, 515, 543, 544, 548, 554, 587, 593,
	625, 631, 636, 646, 787, 808, 873, 902, 990, 993, 995, 1025, 1026, 1027,
	1028, 1029, 1080, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
	2121, 2717, 3000, 3128, 3306, 3389, 3986, 4444, 4899, 5000, 5009, 5051,
	5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379,
	6646, 7000, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9000, 9090,
	9100, 9999, 10000, 27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
}

// ParsePortSpec parses a port specification into a sorted, de-duplicated
// slice of ports. Supported forms: single ports ("22"), comma lists
// ("22,80,443"), ranges ("1-1000"), any mix of the above ("22,80,1000-2000"),
// and the named presets "top100" / "all" (1-65535).
func ParsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("port spec is empty")
	}

	switch strings.ToLower(spec) {
	case "top100":
		return TopPorts(100), nil
	case "all":
		return portRange(1, 65535)
	}

	seen := make(map[int]struct{})
	var out []int

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			lo, err := parsePort(bounds[0])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			hi, err := parsePort(bounds[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", part, err)
			}
			if lo > hi {
				return nil, fmt.Errorf("invalid port range %q: start > end", part)
			}
			for p := lo; p <= hi; p++ {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					out = append(out, p)
				}
			}
			continue
		}

		p, err := parsePort(part)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", part, err)
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports found in spec %q", spec)
	}

	sort.Ints(out)
	return out, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("not a number")
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("out of range 1-65535")
	}
	return p, nil
}

func portRange(lo, hi int) ([]int, error) {
	out := make([]int, 0, hi-lo+1)
	for p := lo; p <= hi; p++ {
		out = append(out, p)
	}
	return out, nil
}

// TopPorts returns up to n ports from the curated top-ports list, sorted.
func TopPorts(n int) []int {
	if n <= 0 || n > len(top100) {
		n = len(top100)
	}
	out := make([]int, n)
	copy(out, top100[:n])
	sort.Ints(out)
	return out
}
