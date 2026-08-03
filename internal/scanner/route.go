package scanner

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

// routeInfo describes how to reach a target at the link layer: which
// interface to send on, our source IP on that interface, and the IP whose
// MAC address we need to ARP-resolve as the Ethernet destination (the
// target itself if it's on the same L2 segment, otherwise the gateway).
type routeInfo struct {
	Iface     *net.Interface
	LocalIP   net.IP
	TargetIP  net.IP // the actual scan target's IP
	NextHopIP net.IP // who to ARP-resolve: TargetIP if directly reachable, else the gateway IP
}

// resolveRoute shells out to `ip route get` to determine the outbound
// interface, local source IP, and next hop for reaching target. This is
// Linux-specific but so is raw packet capture via this codebase already;
// reimplementing routing-table lookup in pure Go is a lot of surface area
// for something the kernel already computes correctly.
func resolveRoute(target string) (*routeInfo, error) {
	ip := net.ParseIP(target)
	if ip == nil {
		addrs, err := net.LookupHost(target)
		if err != nil || len(addrs) == 0 {
			return nil, fmt.Errorf("resolve target %q: %w", target, err)
		}
		ip = net.ParseIP(addrs[0])
	}

	out, err := exec.Command("ip", "route", "get", ip.String()).Output()
	if err != nil {
		return nil, fmt.Errorf("ip route get %s: %w", ip, err)
	}

	fields := strings.Fields(string(out))
	var ifaceName, srcIP, viaIP string
	for i, f := range fields {
		switch f {
		case "dev":
			if i+1 < len(fields) {
				ifaceName = fields[i+1]
			}
		case "src":
			if i+1 < len(fields) {
				srcIP = fields[i+1]
			}
		case "via":
			if i+1 < len(fields) {
				viaIP = fields[i+1]
			}
		}
	}

	if ifaceName == "" || srcIP == "" {
		return nil, fmt.Errorf("could not parse route to %s from: %q", ip, string(out))
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %q: %w", ifaceName, err)
	}

	nextHop := ip
	if viaIP != "" {
		nextHop = net.ParseIP(viaIP)
	}

	return &routeInfo{
		Iface:     iface,
		LocalIP:   net.ParseIP(srcIP),
		TargetIP:  ip,
		NextHopIP: nextHop,
	}, nil
}
