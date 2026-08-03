package scanner

import (
	"net"
	"time"

	"github.com/google/gopacket/pcap"
)

// CheckRawCapability reports whether this process can open a live pcap
// capture, which is what SYN/UDP raw scanning needs (CAP_NET_RAW, granted
// either by running as root or via `scripts/setcap.sh` on the built
// binary). It's a real probe, not a permissions-file check, so it stays
// correct across setcap, sudo, and container --cap-add invocations alike.
func CheckRawCapability() bool {
	name := loopbackInterfaceName()
	if name == "" {
		devs, err := pcap.FindAllDevs()
		if err != nil || len(devs) == 0 {
			return false
		}
		name = devs[0].Name
	}

	handle, err := pcap.OpenLive(name, 65536, false, 10*time.Millisecond)
	if err != nil {
		return false
	}
	handle.Close()
	return true
}

func loopbackInterfaceName() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback != 0 {
			return i.Name
		}
	}
	return ""
}
