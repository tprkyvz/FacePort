package scanner

import (
	"fmt"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

var broadcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
var zeroMAC = net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

// resolveMAC finds the Ethernet MAC address to use as the destination for
// packets sent to nextHopIP out of iface. Loopback needs no resolution
// (Linux's pcap loopback framing uses an all-zero MAC on both ends).
// Otherwise it sends an ARP request over handle and waits for a matching
// reply, retrying a few times since ARP requests can be dropped.
func resolveMAC(handle *pcap.Handle, iface *net.Interface, localIP, nextHopIP net.IP) (net.HardwareAddr, error) {
	if iface.Flags&net.FlagLoopback != 0 {
		return zeroMAC, nil
	}

	eth := layers.Ethernet{
		SrcMAC:       iface.HardwareAddr,
		DstMAC:       broadcastMAC,
		EthernetType: layers.EthernetTypeARP,
	}
	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   iface.HardwareAddr,
		SourceProtAddress: localIP.To4(),
		DstHwAddress:      zeroMAC,
		DstProtAddress:    nextHopIP.To4(),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &arp); err != nil {
		return nil, fmt.Errorf("serialize ARP request: %w", err)
	}
	packetData := buf.Bytes()

	const attempts = 3
	const perAttemptTimeout = 800 * time.Millisecond

	for i := 0; i < attempts; i++ {
		if err := handle.WritePacketData(packetData); err != nil {
			return nil, fmt.Errorf("send ARP request: %w", err)
		}

		// handle's per-read timeout was set at pcap.OpenLive time, so each
		// ReadPacketData call below blocks for at most that long before
		// returning a timeout error, letting us re-check the deadline.
		deadline := time.Now().Add(perAttemptTimeout)
		for time.Now().Before(deadline) {
			data, _, err := handle.ReadPacketData()
			if err != nil {
				continue // timeout on this read slice; keep polling until deadline
			}
			pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
			arpLayer := pkt.Layer(layers.LayerTypeARP)
			if arpLayer == nil {
				continue
			}
			reply, _ := arpLayer.(*layers.ARP)
			if reply.Operation == layers.ARPReply && net.IP(reply.SourceProtAddress).Equal(nextHopIP) {
				return net.HardwareAddr(reply.SourceHwAddress), nil
			}
		}
	}

	return nil, fmt.Errorf("ARP resolution for %s timed out after %d attempts", nextHopIP, attempts)
}
