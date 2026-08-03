package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

const (
	udpSnapLen     = 65536
	udpReadTimeout = 100 * time.Millisecond
)

// udpTriggerPayloads sends a minimal, protocol-correct probe for a few
// well-known services that stay silent on an empty datagram, so a genuine
// application-layer reply (not just an ICMP unreachable) can mark them
// open. Ports with no entry get an empty UDP payload, same as nmap's
// fallback when it has no payload registered for a port.
var udpTriggerPayloads = map[int][]byte{
	53:  dnsRootNSQuery,
	123: ntpClientRequest,
}

// dnsRootNSQuery is a minimal, valid DNS query for the root NS record.
// Real resolvers reply to it (unlike an empty datagram, which most either
// drop or answer with FORMERR depending on implementation).
var dnsRootNSQuery = []byte{
	0xaa, 0xaa, // transaction ID
	0x01, 0x00, // flags: standard query, recursion desired
	0x00, 0x01, // QDCOUNT=1
	0x00, 0x00, // ANCOUNT
	0x00, 0x00, // NSCOUNT
	0x00, 0x00, // ARCOUNT
	0x00,       // QNAME: root (empty label)
	0x00, 0x02, // QTYPE: NS
	0x00, 0x01, // QCLASS: IN
}

// ntpClientRequest is the standard 48-byte NTPv3 client request (LI=0,
// VN=3, Mode=3, rest zeroed) that any NTP server replies to.
var ntpClientRequest = func() []byte {
	b := make([]byte, 48)
	b[0] = 0x1b
	return b
}()

// udpSession holds everything needed to send UDP probes and correlate
// replies (either a UDP response or an ICMP port-unreachable) back to the
// probed port, mirroring synSession's structure for the TCP SYN scan.
type udpSession struct {
	handle   *pcap.Handle
	srcMAC   net.HardwareAddr
	dstMAC   net.HardwareAddr
	localIP  net.IP
	targetIP net.IP
	srcPort  uint16

	sendMu sync.Mutex
}

// RunUDPScan runs a UDP scan against req.Target, streaming a PortResult per
// probed port on results. Like RunSYNScan, it requires raw packet
// capture/injection privileges (see CheckRawCapability).
//
// Classification follows nmap's UDP semantics: an ICMP port-unreachable
// means closed; any reply datagram means open; silence after retrying
// means open|filtered — UDP has no handshake to signal "nobody's home", so
// an open port that doesn't feel like responding to our probe is
// indistinguishable from a filtered one.
func (e *Engine) RunUDPScan(ctx context.Context, req ScanRequest, results chan<- PortResult) error {
	ports, err := ParsePortSpec(req.PortSpec)
	if err != nil {
		return fmt.Errorf("parse port spec: %w", err)
	}

	route, err := resolveRoute(req.Target)
	if err != nil {
		return fmt.Errorf("resolve route to %s: %w", req.Target, err)
	}

	handle, err := pcap.OpenLive(route.Iface.Name, udpSnapLen, false, udpReadTimeout)
	if err != nil {
		return fmt.Errorf("open capture on %s (raw capture privileges required — see scripts/setcap.sh): %w", route.Iface.Name, err)
	}
	defer handle.Close()

	dstMAC, err := resolveMAC(handle, route.Iface, route.LocalIP, route.NextHopIP)
	if err != nil {
		return fmt.Errorf("resolve MAC for %s: %w", route.NextHopIP, err)
	}

	srcMAC := route.Iface.HardwareAddr
	if route.Iface.Flags&net.FlagLoopback != 0 || len(srcMAC) != 6 {
		srcMAC = zeroMAC
	}

	sess := &udpSession{
		handle:   handle,
		srcMAC:   srcMAC,
		dstMAC:   dstMAC,
		localIP:  route.LocalIP,
		targetIP: route.TargetIP,
		srcPort:  uint16(40000 + rand.Intn(20000)),
	}

	filter := fmt.Sprintf(
		"(udp and src host %s and dst host %s and dst port %d) or (icmp and src host %s and dst host %s)",
		sess.targetIP, sess.localIP, sess.srcPort, sess.targetIP, sess.localIP)
	if err := handle.SetBPFFilter(filter); err != nil {
		return fmt.Errorf("set BPF filter: %w", err)
	}

	timeout := resolveUDPTimeout(req.Timeout)
	rate := resolveUDPRate(req.RatePPS)

	stateMu := sync.Mutex{}
	state := make(map[int]PortState, len(ports))

	captureDone := make(chan struct{})
	stopCapture := make(chan struct{})
	go sess.capture(stopCapture, captureDone, &stateMu, state)
	defer func() {
		close(stopCapture)
		<-captureDone
	}()

	send := func(portList []int) error {
		interval := time.Second / time.Duration(rate)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for _, port := range portList {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
			if err := sess.sendUDP(port); err != nil {
				return fmt.Errorf("send UDP probe to port %d: %w", port, err)
			}
		}
		return nil
	}

	if err := send(ports); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(timeout):
	}

	missing := missingPorts(ports, &stateMu, state)
	if len(missing) > 0 {
		if err := send(missing); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(timeout):
		}
	}

	stateMu.Lock()
	for _, port := range ports {
		st, ok := state[port]
		if !ok {
			st = StateOpenOrFiltered
		}
		results <- PortResult{
			Host:     req.Target,
			Port:     port,
			Protocol: "udp",
			State:    st,
		}
	}
	stateMu.Unlock()

	return nil
}

// capture reads replies until stopCh is closed: a UDP datagram back from
// the probed port means open, an ICMP port-unreachable whose embedded
// original datagram targets a probed port means closed. Ports with
// neither are left unset and finalized as open|filtered by the caller.
func (s *udpSession) capture(stopCh <-chan struct{}, done chan<- struct{}, mu *sync.Mutex, state map[int]PortState) {
	defer close(done)
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		data, _, err := s.handle.ReadPacketData()
		if err != nil {
			continue // read timeout (udpReadTimeout) or transient error; loop and re-check stopCh
		}

		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)

		if udpLayer := pkt.Layer(layers.LayerTypeUDP); udpLayer != nil {
			udp, ok := udpLayer.(*layers.UDP)
			if !ok {
				continue
			}
			port := int(udp.SrcPort)
			mu.Lock()
			if _, already := state[port]; !already {
				state[port] = StateOpen
			}
			mu.Unlock()
			continue
		}

		if icmpLayer := pkt.Layer(layers.LayerTypeICMPv4); icmpLayer != nil {
			icmp, ok := icmpLayer.(*layers.ICMPv4)
			if !ok {
				continue
			}
			// Type 3 = destination unreachable, code 3 = port unreachable.
			if icmp.TypeCode.Type() != 3 || icmp.TypeCode.Code() != 3 {
				continue
			}
			port, ok := embeddedUDPDstPort(icmp.LayerPayload())
			if !ok {
				continue
			}
			mu.Lock()
			if _, already := state[port]; !already {
				state[port] = StateClosed
			}
			mu.Unlock()
		}
	}
}

// embeddedUDPDstPort extracts the destination port of the original UDP
// datagram embedded in an ICMP port-unreachable payload, which is the
// original IP header (variable length per its IHL) immediately followed by
// the first 8 bytes of the original UDP header. That destination port is
// the port we probed, letting us mark it closed.
func embeddedUDPDstPort(payload []byte) (int, bool) {
	if len(payload) < 20 {
		return 0, false
	}
	ihl := int(payload[0]&0x0f) * 4
	if ihl < 20 || len(payload) < ihl+4 {
		return 0, false
	}
	const protoUDP = 17
	if payload[9] != protoUDP {
		return 0, false
	}
	dstPort := binary.BigEndian.Uint16(payload[ihl+2 : ihl+4])
	return int(dstPort), true
}

func (s *udpSession) sendUDP(port int) error {
	eth := layers.Ethernet{
		SrcMAC:       s.srcMAC,
		DstMAC:       s.dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Id:       uint16(rand.Intn(65536)),
		Protocol: layers.IPProtocolUDP,
		SrcIP:    s.localIP,
		DstIP:    s.targetIP,
	}
	udp := layers.UDP{
		SrcPort: layers.UDPPort(s.srcPort),
		DstPort: layers.UDPPort(port),
	}
	udp.SetNetworkLayerForChecksum(&ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	payload := gopacket.Payload(udpTriggerPayloads[port])
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &udp, payload); err != nil {
		return err
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.handle.WritePacketData(buf.Bytes())
}
