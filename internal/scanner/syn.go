package scanner

import (
	"context"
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
	synSnapLen     = 65536
	synReadTimeout = 100 * time.Millisecond
)

// synSession holds everything needed to send and correlate SYN probes
// against a single target: the pcap handle, resolved link-layer addresses,
// and the fixed source port used to identify replies as ours.
type synSession struct {
	handle   *pcap.Handle
	iface    *net.Interface
	srcMAC   net.HardwareAddr
	dstMAC   net.HardwareAddr
	localIP  net.IP
	targetIP net.IP
	srcPort  uint16
	baseSeq  uint32

	sendMu sync.Mutex
}

// RunSYNScan runs a TCP SYN ("stealth") scan against req.Target, streaming
// a PortResult per probed port on results. It requires the process to have
// raw packet capture/injection privileges — see CheckRawCapability, which
// callers should check first to give a clear error instead of a confusing
// pcap failure surfacing here.
func (e *Engine) RunSYNScan(ctx context.Context, req ScanRequest, results chan<- PortResult) error {
	ports, err := ParsePortSpec(req.PortSpec)
	if err != nil {
		return fmt.Errorf("parse port spec: %w", err)
	}

	route, err := resolveRoute(req.Target)
	if err != nil {
		return fmt.Errorf("resolve route to %s: %w", req.Target, err)
	}

	handle, err := pcap.OpenLive(route.Iface.Name, synSnapLen, false, synReadTimeout)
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

	sess := &synSession{
		handle:   handle,
		iface:    route.Iface,
		srcMAC:   srcMAC,
		dstMAC:   dstMAC,
		localIP:  route.LocalIP,
		targetIP: route.TargetIP,
		srcPort:  uint16(40000 + rand.Intn(20000)),
		baseSeq:  rand.Uint32(),
	}

	filter := fmt.Sprintf("tcp and src host %s and dst host %s and dst port %d",
		sess.targetIP, sess.localIP, sess.srcPort)
	if err := handle.SetBPFFilter(filter); err != nil {
		return fmt.Errorf("set BPF filter: %w", err)
	}

	timeout := resolveSYNTimeout(req.Timeout)
	rate := resolveRate(req.RatePPS)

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
			if err := sess.sendSYN(port); err != nil {
				return fmt.Errorf("send SYN to port %d: %w", port, err)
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
			st = StateFiltered
		}
		results <- PortResult{
			Host:     req.Target,
			Port:     port,
			Protocol: "tcp",
			State:    st,
		}
	}
	stateMu.Unlock()

	return nil
}

func missingPorts(ports []int, mu *sync.Mutex, state map[int]PortState) []int {
	mu.Lock()
	defer mu.Unlock()
	var out []int
	for _, p := range ports {
		if _, ok := state[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}

// capture reads replies until stopCh is closed, classifying each as open
// (SYN-ACK, followed by an RST to avoid completing the handshake) or
// closed (RST). Ports with no reply are left unset and finalized as
// filtered by the caller.
func (s *synSession) capture(stopCh <-chan struct{}, done chan<- struct{}, mu *sync.Mutex, state map[int]PortState) {
	defer close(done)
	for {
		select {
		case <-stopCh:
			return
		default:
		}

		data, _, err := s.handle.ReadPacketData()
		if err != nil {
			continue // read timeout (synReadTimeout) or transient error; loop and re-check stopCh
		}

		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		tcpLayer := pkt.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
			continue
		}
		tcp, ok := tcpLayer.(*layers.TCP)
		if !ok {
			continue
		}

		port := int(tcp.SrcPort)

		switch {
		case tcp.SYN && tcp.ACK:
			mu.Lock()
			_, already := state[port]
			if !already {
				state[port] = StateOpen
			}
			mu.Unlock()
			if !already {
				_ = s.sendRST(port, tcp.Ack, tcp.Seq+1)
			}
		case tcp.RST:
			mu.Lock()
			if _, already := state[port]; !already {
				state[port] = StateClosed
			}
			mu.Unlock()
		}
	}
}

func (s *synSession) sendSYN(port int) error {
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
		Protocol: layers.IPProtocolTCP,
		SrcIP:    s.localIP,
		DstIP:    s.targetIP,
	}
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(s.srcPort),
		DstPort: layers.TCPPort(port),
		Seq:     s.baseSeq,
		SYN:     true,
		Window:  65535,
	}
	tcp.SetNetworkLayerForChecksum(&ip)

	return s.writePacket(&eth, &ip, &tcp)
}

// sendRST resets a connection we found open, before the OS's own TCP
// stack would (it doesn't know about this handshake since we never went
// through net.Dial) — matches nmap's stealth-scan behavior of not
// completing the 3-way handshake.
func (s *synSession) sendRST(port int, seq, ack uint32) error {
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
		Protocol: layers.IPProtocolTCP,
		SrcIP:    s.localIP,
		DstIP:    s.targetIP,
	}
	tcp := layers.TCP{
		SrcPort: layers.TCPPort(s.srcPort),
		DstPort: layers.TCPPort(port),
		Seq:     seq,
		Ack:     ack,
		RST:     true,
		ACK:     true,
	}
	tcp.SetNetworkLayerForChecksum(&ip)

	return s.writePacket(&eth, &ip, &tcp)
}

func (s *synSession) writePacket(eth *layers.Ethernet, ip *layers.IPv4, tcp *layers.TCP) error {
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		return err
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	return s.handle.WritePacketData(buf.Bytes())
}
