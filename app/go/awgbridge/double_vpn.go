package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

type tunEndpoint struct {
	addr netip.AddrPort
}

func (e tunEndpoint) ClearSrc()           {}
func (e tunEndpoint) SrcToString() string { return "" }
func (e tunEndpoint) DstToString() string { return e.addr.String() }
func (e tunEndpoint) DstToBytes() []byte  { b, _ := e.addr.MarshalBinary(); return b }
func (e tunEndpoint) DstIP() netip.Addr   { return e.addr.Addr() }
func (e tunEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func ipChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func wrapIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) ([]byte, error) {
	if len(payload) > 65507 {
		return nil, errors.New("udp_payload_too_large")
	}
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt, nil
}

// TunBackedBind routes hop2 WireGuard UDP packets directly through hop1's ChanTun.
type TunBackedBind struct {
	hop1Tun        *ChanTun
	srcIP          [4]byte
	localPort      uint16
	chainedPackets atomic.Uint64
	mu             sync.Mutex
	closed         chan struct{}
}

func newTunBackedBind(hop1Tun *ChanTun) *TunBackedBind {
	return &TunBackedBind{
		hop1Tun:   hop1Tun,
		srcIP:     [4]byte{10, 254, 1, 2},
		localPort: 51822,
	}
}

func (b *TunBackedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	if b.closed != nil {
		close(b.closed)
	}
	done := make(chan struct{})
	b.closed = done
	if port != 0 {
		b.localPort = port
	}
	actualPort := b.localPort
	b.mu.Unlock()

	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			var pkt []byte
			select {
			case <-done:
				return 0, net.ErrClosed
			case <-b.hop1Tun.closed:
				return 0, net.ErrClosed
			case pkt = <-b.hop1Tun.outbound:
			}
			if len(pkt) < 28 || (pkt[0]>>4) != 4 || pkt[9] != 17 {
				continue
			}
			ihl := int(pkt[0]&0x0F) * 4
			totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
			if ihl < 20 || totalLen < ihl+8 || totalLen > len(pkt) {
				continue
			}
			if [4]byte{pkt[16], pkt[17], pkt[18], pkt[19]} != b.srcIP {
				continue
			}
			dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
			if dstPort != actualPort {
				continue
			}
			udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
			if udpLen < 8 || ihl+udpLen > totalLen {
				continue
			}
			srcAddr := netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
			srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
			payload := pkt[ihl+8 : ihl+udpLen]
			if len(bufs) == 0 || len(payload) > len(bufs[0]) {
				continue
			}
			copy(bufs[0], payload)
			sizes[0] = len(payload)
			eps[0] = tunEndpoint{addr: netip.AddrPortFrom(srcAddr, srcPort)}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, actualPort, nil
}

func (b *TunBackedBind) Close() error {
	b.mu.Lock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	b.mu.Unlock()
	return nil
}

func (b *TunBackedBind) SetMark(uint32) error { return nil }
func (b *TunBackedBind) BatchSize() int       { return 1 }

func (b *TunBackedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return tunEndpoint{addr: ap}, nil
}

func (b *TunBackedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	done := b.closed
	lport := b.localPort
	b.mu.Unlock()
	if done == nil {
		return net.ErrClosed
	}
	select {
	case <-done:
		return net.ErrClosed
	default:
	}
	tep, ok := ep.(tunEndpoint)
	if !ok || !tep.addr.Addr().Is4() {
		return errors.New("double_vpn_requires_ipv4_endpoint")
	}
	dstIP := tep.addr.Addr().As4()
	dstPort := tep.addr.Port()
	for _, buf := range bufs {
		if len(buf) == 0 || 28+len(buf) > b.hop1Tun.mtu {
			continue
		}
		pkt, err := wrapIPv4UDP(b.srcIP, dstIP, lport, dstPort, buf)
		if err != nil {
			continue
		}
		if err := b.hop1Tun.PushInbound(pkt); err == nil {
			b.chainedPackets.Add(1)
		}
	}
	return nil
}

type doubleVpnSession struct {
	hop1Dev  *device.Device
	hop1Tun  *ChanTun
	hop2Dev  *device.Device
	hop2Tun  *ChanTun
	hop2Bind *TunBackedBind
	outerMTU int
	innerMTU int
}

var (
	dvpnMu         sync.RWMutex
	dvpnSessions   = make(map[int64]*doubleVpnSession)
	dvpnNextHandle atomic.Int64
)

func doubleVpnCreate(outerMTU int, hop1Uapi, hop2Uapi string, protect ProtectFunc) (int64, error) {
	if protect == nil {
		return 0, errProtectDenied
	}
	if outerMTU < 576 || outerMTU > 1420 {
		outerMTU = 1280
	}
	innerMTU := outerMTU - 80
	if innerMTU < 576 {
		innerMTU = 576
	}
	hop1Tun := newChanTun("awg-hop1", outerMTU)
	hop1Dev := device.NewDevice(hop1Tun, newProtectedBind(nil, protect), device.NewLogger(device.LogLevelSilent, ""))
	hop1Dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := hop1Dev.IpcSetOperation(strings.NewReader(hop1Uapi)); err != nil {
		hop1Dev.Close()
		return 0, err
	}
	if err := hop1Dev.Up(); err != nil {
		hop1Dev.Close()
		return 0, err
	}
	hop2Tun := newChanTun("awg-hop2", innerMTU)
	hop2Bind := newTunBackedBind(hop1Tun)
	hop2Dev := device.NewDevice(hop2Tun, hop2Bind, device.NewLogger(device.LogLevelSilent, ""))
	hop2Dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := hop2Dev.IpcSetOperation(strings.NewReader(hop2Uapi)); err != nil {
		hop2Dev.Close()
		hop1Dev.Close()
		return 0, err
	}
	if err := hop2Dev.Up(); err != nil {
		hop2Dev.Close()
		hop1Dev.Close()
		return 0, err
	}
	id := dvpnNextHandle.Add(1)
	dvpnMu.Lock()
	dvpnSessions[id] = &doubleVpnSession{
		hop1Dev: hop1Dev, hop1Tun: hop1Tun, hop2Dev: hop2Dev, hop2Tun: hop2Tun,
		hop2Bind: hop2Bind, outerMTU: outerMTU, innerMTU: innerMTU,
	}
	dvpnMu.Unlock()
	return id, nil
}

func doubleVpnClose(handle int64) {
	dvpnMu.Lock()
	s := dvpnSessions[handle]
	delete(dvpnSessions, handle)
	dvpnMu.Unlock()
	if s != nil {
		s.hop2Dev.Close()
		s.hop1Dev.Close()
	}
}

func randHex32() string {
	var b [32]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return hex.EncodeToString(b[:])
}

func doubleVpnSelfTest(protect ProtectFunc) string {
	var protCount atomic.Int32
	wrapped := func(fd int) bool {
		if protect == nil || !protect(fd) {
			return false
		}
		protCount.Add(1)
		return true
	}
	k1, k2 := randHex32(), randHex32()
	u1 := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:51891\nallowed_ip=0.0.0.0/0\n", k1, randHex32())
	u2 := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=198.51.100.20:51892\nallowed_ip=0.0.0.0/0\n", k2, randHex32())
	id, err := doubleVpnCreate(1280, u1, u2, wrapped)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"ok": false, "error": err.Error()})
		return string(out)
	}
	defer doubleVpnClose(id)
	dvpnMu.RLock()
	s := dvpnSessions[id]
	dvpnMu.RUnlock()
	probe, _ := wrapIPv4UDP([4]byte{10, 255, 0, 2}, [4]byte{203, 0, 113, 9}, 40000, 443, []byte("2hop-probe"))
	_ = s.hop2Tun.PushInbound(probe)
	deadline := time.Now().Add(1500 * time.Millisecond)
	for s.hop2Bind.chainedPackets.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	chained := s.hop2Bind.chainedPackets.Load()
	ok := chained >= 1 && protCount.Load() >= 1 && s.outerMTU == 1280 && s.innerMTU == 1200 && k1 != k2
	out, _ := json.Marshal(map[string]any{
		"ok":                 ok,
		"hop1_mtu":           s.outerMTU,
		"inner_mtu":          s.innerMTU,
		"inner_mss":          s.innerMTU - 40,
		"chained_packets":    chained,
		"protected_fds":      protCount.Load(),
		"dual_keys_distinct": k1 != k2,
	})
	return string(out)
}
