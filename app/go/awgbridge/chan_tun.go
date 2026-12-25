package main

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

const chanTunBatchSize = 128
const chanTunQueueCap = 256

var errChanTunQueueFull = errors.New("chantun queue full")

type ChanTun struct {
	name      string
	mtu       int
	inbound   chan []byte
	outbound  chan []byte
	events    chan tun.Event
	closed    chan struct{}
	closeOnce sync.Once
}

func newChanTun(name string, mtu int) *ChanTun {
	if mtu <= 0 {
		mtu = 1280
	}
	return &ChanTun{
		name:     name,
		mtu:      mtu,
		inbound:  make(chan []byte, chanTunQueueCap),
		outbound: make(chan []byte, chanTunQueueCap),
		events:   make(chan tun.Event, 16),
		closed:   make(chan struct{}),
	}
}

func (t *ChanTun) File() *os.File { return nil }
func (t *ChanTun) Name() (string, error) { return t.name, nil }
func (t *ChanTun) MTU() (int, error) { return t.mtu, nil }
func (t *ChanTun) BatchSize() int { return chanTunBatchSize }
func (t *ChanTun) Events() <-chan tun.Event { return t.events }

func (t *ChanTun) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *ChanTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) < len(bufs) || offset < 0 {
		return 0, os.ErrInvalid
	}
	for _, b := range bufs {
		if offset >= len(b) {
			return 0, os.ErrInvalid
		}
	}
	copyPkt := func(idx int, pkt []byte) int {
		avail := len(bufs[idx]) - offset
		if len(pkt) > avail {
			sizes[idx] = 0
			return 0
		}
		copy(bufs[idx][offset:offset+len(pkt)], pkt)
		sizes[idx] = len(pkt)
		return 1
	}

	count := 0
	for count == 0 {
		select {
		case <-t.closed:
			return 0, net.ErrClosed
		case first := <-t.inbound:
			count = copyPkt(0, first)
		}
	}
	for count < len(bufs) {
		select {
		case <-t.closed:
			return count, nil
		case pkt := <-t.inbound:
			count += copyPkt(count, pkt)
		default:
			return count, nil
		}
	}
	return count, nil
}

func (t *ChanTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, net.ErrClosed
	default:
	}
	written := 0
	for _, b := range bufs {
		if offset < 0 || offset >= len(b) {
			continue
		}
		cp := make([]byte, len(b)-offset)
		copy(cp, b[offset:])
		select {
		case <-t.closed:
			return written, net.ErrClosed
		case t.outbound <- cp:
			written++
		default:
			// Drop oldest outbound packet to avoid stalling decryption workers.
			select {
			case <-t.outbound:
			default:
			}
			select {
			case t.outbound <- cp:
				written++
			default:
			}
		}
	}
	return written, nil
}

func (t *ChanTun) PushInbound(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-t.closed:
		return net.ErrClosed
	case t.inbound <- cp:
		return nil
	default:
		return errChanTunQueueFull
	}
}

func (t *ChanTun) PopOutbound(timeoutMs int) ([]byte, error) {
	select {
	case <-t.closed:
		return nil, net.ErrClosed
	case pkt := <-t.outbound:
		return pkt, nil
	default:
	}
	if timeoutMs <= 0 {
		return nil, nil
	}
	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-t.closed:
		return nil, net.ErrClosed
	case pkt := <-t.outbound:
		return pkt, nil
	case <-timer.C:
		return nil, nil
	}
}
