package main

import (
	"context"
	"os"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"testing"
)

type fakeRawConn int

func (f fakeRawConn) Control(fn func(fd uintptr)) error {
	fn(uintptr(f))
	return nil
}
func (f fakeRawConn) Read(func(uintptr) bool) error  { return nil }
func (f fakeRawConn) Write(func(uintptr) bool) error { return nil }

func TestBridgeABIAndHealth(t *testing.T) {
	if got := abiVersion(); got != 1 {
		t.Fatalf("abiVersion() = %d, want 1", got)
	}
	if got := healthCheck(); got != "ok:abi=1" {
		t.Fatalf("healthCheck() = %q, want %q", got, "ok:abi=1")
	}
	if got := debug.SetMemoryLimit(-1); got != bridgeMemLimit {
		t.Fatalf("SetMemoryLimit(-1) = %d, want %d", got, bridgeMemLimit)
	}
	prevGC := debug.SetGCPercent(bridgeGCPercent)
	debug.SetGCPercent(prevGC)
	if prevGC != bridgeGCPercent {
		t.Fatalf("initial GCPercent = %d, want %d", prevGC, bridgeGCPercent)
	}
	awgbridge_free_str(nil)
}

func TestAwgCreateRejectsNilProtect(t *testing.T) {
	if id := awgCreate(1280, nil); id != 0 {
		awgClose(id)
		t.Fatalf("awgCreate(1280, nil) = %d, want 0", id)
	}
}

func TestChanTunReadRejectsBadOffsetWithoutDrainingAndDropsOversized(t *testing.T) {
	ct := newChanTun("awg0", 1280)
	defer func() { _ = ct.Close() }()
	if err := ct.PushInbound(make([]byte, 12)); err != nil {
		t.Fatalf("PushInbound 1: %v", err)
	}
	if err := ct.PushInbound([]byte{5, 6, 7, 8}); err != nil {
		t.Fatalf("PushInbound 2: %v", err)
	}
	bufs := [][]byte{make([]byte, 8), make([]byte, 8)}
	sizes := []int{0, 0}
	if _, err := ct.Read(bufs, sizes, -1); err != os.ErrInvalid {
		t.Fatalf("Read negative offset err = %v, want os.ErrInvalid", err)
	}
	if _, err := ct.Read(bufs, sizes, 8); err != os.ErrInvalid {
		t.Fatalf("Read full offset err = %v, want os.ErrInvalid", err)
	}
	if len(ct.inbound) != 2 {
		t.Fatalf("inbound drained on bad offset: len=%d, want 2", len(ct.inbound))
	}
	// Oversized 12-byte packet (> 8-byte buffer) must be dropped rather than truncated.
	n, err := ct.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatalf("Read err = %v", err)
	}
	if n != 1 || sizes[0] != 4 || bufs[0][0] != 5 {
		t.Fatalf("Read oversized drop got n=%d sizes[0]=%d b0=%d, want n=1 sizes[0]=4 b0=5", n, sizes[0], bufs[0][0])
	}
}

func TestProtectedControlContextRejectsAfterTrackerClose(t *testing.T) {
	var calls atomic.Int32
	tracker := newGatewayDialTracker()
	ctrl := tracker.protectedControlContext(func(fd int) bool {
		calls.Add(1)
		return true
	})
	var raw syscall.RawConn = fakeRawConn(42)
	if err := ctrl(context.Background(), "tcp", "127.0.0.1:22", raw); err != nil {
		t.Fatalf("ctrl before close failed: %v", err)
	}
	tracker.close()
	if err := ctrl(context.Background(), "tcp", "127.0.0.1:22", raw); err == nil {
		t.Fatal("ctrl after close succeeded, want error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("protect calls = %d, want 1 (zero after close)", got)
	}
}
