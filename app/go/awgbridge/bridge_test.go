package main

import (
	"runtime/debug"
	"testing"
)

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
