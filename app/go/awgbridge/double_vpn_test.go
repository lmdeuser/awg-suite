package main

import (
	"encoding/json"
	"testing"
)

func TestDoubleVpnTwoHopChainedSelfTest(t *testing.T) {
	var protected int
	raw := doubleVpnSelfTest(func(fd int) bool {
		if fd < 0 {
			return false
		}
		protected++
		return true
	})
	var res struct {
		OK               bool   `json:"ok"`
		Hop1Mtu          int    `json:"hop1_mtu"`
		InnerMtu         int    `json:"inner_mtu"`
		InnerMss         int    `json:"inner_mss"`
		ChainedPackets   uint64 `json:"chained_packets"`
		ProtectedFds     int    `json:"protected_fds"`
		DualKeysDistinct bool   `json:"dual_keys_distinct"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal double vpn json: %v (%s)", err, raw)
	}
	if !res.OK || res.Hop1Mtu != 1280 || res.InnerMtu != 1200 || res.InnerMss != 1160 {
		t.Fatalf("unexpected double vpn self-test result: %+v", res)
	}
	if res.ChainedPackets < 1 || res.ProtectedFds < 1 || protected < 1 || !res.DualKeysDistinct {
		t.Fatalf("expected chained packets & protected fds >= 1, got %+v cb=%d", res, protected)
	}
}

func TestDoubleVpnCreateFailsClosedWithoutProtect(t *testing.T) {
	if _, err := doubleVpnCreate(1280, "", "", nil); err == nil {
		t.Fatal("expected doubleVpnCreate to reject nil protect callback")
	}
}
