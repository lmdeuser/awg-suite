package main

import (
	"context"
	"encoding/json"
	"testing"
)

func TestXrayTransportSelfTestAllProtocolsProtected(t *testing.T) {
	var fds int
	raw := xrayTransportSelfTest(func(fd int) bool {
		if fd < 0 {
			return false
		}
		fds++
		return true
	})
	var res struct {
		OK              bool `json:"ok"`
		VlessReality    bool `json:"vless_reality"`
		ShadowsocksAEAD bool `json:"shadowsocks_aead"`
		TrojanTLS       bool `json:"trojan_tls"`
		ProtectedFds    int  `json:"protected_fds"`
	}
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal self-test json: %v (%s)", err, raw)
	}
	if !res.OK || !res.VlessReality || !res.ShadowsocksAEAD || !res.TrojanTLS {
		t.Fatalf("expected all protocols green, got %+v", res)
	}
	if res.ProtectedFds < 4 || fds < 4 {
		t.Fatalf("expected >=4 protected sockets, got res=%d cb=%d", res.ProtectedFds, fds)
	}
}

func TestXrayDialFailsClosedWithoutProtectOrBadParams(t *testing.T) {
	const sampleUUID = "550e8400-e29b-41d4-a716-446655440000"
	spec := XraySpec{
		Protocol:       "vless",
		Host:           "127.0.0.1",
		Port:           1,
		UuidOrPassword: sampleUUID,
		Security:       "none",
	}
	if _, err := dialXrayStream(context.Background(), spec, "198.51.100.1", 443, nil, nil); err == nil {
		t.Fatal("expected error when protect callback is nil")
	}
	if _, err := dialXrayStream(context.Background(), spec, "198.51.100.1", 443, func(int) bool { return false }, nil); err == nil {
		t.Fatal("expected error when protect callback denies fd")
	}
	if _, err := ssKeySize("rc4-md5"); err == nil {
		t.Fatal("expected weak Shadowsocks cipher rc4-md5 to be rejected")
	}
	if _, err := parseUUID16("not-a-valid-uuid"); err == nil {
		t.Fatal("expected invalid UUID to be rejected")
	}
	if id, err := xrayCreate(`{"protocol":"vless","host":"198.51.100.1","port":443}`, func(int) bool { return true }); err != nil || id <= 0 {
		t.Fatalf("expected xrayCreate handle > 0, got id=%d err=%v", id, err)
	} else {
		xrayClose(id)
	}
}
