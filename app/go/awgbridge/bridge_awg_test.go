package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestChanTunRoundtripAndClose(t *testing.T) {
	ct := newChanTun("awg0", 1280)
	if ct.File() != nil {
		t.Fatalf("File() = %v, want nil", ct.File())
	}
	if mtu, err := ct.MTU(); err != nil || mtu != 1280 {
		t.Fatalf("MTU() = (%d, %v), want (1280, nil)", mtu, err)
	}
	if bs := ct.BatchSize(); bs != 128 {
		t.Fatalf("BatchSize() = %d, want 128", bs)
	}
	wantIn := []byte{0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4}
	if err := ct.PushInbound(wantIn); err != nil {
		t.Fatalf("PushInbound: %v", err)
	}
	buf := make([][]byte, 1)
	buf[0] = make([]byte, 64)
	sizes := make([]int, 1)
	n, err := ct.Read(buf, sizes, 4)
	if err != nil || n != 1 || sizes[0] != len(wantIn) {
		t.Fatalf("Read = (%d, %d, %v)", n, sizes[0], err)
	}
	if !bytes.Equal(buf[0][4:4+sizes[0]], wantIn) {
		t.Fatalf("inbound mismatch")
	}
	wantOut := []byte{0x45, 0x00, 0x00, 0x18, 5, 6, 7, 8}
	wbuf := [][]byte{append([]byte{0, 0, 0, 0}, wantOut...)}
	if wn, werr := ct.Write(wbuf, 4); werr != nil || wn != 1 {
		t.Fatalf("Write = (%d, %v)", wn, werr)
	}
	gotOut, oerr := ct.PopOutbound(100)
	if oerr != nil || !bytes.Equal(gotOut, wantOut) {
		t.Fatalf("PopOutbound = (%x, %v)", gotOut, oerr)
	}
	if err := ct.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := ct.PopOutbound(10); err == nil {
		t.Fatalf("expected error after Close")
	}
}

func TestProtectedBindProtectsFdAndIgnoresMark(t *testing.T) {
	var protected []int
	pb := newProtectedBind(nil, func(fd int) bool {
		protected = append(protected, fd)
		return true
	})
	if err := pb.SetMark(0x51820); err != nil {
		t.Fatalf("SetMark must be no-op nil, got %v", err)
	}
	_, port, err := pb.Open(0)
	if err != nil || port == 0 {
		t.Fatalf("Open(0) = (port=%d, err=%v)", port, err)
	}
	defer pb.Close()
	if len(protected) == 0 {
		t.Fatalf("expected protect callback to be called on Open")
	}
	for _, fd := range protected {
		if fd < 0 {
			t.Fatalf("invalid protected fd %d", fd)
		}
	}

	failBind := newProtectedBind(nil, func(int) bool { return false })
	if _, _, err := failBind.Open(0); !errors.Is(err, errProtectDenied) {
		t.Fatalf("expected errProtectDenied when protect returns false, got %v", err)
	}
}

func TestAwgBridgeDeviceLifecycleAndUapi(t *testing.T) {
	var protectedFds int
	h := awgCreate(1280, func(fd int) bool {
		if fd >= 0 {
			protectedFds++
		}
		return true
	})
	if h <= 0 {
		t.Fatalf("awgCreate failed: %d", h)
	}
	defer awgClose(h)

	privHex := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	pubHex := hex.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	hpkHex := hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	uapi := "private_key=" + privHex + "\n" +
		"listen_port=0\n" +
		"replace_peers=true\n" +
		"jc=3\njmin=10\njmax=50\n" +
		"s1=16\ns2=20\ns3=24\ns4=28\n" +
		"h1=100-200\nh2=300-400\nh3=500-600\nh4=700-800\n" +
		"header_protection_key=" + hpkHex + "\n" +
		"random_trailers=true\ndisable_cookies=true\n" +
		"public_key=" + pubHex + "\n" +
		"endpoint=127.0.0.1:51820\n" +
		"persistent_keepalive_interval=25\n" +
		"replace_allowed_ips=true\n" +
		"allowed_ip=0.0.0.0/0\n"
	if rc := awgSetUapi(h, uapi); rc != 0 {
		t.Fatalf("awgSetUapi rc=%d", rc)
	}
	if rc := awgUp(h); rc != 0 {
		t.Fatalf("awgUp rc=%d", rc)
	}
	if protectedFds == 0 {
		t.Fatalf("expected protected UDP socket fd during awgUp")
	}
	gotUapi, grc := awgGetUapi(h)
	if grc != 0 || !bytes.Contains([]byte(gotUapi), []byte("persistent_keepalive_interval=25")) {
		t.Fatalf("awgGetUapi rc=%d uapi=%q", grc, gotUapi)
	}
	tx, rx, _, src := awgStats(h)
	if src != 0 || rx != 0 {
		t.Fatalf("awgStats = (%d, %d, rc=%d)", tx, rx, src)
	}
	if rc := awgRebind(h); rc != 0 {
		t.Fatalf("awgRebind rc=%d", rc)
	}
	pkt := []byte{0x45, 0x00, 0x00, 0x1c, 0, 1, 0, 0, 64, 17, 0, 0, 10, 255, 0, 2, 1, 1, 1, 1, 0, 53, 0, 53, 0, 8, 0, 0}
	if rc := awgWritePacket(h, pkt); rc != 0 {
		t.Fatalf("awgWritePacket rc=%d", rc)
	}
	time.Sleep(10 * time.Millisecond)
	if rc := awgDown(h); rc != 0 {
		t.Fatalf("awgDown rc=%d", rc)
	}
}
