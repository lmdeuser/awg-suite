package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/curve25519"
)

func makeLoopbackTLSConfig() (*tls.Config, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xray-loopback.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"xray-loopback.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srvCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	return srvCfg, pool, nil
}

func runVlessRealityLoopback(protect ProtectFunc) bool {
	var srvPriv [32]byte
	if _, err := io.ReadFull(rand.Reader, srvPriv[:]); err != nil {
		return false
	}
	srvPub, err := curve25519.X25519(srvPriv[:], curve25519.Basepoint)
	if err != nil {
		return false
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	wantUUID := "550e8400-e29b-41d4-a716-446655440000"
	wantU16, _ := parseUUID16(wantUUID)
	wantSid := "a1b2c3d4"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var ver [1]byte
		var cliPub [32]byte
		var sidLen [1]byte
		if _, err := io.ReadFull(c, ver[:]); err != nil || ver[0] != 0x01 {
			return
		}
		if _, err := io.ReadFull(c, cliPub[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(c, sidLen[:]); err != nil || sidLen[0] > 8 {
			return
		}
		sid := make([]byte, sidLen[0])
		if _, err := io.ReadFull(c, sid); err != nil {
			return
		}
		var tag [32]byte
		if _, err := io.ReadFull(c, tag[:]); err != nil {
			return
		}
		shared, err := curve25519.X25519(srvPriv[:], cliPub[:])
		if err != nil {
			return
		}
		defer clear(shared)
		authKey, c2sKey, s2cKey, err := deriveRealityKeys(shared, cliPub[:], sid)
		defer clear(authKey[:])
		defer clear(c2sKey[:])
		defer clear(s2cKey[:])
		if err != nil {
			return
		}
		mac := hmac.New(sha256.New, authKey[:])
		mac.Write(cliPub[:])
		mac.Write(sid)
		if !hmac.Equal(tag[:], mac.Sum(nil)) || hex.EncodeToString(sid) != wantSid {
			return
		}
		ackMac := hmac.New(sha256.New, authKey[:])
		ackMac.Write([]byte("REALITY-ACK"))
		ackMac.Write(cliPub[:])
		_, _ = c.Write(ackMac.Sum(nil))
		enc, err := newRealityAEADConn(c, s2cKey[:], c2sKey[:])
		if err != nil {
			return
		}
		hdr := make([]byte, 1+16+1+1+2+1+4)
		if _, err := io.ReadFull(enc, hdr); err != nil || hdr[0] != 0x00 || !bytes.Equal(hdr[1:17], wantU16[:]) {
			return
		}
		_, _ = enc.Write([]byte{0x00, 0x00})
		buf := make([]byte, 16)
		if n, err := enc.Read(buf); err == nil && n > 0 {
			_, _ = enc.Write(buf[:n])
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	spec := XraySpec{
		Protocol: "vless", Host: "127.0.0.1", Port: tcpAddr.Port,
		UuidOrPassword: wantUUID, Security: "reality", SNI: "example.com",
		PublicKey: base64.RawURLEncoding.EncodeToString(srvPub), ShortID: wantSid,
	}
	conn, err := dialXrayStream(context.Background(), spec, "198.51.100.1", 443, protect, nil)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("vless-reality-ok")
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return bytes.Equal(msg, got)
}

func runShadowsocksLoopback(protect ProtectFunc, method string) bool {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	pass := "ss-aead-selftest-key"
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		sc, err := newShadowsocksAEADConn(raw, method, pass)
		if err != nil {
			return
		}
		addr := make([]byte, 1+4+2)
		if _, err := io.ReadFull(sc, addr); err != nil {
			return
		}
		buf := make([]byte, 32)
		if n, err := sc.Read(buf); err == nil && n > 0 {
			_, _ = sc.Write(buf[:n])
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	spec := XraySpec{
		Protocol: "shadowsocks", Host: "127.0.0.1", Port: tcpAddr.Port,
		Cipher: method, UuidOrPassword: pass,
	}
	conn, err := dialXrayStream(context.Background(), spec, "198.51.100.2", 443, protect, nil)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("ss-aead-ok")
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return bytes.Equal(msg, got)
}

func runTrojanLoopback(protect ProtectFunc) bool {
	srvCfg, pool, err := makeLoopbackTLSConfig()
	if err != nil {
		return false
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		return false
	}
	defer ln.Close()
	pass := "trojan-selftest-pass"
	wantHash := trojanPasswordHashHex(pass)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		hdr := make([]byte, 56+2+1+1+4+2+2)
		if _, err := io.ReadFull(c, hdr); err != nil || string(hdr[:56]) != wantHash {
			return
		}
		buf := make([]byte, 32)
		if n, err := c.Read(buf); err == nil && n > 0 {
			_, _ = c.Write(buf[:n])
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	spec := XraySpec{
		Protocol: "trojan", Host: "127.0.0.1", Port: tcpAddr.Port,
		UuidOrPassword: pass, Security: "tls", SNI: "xray-loopback.test",
	}
	conn, err := dialXrayStream(context.Background(), spec, "198.51.100.3", 443, protect, pool)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("trojan-tls-ok")
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return bytes.Equal(msg, got)
}

func xrayTransportSelfTest(protect ProtectFunc) string {
	var protCount atomic.Int32
	wrapped := func(fd int) bool {
		if protect == nil || !protect(fd) {
			return false
		}
		protCount.Add(1)
		return true
	}
	vlessOK := runVlessRealityLoopback(wrapped)
	ssOK := runShadowsocksLoopback(wrapped, "chacha20-ietf-poly1305") && runShadowsocksLoopback(wrapped, "aes-256-gcm")
	trojanOK := runTrojanLoopback(wrapped)
	ok := vlessOK && ssOK && trojanOK && protCount.Load() >= 4
	out, _ := json.Marshal(map[string]any{
		"ok":               ok,
		"vless_reality":    vlessOK,
		"shadowsocks_aead": ssOK,
		"trojan_tls":       trojanOK,
		"protected_fds":    protCount.Load(),
	})
	return string(out)
}
