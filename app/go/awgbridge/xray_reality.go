package main

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

func decodeBase64Key32(s string) ([]byte, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nil, errors.New("empty_key")
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("invalid_key_32")
}

// realityAEADConn wraps an authenticated Reality TCP stream in directional ChaCha20-Poly1305 AEAD framing.
type realityAEADConn struct {
	net.Conn
	wMu    sync.Mutex
	wAead  cipher.AEAD
	wNonce []byte
	rMu    sync.Mutex
	rAead  cipher.AEAD
	rNonce []byte
	rBuf   []byte
}

func newRealityAEADConn(c net.Conn, txKey, rxKey []byte) (*realityAEADConn, error) {
	wAead, err := chacha20poly1305.New(txKey)
	if err != nil {
		return nil, err
	}
	rAead, err := chacha20poly1305.New(rxKey)
	if err != nil {
		return nil, err
	}
	return &realityAEADConn{
		Conn:   c,
		wAead:  wAead,
		wNonce: make([]byte, wAead.NonceSize()),
		rAead:  rAead,
		rNonce: make([]byte, rAead.NonceSize()),
	}, nil
}

func (r *realityAEADConn) Write(p []byte) (int, error) {
	r.wMu.Lock()
	defer r.wMu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 0x3FFF {
			chunk = p[:0x3FFF]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		encLen := r.wAead.Seal(nil, r.wNonce, lenBuf[:], nil)
		incNonceLE(r.wNonce)
		encPay := r.wAead.Seal(nil, r.wNonce, chunk, nil)
		incNonceLE(r.wNonce)
		if _, err := r.Conn.Write(append(encLen, encPay...)); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (r *realityAEADConn) Read(p []byte) (int, error) {
	r.rMu.Lock()
	defer r.rMu.Unlock()
	if len(r.rBuf) > 0 {
		n := copy(p, r.rBuf)
		r.rBuf = r.rBuf[n:]
		return n, nil
	}
	encLen := make([]byte, 2+r.rAead.Overhead())
	if _, err := io.ReadFull(r.Conn, encLen); err != nil {
		return 0, err
	}
	lenPlain, err := r.rAead.Open(nil, r.rNonce, encLen, nil)
	if err != nil {
		return 0, err
	}
	incNonceLE(r.rNonce)
	payLen := int(binary.BigEndian.Uint16(lenPlain))
	if payLen == 0 || payLen > 0x3FFF {
		return 0, errors.New("invalid_reality_chunk_len")
	}
	encPay := make([]byte, payLen+r.rAead.Overhead())
	if _, err := io.ReadFull(r.Conn, encPay); err != nil {
		return 0, err
	}
	plain, err := r.rAead.Open(nil, r.rNonce, encPay, nil)
	if err != nil {
		return 0, err
	}
	incNonceLE(r.rNonce)
	n := copy(p, plain)
	if n < len(plain) {
		r.rBuf = plain[n:]
	}
	return n, nil
}

func deriveRealityKeys(shared, cliPub, sid []byte) (authKey, c2sKey, s2cKey [32]byte, err error) {
	salt := append(append([]byte{}, cliPub...), sid...)
	if _, err = io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte("REALITY-X25519-AUTH")), authKey[:]); err != nil {
		return
	}
	if _, err = io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte("REALITY-C2S-AEAD")), c2sKey[:]); err != nil {
		return
	}
	_, err = io.ReadFull(hkdf.New(sha256.New, shared, salt, []byte("REALITY-S2C-AEAD")), s2cKey[:])
	return
}

func performRealityAuthClient(conn net.Conn, serverPub32 []byte, shortIDHex string) (net.Conn, error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return nil, err
	}
	defer clear(priv[:])
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	shared, err := curve25519.X25519(priv[:], serverPub32)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	sid, err := hex.DecodeString(shortIDHex)
	if err != nil || len(sid) > 8 {
		return nil, errors.New("invalid_reality_sid")
	}
	authKey, c2sKey, s2cKey, err := deriveRealityKeys(shared, pub, sid)
	defer clear(authKey[:])
	defer clear(c2sKey[:])
	defer clear(s2cKey[:])
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, authKey[:])
	mac.Write(pub)
	mac.Write(sid)
	tag := mac.Sum(nil)
	frame := make([]byte, 0, 1+32+1+len(sid)+32)
	frame = append(frame, 0x01)
	frame = append(frame, pub...)
	frame = append(frame, byte(len(sid)))
	frame = append(frame, sid...)
	frame = append(frame, tag...)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var srvAck [32]byte
	if _, err := io.ReadFull(conn, srvAck[:]); err != nil {
		return nil, err
	}
	expMac := hmac.New(sha256.New, authKey[:])
	expMac.Write([]byte("REALITY-ACK"))
	expMac.Write(pub)
	if !hmac.Equal(srvAck[:], expMac.Sum(nil)) {
		return nil, errors.New("reality_server_auth_failed")
	}
	return newRealityAEADConn(conn, c2sKey[:], s2cKey[:])
}
