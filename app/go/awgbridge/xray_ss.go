package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func evpBytesToKey(password string, keyLen int) []byte {
	var out, prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func ssNewAEAD(method string, key []byte) (cipher.AEAD, error) {
	switch strings.ToLower(method) {
	case "aes-128-gcm", "aes-256-gcm":
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case "chacha20-ietf-poly1305":
		return chacha20poly1305.New(key)
	default:
		return nil, errors.New("unsupported_ss_method")
	}
}

func ssKeySize(method string) (int, error) {
	switch strings.ToLower(method) {
	case "aes-128-gcm":
		return 16, nil
	case "aes-256-gcm", "chacha20-ietf-poly1305":
		return 32, nil
	default:
		return 0, errors.New("unsupported_ss_method")
	}
}

func incNonceLE(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

type ssAEADConn struct {
	net.Conn
	method    string
	keyMu     sync.Mutex
	masterKey []byte
	keyLen    int
	wMu       sync.Mutex
	wAead     cipher.AEAD
	wNonce    []byte
	rMu       sync.Mutex
	rAead     cipher.AEAD
	rNonce    []byte
	rBuf      []byte
}

func newShadowsocksAEADConn(c net.Conn, method, password string) (*ssAEADConn, error) {
	klen, err := ssKeySize(method)
	if err != nil {
		return nil, err
	}
	return &ssAEADConn{
		Conn:      c,
		method:    strings.ToLower(method),
		masterKey: evpBytesToKey(password, klen),
		keyLen:    klen,
	}, nil
}

func (s *ssAEADConn) Close() error {
	s.keyMu.Lock()
	clear(s.masterKey)
	s.keyMu.Unlock()
	return s.Conn.Close()
}

func (s *ssAEADConn) deriveSubkey(salt []byte) ([]byte, error) {
	s.keyMu.Lock()
	mk := append([]byte(nil), s.masterKey...)
	s.keyMu.Unlock()
	defer clear(mk)
	sub := make([]byte, s.keyLen)
	if _, err := io.ReadFull(hkdf.New(sha1.New, mk, salt, []byte("ss-subkey")), sub); err != nil {
		clear(sub)
		return nil, err
	}
	return sub, nil
}

func (s *ssAEADConn) initWriterLocked() error {
	if s.wAead != nil {
		return nil
	}
	salt := make([]byte, s.keyLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	sub, err := s.deriveSubkey(salt)
	if err != nil {
		return err
	}
	defer clear(sub)
	aead, err := ssNewAEAD(s.method, sub)
	if err != nil {
		return err
	}
	if _, err := s.Conn.Write(salt); err != nil {
		return err
	}
	s.wAead = aead
	s.wNonce = make([]byte, aead.NonceSize())
	return nil
}

func (s *ssAEADConn) Write(p []byte) (int, error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if err := s.initWriterLocked(); err != nil {
		return 0, err
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 0x3FFF {
			chunk = p[:0x3FFF]
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(chunk)))
		encLen := s.wAead.Seal(nil, s.wNonce, lenBuf[:], nil)
		incNonceLE(s.wNonce)
		encPay := s.wAead.Seal(nil, s.wNonce, chunk, nil)
		incNonceLE(s.wNonce)
		if _, err := s.Conn.Write(append(encLen, encPay...)); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *ssAEADConn) Read(p []byte) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()
	if len(s.rBuf) > 0 {
		n := copy(p, s.rBuf)
		s.rBuf = s.rBuf[n:]
		return n, nil
	}
	if s.rAead == nil {
		salt := make([]byte, s.keyLen)
		if _, err := io.ReadFull(s.Conn, salt); err != nil {
			return 0, err
		}
		sub, err := s.deriveSubkey(salt)
		if err != nil {
			return 0, err
		}
		defer clear(sub)
		aead, err := ssNewAEAD(s.method, sub)
		if err != nil {
			return 0, err
		}
		s.rAead = aead
		s.rNonce = make([]byte, aead.NonceSize())
	}
	encLen := make([]byte, 2+s.rAead.Overhead())
	if _, err := io.ReadFull(s.Conn, encLen); err != nil {
		return 0, err
	}
	lenPlain, err := s.rAead.Open(nil, s.rNonce, encLen, nil)
	if err != nil {
		return 0, err
	}
	incNonceLE(s.rNonce)
	payLen := int(binary.BigEndian.Uint16(lenPlain))
	if payLen == 0 || payLen > 0x3FFF {
		return 0, errors.New("invalid_ss_chunk_len")
	}
	encPay := make([]byte, payLen+s.rAead.Overhead())
	if _, err := io.ReadFull(s.Conn, encPay); err != nil {
		return 0, err
	}
	plain, err := s.rAead.Open(nil, s.rNonce, encPay, nil)
	if err != nil {
		return 0, err
	}
	incNonceLE(s.rNonce)
	n := copy(p, plain)
	if n < len(plain) {
		s.rBuf = plain[n:]
	}
	return n, nil
}
