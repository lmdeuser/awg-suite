package main

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type XraySpec struct {
	Protocol       string `json:"protocol"`
	Label          string `json:"label"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	UuidOrPassword string `json:"uuid_or_password"`
	Cipher         string `json:"cipher"`
	Security       string `json:"security"`
	SNI            string `json:"sni"`
	Fingerprint    string `json:"fingerprint"`
	PublicKey      string `json:"public_key"`
	ShortID        string `json:"short_id"`
	Flow           string `json:"flow"`
	Network        string `json:"network"`
	Path           string `json:"path"`
	ALPN           string `json:"alpn"`
}

func dialProtectedTCP(ctx context.Context, addr string, protect ProtectFunc) (net.Conn, error) {
	if protect == nil {
		return nil, errProtectDenied
	}
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, _ string, rawConn syscall.RawConn) error {
			var protErr error
			ctrlErr := rawConn.Control(func(fd uintptr) {
				if !protect(int(fd)) {
					protErr = errProtectDenied
				}
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return protErr
		},
	}
	return d.DialContext(ctx, "tcp", addr)
}

func parseUUID16(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, errors.New("invalid_uuid_len")
	}
	raw, err := hex.DecodeString(clean)
	if err != nil || len(raw) != 16 {
		return out, errors.New("invalid_uuid_hex")
	}
	copy(out[:], raw)
	return out, nil
}

func encodeTargetAddr(host string, port uint16, vlessStyle bool) ([]byte, error) {
	var buf []byte
	if vlessStyle {
		buf = append(buf, byte(port>>8), byte(port))
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 1)
			buf = append(buf, ip4...)
		} else {
			if vlessStyle {
				buf = append(buf, 3)
			} else {
				buf = append(buf, 4)
			}
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid_target_host")
		}
		if vlessStyle {
			buf = append(buf, 2, byte(len(host)))
		} else {
			buf = append(buf, 3, byte(len(host)))
		}
		buf = append(buf, host...)
	}
	if !vlessStyle {
		buf = append(buf, byte(port>>8), byte(port))
	}
	return buf, nil
}

func writeVlessRequest(w io.Writer, uuid16 [16]byte, dstHost string, dstPort uint16) error {
	addr, err := encodeTargetAddr(dstHost, dstPort, true)
	if err != nil {
		return err
	}
	hdr := make([]byte, 0, 19+len(addr))
	hdr = append(hdr, 0x00)
	hdr = append(hdr, uuid16[:]...)
	hdr = append(hdr, 0x00, 0x01)
	hdr = append(hdr, addr...)
	_, err = w.Write(hdr)
	return err
}

func readVlessResponse(r io.Reader) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x00 {
		return errors.New("invalid_vless_resp_version")
	}
	if hdr[1] > 0 {
		skip := make([]byte, hdr[1])
		if _, err := io.ReadFull(r, skip); err != nil {
			return err
		}
	}
	return nil
}

func trojanPasswordHashHex(password string) string {
	sum := sha512.Sum512_224([]byte(password))
	return hex.EncodeToString(sum[:])
}

func writeTrojanRequest(w io.Writer, password, dstHost string, dstPort uint16) error {
	addr, err := encodeTargetAddr(dstHost, dstPort, false)
	if err != nil {
		return err
	}
	hash := trojanPasswordHashHex(password)
	hdr := make([]byte, 0, len(hash)+5+len(addr))
	hdr = append(hdr, hash...)
	hdr = append(hdr, '\r', '\n', 0x01)
	hdr = append(hdr, addr...)
	hdr = append(hdr, '\r', '\n')
	_, err = w.Write(hdr)
	return err
}

func dialXrayStream(ctx context.Context, spec XraySpec, dstHost string, dstPort uint16, protect ProtectFunc, extraRootPool *x509.CertPool) (net.Conn, error) {
	if spec.Host == "" || spec.Port < 1 || spec.Port > 65535 {
		return nil, errors.New("invalid_xray_endpoint")
	}
	addr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	rawConn, err := dialProtectedTCP(ctx, addr, protect)
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = rawConn.Close()
		}
	}()
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	conn := rawConn
	switch strings.ToLower(spec.Protocol) {
	case "vless":
		uuid16, err := parseUUID16(spec.UuidOrPassword)
		if err != nil {
			return nil, err
		}
		switch strings.ToLower(spec.Security) {
		case "tls":
			sni := spec.SNI
			if sni == "" {
				sni = spec.Host
			}
			tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13, RootCAs: extraRootPool})
			if err := tc.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			conn = tc
		case "reality":
			pbk, err := decodeBase64Key32(spec.PublicKey)
			if err != nil {
				return nil, err
			}
			encConn, err := performRealityAuthClient(conn, pbk, spec.ShortID)
			if err != nil {
				return nil, err
			}
			conn = encConn
		case "", "none":
		default:
			return nil, errors.New("unsupported_vless_security")
		}
		if err := writeVlessRequest(conn, uuid16, dstHost, dstPort); err != nil {
			return nil, err
		}
		if err := readVlessResponse(conn); err != nil {
			return nil, err
		}
	case "trojan":
		if spec.UuidOrPassword == "" {
			return nil, errors.New("empty_trojan_password")
		}
		sni := spec.SNI
		if sni == "" {
			sni = spec.Host
		}
		tc := tls.Client(conn, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS13, RootCAs: extraRootPool})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tc
		if err := writeTrojanRequest(conn, spec.UuidOrPassword, dstHost, dstPort); err != nil {
			return nil, err
		}
	case "shadowsocks":
		sc, err := newShadowsocksAEADConn(conn, spec.Cipher, spec.UuidOrPassword)
		if err != nil {
			return nil, err
		}
		addrHdr, err := encodeTargetAddr(dstHost, dstPort, false)
		if err != nil {
			return nil, err
		}
		if _, err := sc.Write(addrHdr); err != nil {
			return nil, err
		}
		conn = sc
	default:
		return nil, errors.New("unsupported_xray_protocol")
	}
	_ = conn.SetDeadline(time.Time{})
	cleanup = false
	return conn, nil
}
