package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

func startTestSSHServer(t *testing.T) (host string, port int, hostFP, edPEM, rsaPEM string, authCalls, execCalls *atomic.Int32) {
	t.Helper()
	authCalls = &atomic.Int32{}
	execCalls = &atomic.Int32{}
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edPub, _ := ssh.NewPublicKey(edPriv.Public())
	edDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPub, _ := ssh.NewPublicKey(&rsaPriv.PublicKey)
	edFP, rsaFP := ssh.FingerprintSHA256(edPub), ssh.FingerprintSHA256(rsaPub)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			authCalls.Add(1)
			if c.User() == "root" && string(pass) == "tpw-1" {
				return nil, nil
			}
			return nil, io.EOF
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			authCalls.Add(1)
			if fp := ssh.FingerprintSHA256(key); c.User() == "root" && (fp == edFP || fp == rsaFP) {
				return nil, nil
			}
			return nil, io.EOF
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	host, port = tcpAddr.IP.String(), tcpAddr.Port
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				if sc, chans, reqs, err := ssh.NewServerConn(conn, cfg); err == nil {
					defer sc.Close()
					go ssh.DiscardRequests(reqs)
					for newCh := range chans {
						if ch, chReqs, err := newCh.Accept(); err == nil {
							for req := range chReqs {
								if req.Type != "exec" || len(req.Payload) < 4 {
									_ = req.Reply(false, nil)
									continue
								}
								_ = req.Reply(true, nil)
								execCalls.Add(1)
								var code uint32
								switch string(req.Payload[4 : 4+int(binary.BigEndian.Uint32(req.Payload[:4]))]) {
								case "echo-ok":
									_, _ = io.WriteString(ch, "hello-stdout\n")
									_, _ = io.WriteString(ch.Stderr(), "hello-stderr\n")
								case "exit-7":
									_, _ = io.WriteString(ch.Stderr(), "boom\n")
									code = 7
								case "cat-stdin":
									in, _ := io.ReadAll(io.LimitReader(ch, 64*1024))
									_, _ = io.WriteString(ch, "stdin:"+string(in))
								case "flood":
									chunk := strings.Repeat("A", sshMaxOutputBytes+4096)
									_, _ = io.WriteString(ch, chunk)
									_, _ = io.WriteString(ch.Stderr(), chunk)
								}
								var st [4]byte
								binary.BigEndian.PutUint32(st[:], code)
								_, _ = ch.SendRequest("exit-status", false, st[:])
								_ = ch.Close()
								break
							}
						}
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	return host, port, ssh.FingerprintSHA256(hostSigner.PublicKey()),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPriv)})),
		authCalls, execCalls
}

func TestSSHProtectAuthPinningAndExec(t *testing.T) {
	host, port, hostFP, edPEM, rsaPEM, authCalls, execCalls := startTestSSHServer(t)
	okProtect := func(fd int) bool { return fd >= 0 }
	mkSpec := func(cmd string) sshExecSpec {
		return sshExecSpec{Host: host, Port: port, User: "root", Password: "tpw-1", PinnedHostKey: hostFP, Command: cmd}
	}
	base := mkSpec("echo-ok")
	if res, err := sshExec(base, nil); err == nil || res.OK {
		t.Fatalf("nil protect must fail: %+v %v", res, err)
	}
	var calls atomic.Int32
	if res, err := sshExec(base, func(int) bool { calls.Add(1); return false }); err == nil || res.OK || calls.Load() == 0 {
		t.Fatalf("denied protect must fail: %+v %v calls=%d", res, err, calls.Load())
	}
	unpinned := base
	unpinned.PinnedHostKey = ""
	calls.Store(0)
	authCalls.Store(0)
	execCalls.Store(0)
	if res, err := sshExec(unpinned, func(fd int) bool { calls.Add(1); return fd >= 0 }); err == nil || res.OK || !res.NeedsTrustConfirm || res.HostKeyChanged || res.HostKeySHA256 != hostFP || !strings.HasPrefix(res.HostKeySHA256, "SHA256:") || res.Error != "untrusted_host_key" || calls.Load() < 1 || authCalls.Load() != 0 || execCalls.Load() != 0 {
		t.Fatalf("unpinned TOFU must reject pre-auth: %+v err=%v calls=%d auth=%d exec=%d", res, err, calls.Load(), authCalls.Load(), execCalls.Load())
	}
	calls.Store(0)
	res, err := sshExec(base, func(fd int) bool { calls.Add(1); return fd >= 0 })
	if err != nil || !res.OK || res.NeedsTrustConfirm || res.HostKeyChanged || calls.Load() < 1 || res.Stdout != "hello-stdout\n" || res.Stderr != "hello-stderr\n" || res.HostKeySHA256 != hostFP || !strings.HasPrefix(res.HostKeySHA256, "SHA256:") {
		t.Fatalf("password/pinned failed: %+v err=%v calls=%d", res, err, calls.Load())
	}
	for _, pemKey := range []string{edPEM, rsaPEM} {
		s := sshExecSpec{Host: host, Port: port, User: "root", PrivateKey: pemKey, PinnedHostKey: hostFP, Command: "echo-ok"}
		if r, e := sshExec(s, okProtect); e != nil || !r.OK || r.NeedsTrustConfirm || r.HostKeyChanged || r.Stdout != "hello-stdout\n" {
			t.Fatalf("key/pin exec failed: %+v err=%v", r, e)
		}
	}
	badPw, badPin, stdinSpec := base, base, mkSpec("cat-stdin")
	badPw.Password, badPin.PinnedHostKey, stdinSpec.Stdin = "bad", "SHA256:AAAA", "wg-cfg"
	if r, e := sshExec(badPw, okProtect); e == nil || r.OK || r.NeedsTrustConfirm {
		t.Fatalf("bad password must fail: %+v %v", r, e)
	}
	authCalls.Store(0)
	execCalls.Store(0)
	if r, e := sshExec(badPin, okProtect); e == nil || r.OK || r.NeedsTrustConfirm || !r.HostKeyChanged || r.HostKeySHA256 != hostFP || authCalls.Load() != 0 || execCalls.Load() != 0 {
		t.Fatalf("pin mismatch must reject pre-auth with host_key_changed: %+v %v auth=%d exec=%d", r, e, authCalls.Load(), execCalls.Load())
	}
	if r, e := sshExec(mkSpec("exit-7"), okProtect); e != nil || !r.OK || r.ExitCode != 7 || r.Stderr != "boom\n" {
		t.Fatalf("non-zero exit failed: %+v %v", r, e)
	}
	if r, e := sshExec(stdinSpec, okProtect); e != nil || !r.OK || r.Stdout != "stdin:wg-cfg" {
		t.Fatalf("stdin failed: %+v %v", r, e)
	}
	if r, e := sshExec(mkSpec("flood"), okProtect); e != nil || !r.OK || len(r.Stdout) != sshMaxOutputBytes || len(r.Stderr) != sshMaxOutputBytes {
		t.Fatalf("bound failed: len=(%d,%d) err=%v", len(r.Stdout), len(r.Stderr), e)
	}
}

func TestSSHExecJSONCABIHelper(t *testing.T) {
	host, port, hostFP, _, _, authCalls, execCalls := startTestSSHServer(t)
	okProtect := func(fd int) bool { return fd >= 0 }
	decodeSingleLine := func(raw string) sshExecResult {
		t.Helper()
		if strings.ContainsAny(raw, "\r\n") {
			t.Fatalf("expected single-line JSON, got %q", raw)
		}
		var out sshExecResult
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("invalid JSON %q: %v", raw, err)
		}
		return out
	}
	for _, bad := range []string{"", "{}", "not-json", `{"host":"127.0.0.1","unknown":1}`, strings.Repeat("a", sshMaxSpecBytes+1)} {
		res := decodeSingleLine(sshExecJSON(bad, okProtect))
		if res.OK || res.ExitCode != -1 || res.Error == "" {
			t.Fatalf("malformed spec must fail: %+v", res)
		}
	}
	unpinnedBytes, _ := json.Marshal(sshExecSpec{Host: host, Port: port, User: "root", Password: "tpw-1", Command: "echo-ok"})
	rawUnpinned := sshExecJSON(string(unpinnedBytes), okProtect)
	unpinnedRes := decodeSingleLine(rawUnpinned)
	if unpinnedRes.OK || unpinnedRes.ExitCode != -1 || !unpinnedRes.NeedsTrustConfirm || unpinnedRes.HostKeySHA256 != hostFP || unpinnedRes.Error != "untrusted_host_key" || !strings.Contains(rawUnpinned, `"needs_trust_confirm":true`) || authCalls.Load() != 0 || execCalls.Load() != 0 {
		t.Fatalf("sshExecJSON unpinned must reject pre-auth: raw=%s res=%+v auth=%d exec=%d", rawUnpinned, unpinnedRes, authCalls.Load(), execCalls.Load())
	}
	specBytes, _ := json.Marshal(sshExecSpec{Host: host, Port: port, User: "root", Password: "tpw-1", PinnedHostKey: hostFP, Command: "echo-ok"})
	if res := decodeSingleLine(sshExecJSON(string(specBytes), nil)); res.OK || res.ExitCode != -1 {
		t.Fatalf("nil protect must fail: %+v", res)
	}
	okRes := decodeSingleLine(sshExecJSON(string(specBytes), okProtect))
	if !okRes.OK || okRes.ExitCode != 0 || okRes.NeedsTrustConfirm || okRes.Stdout != "hello-stdout\n" || okRes.HostKeySHA256 != hostFP {
		t.Fatalf("sshExecJSON failed: %+v", okRes)
	}
}
