package main

import (
	"bytes"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const sshMaxOutputBytes = 2 * 1024 * 1024

var errUnpinnedHostKey = errors.New("untrusted_host_key")

type sshExecSpec struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	Password      string `json:"password,omitempty"`
	PrivateKey    string `json:"private_key,omitempty"`
	Passphrase    string `json:"passphrase,omitempty"`
	PinnedHostKey string `json:"pinned_host_key,omitempty"`
	Command       string `json:"command"`
	Stdin         string `json:"stdin,omitempty"`
	TimeoutMs     int    `json:"timeout_ms,omitempty"`
}

type sshExecResult struct {
	OK                bool   `json:"ok"`
	ExitCode          int    `json:"exit_code"`
	Stdout            string `json:"stdout"`
	Stderr            string `json:"stderr"`
	HostKeySHA256     string `json:"host_key_sha256,omitempty"`
	HostKeyChanged    bool   `json:"host_key_changed,omitempty"`
	NeedsTrustConfirm bool   `json:"needs_trust_confirm"`
	Error             string `json:"error,omitempty"`
}

type sshBoundedBuffer struct {
	limit int
	buf   bytes.Buffer
}

func (b *sshBoundedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func sshFail(err error) (sshExecResult, error) {
	return sshExecResult{ExitCode: -1, Error: err.Error()}, err
}

func sshExec(spec sshExecSpec, protect ProtectFunc) (sshExecResult, error) {
	if protect == nil {
		return sshFail(errProtectDenied)
	}
	host, user, port, timeoutMs := strings.TrimSpace(spec.Host), strings.TrimSpace(spec.User), spec.Port, spec.TimeoutMs
	if port == 0 {
		port = 22
	}
	if timeoutMs == 0 {
		timeoutMs = 15000
	}
	if host == "" || user == "" || spec.Command == "" || port < 1 || port > 65535 || timeoutMs < 0 || timeoutMs > 600000 {
		return sshFail(errors.New("invalid ssh spec"))
	}
	var auths []ssh.AuthMethod
	if spec.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(spec.PrivateKey))
		if spec.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(spec.PrivateKey), []byte(spec.Passphrase))
		}
		if err != nil {
			return sshFail(err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if spec.Password != "" {
		auths = append(auths, ssh.Password(spec.Password))
	}
	if len(auths) == 0 {
		return sshFail(errors.New("missing ssh authentication"))
	}
	var observedFP atomic.Value
	var hostKeyChanged atomic.Bool
	var needsTrustConfirm atomic.Bool
	pinned := strings.TrimSpace(spec.PinnedHostKey)
	timeout := time.Duration(timeoutMs) * time.Millisecond
	dialTimeout := timeout
	if dialTimeout > 15*time.Second {
		dialTimeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	dialer.Control = func(_, _ string, raw syscall.RawConn) error {
		protected := false
		if err := raw.Control(func(fd uintptr) { protected = protect(int(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errProtectDenied
		}
		return nil
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		return sshFail(err)
	}
	timer := time.AfterFunc(timeout, func() { _ = conn.Close() })
	defer timer.Stop()
	cfg := &ssh.ClientConfig{User: user, Auth: auths, Timeout: dialTimeout, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		observedFP.Store(fp)
		if pinned == "" {
			needsTrustConfirm.Store(true)
			return errUnpinnedHostKey
		}
		if fp != pinned {
			hostKeyChanged.Store(true)
			return errors.New("ssh host key mismatch")
		}
		return nil
	}}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	fp, _ := observedFP.Load().(string)
	if err != nil {
		_ = conn.Close()
		if needsTrustConfirm.Load() || errors.Is(err, errUnpinnedHostKey) {
			return sshExecResult{
				ExitCode:          -1,
				HostKeySHA256:     fp,
				NeedsTrustConfirm: true,
				Error:             "untrusted_host_key",
			}, errUnpinnedHostKey
		}
		return sshExecResult{ExitCode: -1, HostKeySHA256: fp, HostKeyChanged: hostKeyChanged.Load(), Error: err.Error()}, err
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return sshExecResult{ExitCode: -1, HostKeySHA256: fp, Error: err.Error()}, err
	}
	defer session.Close()
	stdoutBuf, stderrBuf := sshBoundedBuffer{limit: sshMaxOutputBytes}, sshBoundedBuffer{limit: sshMaxOutputBytes}
	session.Stdout, session.Stderr = &stdoutBuf, &stderrBuf
	if spec.Stdin != "" {
		session.Stdin = strings.NewReader(spec.Stdin)
	}
	err = session.Run(spec.Command)
	res := sshExecResult{Stdout: stdoutBuf.buf.String(), Stderr: stderrBuf.buf.String(), HostKeySHA256: fp}
	var exitErr *ssh.ExitError
	if err == nil || errors.As(err, &exitErr) {
		res.OK = true
		if exitErr != nil {
			res.ExitCode = exitErr.ExitStatus()
		}
		return res, nil
	}
	res.ExitCode, res.Error = -1, err.Error()
	return res, err
}
