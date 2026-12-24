package main

import (
	"errors"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type ProtectFunc func(fd int) bool

var errProtectDenied = errors.New("socket protect denied")

type ProtectedBind struct {
	inner   conn.Bind
	protect ProtectFunc
}

func newProtectedBind(inner conn.Bind, protect ProtectFunc) *ProtectedBind {
	if inner == nil {
		inner = conn.NewDefaultBind()
	}
	return &ProtectedBind{inner: inner, protect: protect}
}

func (b *ProtectedBind) protectSocketFds() error {
	if b.protect == nil {
		return errProtectDenied
	}
	peeker, ok := b.inner.(conn.PeekLookAtSocketFd)
	if !ok {
		return errProtectDenied
	}
	protectedAny := false
	if fd4, err := peeker.PeekLookAtSocketFd4(); err == nil && fd4 >= 0 {
		if !b.protect(fd4) {
			return errProtectDenied
		}
		protectedAny = true
	}
	if fd6, err := peeker.PeekLookAtSocketFd6(); err == nil && fd6 >= 0 {
		if !b.protect(fd6) {
			return errProtectDenied
		}
		protectedAny = true
	}
	if !protectedAny {
		return errProtectDenied
	}
	return nil
}

func (b *ProtectedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if err := b.protectSocketFds(); err != nil {
		_ = b.inner.Close()
		return nil, 0, err
	}
	return fns, actualPort, nil
}

func (b *ProtectedBind) Close() error { return b.inner.Close() }

// SetMark is a no-op on non-root Android where SO_MARK fails with EPERM.
func (b *ProtectedBind) SetMark(uint32) error { return nil }

func (b *ProtectedBind) Send(bufs [][]byte, ep conn.Endpoint) error { return b.inner.Send(bufs, ep) }
func (b *ProtectedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return b.inner.ParseEndpoint(s)
}
func (b *ProtectedBind) BatchSize() int { return b.inner.BatchSize() }

func (b *ProtectedBind) PeekLookAtSocketFd4() (int, error) {
	if peeker, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return peeker.PeekLookAtSocketFd4()
	}
	return -1, errProtectDenied
}

func (b *ProtectedBind) PeekLookAtSocketFd6() (int, error) {
	if peeker, ok := b.inner.(conn.PeekLookAtSocketFd); ok {
		return peeker.PeekLookAtSocketFd6()
	}
	return -1, errProtectDenied
}
