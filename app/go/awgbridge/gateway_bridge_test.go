package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/libagw/gateway"
)

func gatewayTestPublicKey(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func gatewayErrorCode(t *testing.T, err error) gateway.ErrorCode {
	t.Helper()
	var gwErr *gateway.Error
	if !errors.As(err, &gwErr) {
		t.Fatalf("want gateway.Error, got %v", err)
	}
	return gwErr.Code
}

func TestGatewayFactoryProtectsRealSocket(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-Client-Request-ID") == "" {
			t.Error("missing request ID")
		}
		_, _ = w.Write([]byte("<html>blocked</html>"))
	}))
	defer srv.Close()

	var protected atomic.Int32
	box, err := newGatewayClient(gateway.Config{
		GatewayEndpoint: srv.URL,
		PublicKeyPEM:    gatewayTestPublicKey(t),
	}, func(fd int) bool {
		if fd < 0 {
			t.Errorf("invalid fd %d", fd)
			return false
		}
		protected.Add(1)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer box.close()

	_, err = box.post(context.Background(), "v1/services", []byte(`{}`), gateway.PostOptions{})
	if code := gatewayErrorCode(t, err); code != gateway.DecryptError {
		t.Fatalf("code=%d, want %d", code, gateway.DecryptError)
	}
	if hits.Load() != 1 || protected.Load() == 0 {
		t.Fatalf("hits=%d protected=%d, want 1 and >0", hits.Load(), protected.Load())
	}
}

func waitGatewaySignal(t *testing.T, ch <-chan struct{}, name string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for %s", name)
	}
}

func TestGatewayCloseWaitsForLateDialProtection(t *testing.T) {
	started := make(chan struct{})
	callbackDone := make(chan struct{})
	var protected atomic.Int32
	box, err := newGatewayClientWithDial(gateway.Config{
		GatewayEndpoint: "http://127.0.0.1:9",
		PublicKeyPEM:    gatewayTestPublicKey(t),
	}, func(fd int) bool {
		protected.Add(1)
		return true
	}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		if protected.Load() != 0 {
			t.Error("duplicate dial callback")
		}
		protected.Add(1)
		close(callbackDone)
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	postDone := make(chan struct{})
	go func() {
		_, _ = box.post(ctx, "v1/services", []byte(`{}`), gateway.PostOptions{})
		close(postDone)
	}()
	waitGatewaySignal(t, started, "dial start")
	cancel()
	waitGatewaySignal(t, postDone, "post cancellation while dial remains active")
	if protected.Load() != 0 {
		t.Fatal("dial callback ran before the controlled late point")
	}
	closeDone := make(chan struct{})
	go func() { box.close(); close(closeDone) }()
	waitGatewaySignal(t, callbackDone, "late protect callback")
	waitGatewaySignal(t, closeDone, "close after late callback")
	if protected.Load() != 1 {
		t.Fatalf("protected=%d, want exactly one late callback", protected.Load())
	}
	_, err = box.transport.DialContext(context.Background(), "tcp", "127.0.0.1:9")
	if !errors.Is(err, errGatewayClosed) {
		t.Fatalf("dial after close error=%v, want errGatewayClosed", err)
	}
	if protected.Load() != 1 {
		t.Fatal("dial after close reached protect callback")
	}
}

func TestGatewayFactoryRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, gatewayMaxPayloadBytes+1))
	}))
	defer srv.Close()
	box, err := newGatewayClient(gateway.Config{
		GatewayEndpoint: srv.URL,
		PublicKeyPEM:    gatewayTestPublicKey(t),
	}, func(int) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer box.close()
	_, err = box.post(context.Background(), "v1/services", []byte(`{}`), gateway.PostOptions{})
	if code := gatewayErrorCode(t, err); code != gateway.NetworkError {
		t.Fatalf("code=%d, want oversized response network error %d", code, gateway.NetworkError)
	}
}

func TestGatewayFactoryFailsClosedWithoutSocketProtection(t *testing.T) {
	pub := gatewayTestPublicKey(t)
	if _, err := newGatewayClient(gateway.Config{GatewayEndpoint: "http://127.0.0.1:9", PublicKeyPEM: pub}, nil); err == nil {
		t.Fatal("nil protect callback must be rejected")
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	box, err := newGatewayClient(gateway.Config{GatewayEndpoint: srv.URL, PublicKeyPEM: pub}, func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	defer box.close()
	_, err = box.post(context.Background(), "v1/services", []byte(`{}`), gateway.PostOptions{})
	if code := gatewayErrorCode(t, err); code != gateway.NetworkError {
		t.Fatalf("code=%d, want %d", code, gateway.NetworkError)
	}
	if hits.Load() != 0 {
		t.Fatalf("request reached server despite protect=false: %d", hits.Load())
	}
}
