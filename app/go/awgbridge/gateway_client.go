package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/amnezia-vpn/libagw/gateway"
)

var (
	errGatewayClosed       = errors.New("gateway client closed")
	errGatewayResponseSize = errors.New("gateway response exceeds 4 MiB")
)

type gatewayBoundedDoer struct{ client *http.Client }

func (d *gatewayBoundedDoer) Do(req *http.Request) (*http.Response, error) {
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.ContentLength > gatewayMaxPayloadBytes {
		_ = resp.Body.Close()
		return nil, errGatewayResponseSize
	}
	resp.Body = &gatewayBoundedBody{
		body: resp.Body, reader: io.LimitReader(resp.Body, gatewayMaxPayloadBytes+1), remaining: gatewayMaxPayloadBytes,
	}
	return resp, nil
}

type gatewayBoundedBody struct {
	body      io.ReadCloser
	reader    io.Reader
	remaining int
}

func (b *gatewayBoundedBody) Read(out []byte) (int, error) {
	n, err := b.reader.Read(out)
	if n > b.remaining {
		return n, errGatewayResponseSize
	}
	b.remaining -= n
	return n, err
}

func (b *gatewayBoundedBody) Close() error { return b.body.Close() }

type gatewayDialTracker struct {
	mu      sync.Mutex
	closed  bool
	next    uint64
	cancels map[uint64]context.CancelFunc
	wg      sync.WaitGroup
}

func newGatewayDialTracker() *gatewayDialTracker {
	return &gatewayDialTracker{cancels: make(map[uint64]context.CancelFunc)}
}

func (t *gatewayDialTracker) begin(parent context.Context) (context.Context, uint64, context.CancelFunc, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, 0, nil, errGatewayClosed
	}
	ctx, cancel := context.WithCancel(parent)
	t.next++
	id := t.next
	t.cancels[id] = cancel
	t.wg.Add(1)
	return ctx, id, cancel, nil
}

func (t *gatewayDialTracker) end(id uint64, cancel context.CancelFunc) {
	t.mu.Lock()
	delete(t.cancels, id)
	t.mu.Unlock()
	cancel()
	t.wg.Done()
}

func (t *gatewayDialTracker) close() {
	t.mu.Lock()
	t.closed = true
	cancels := make([]context.CancelFunc, 0, len(t.cancels))
	for _, cancel := range t.cancels {
		cancels = append(cancels, cancel)
	}
	t.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	t.wg.Wait()
}

type gatewayClient struct {
	client    *gateway.Client
	transport *http.Transport
	dials     *gatewayDialTracker
	next      atomic.Uint64
	mu        sync.Mutex
	closed    bool
	cancels   map[uint64]context.CancelFunc
	closeOnce sync.Once
	closeDone chan struct{}
}

func (t *gatewayDialTracker) protectedControlContext(protect ProtectFunc) func(context.Context, string, string, syscall.RawConn) error {
	return func(ctx context.Context, _, _ string, raw syscall.RawConn) error {
		ctlCtx, id, cancel, err := t.begin(ctx)
		if err != nil {
			return err
		}
		defer t.end(id, cancel)
		if err := ctlCtx.Err(); err != nil {
			return err
		}
		protected := false
		if err := raw.Control(func(fd uintptr) { protected = protect(int(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errProtectDenied
		}
		return nil
	}
}

func newGatewayClient(cfg gateway.Config, protect ProtectFunc) (*gatewayClient, error) {
	return newGatewayClientWithDial(cfg, protect, nil)
}

func newGatewayClientWithDial(cfg gateway.Config, protect ProtectFunc, inject func(context.Context, string, string) (net.Conn, error)) (*gatewayClient, error) {
	if protect == nil {
		return nil, errProtectDenied
	}
	tracker := newGatewayDialTracker()
	dial := inject
	if dial == nil {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		dialer.ControlContext = tracker.protectedControlContext(protect)
		dial = dialer.DialContext
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialCtx, id, cancel, err := tracker.begin(ctx)
		if err != nil {
			return nil, err
		}
		defer tracker.end(id, cancel)
		return dial(dialCtx, network, address)
	}
	cfg.HTTPClient = &gatewayBoundedDoer{client: &http.Client{Transport: transport}}
	return &gatewayClient{
		client: gateway.New(cfg), transport: transport, dials: tracker,
		cancels: make(map[uint64]context.CancelFunc), closeDone: make(chan struct{}),
	}, nil
}

func (b *gatewayClient) post(ctx context.Context, endpoint string, payload []byte, opts gateway.PostOptions) (gateway.Response, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return gateway.Response{}, errGatewayClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	id := b.next.Add(1)
	b.cancels[id] = cancel
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.cancels, id)
		b.mu.Unlock()
		cancel()
	}()
	return b.client.Post(ctx, endpoint, payload, opts)
}

func (b *gatewayClient) close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		cancels := make([]context.CancelFunc, 0, len(b.cancels))
		for _, cancel := range b.cancels {
			cancels = append(cancels, cancel)
		}
		b.mu.Unlock()
		for _, cancel := range cancels {
			cancel()
		}
		b.dials.close()
		b.transport.CloseIdleConnections()
		close(b.closeDone)
	})
	<-b.closeDone
}
