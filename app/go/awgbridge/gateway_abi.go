package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/libagw/gateway"
)

const (
	gatewayMaxConfigBytes  = 64 * 1024
	gatewayMaxPayloadBytes = 4 * 1024 * 1024
	gatewayInvalidArgument = 2
	gatewayCancelled       = 1
)

type gatewayABIConfig struct {
	GatewayEndpoint          string   `json:"gateway_endpoint"`
	PublicKeyPEM             string   `json:"public_key_pem"`
	S3PrimaryEndpoints       []string `json:"s3_primary_endpoints"`
	S3FallbackEndpoints      []string `json:"s3_fallback_endpoints"`
	IsDevEnvironment         bool     `json:"is_dev_environment"`
	RequestTimeoutMsecs      int      `json:"request_timeout_msecs"`
	ProxyRequestTimeoutMsecs int      `json:"proxy_request_timeout_msecs"`
	ProxyStorageTimeoutMsecs int      `json:"proxy_storage_timeout_msecs"`
	ProxyHealthTimeoutMsecs  int      `json:"proxy_health_timeout_msecs"`
}

type gatewayABIOptions struct {
	ServiceType     string `json:"service_type"`
	UserCountryCode string `json:"user_country_code"`
}

type gatewayABIResult struct {
	Code  int    `json:"code"`
	Body  string `json:"body,omitempty"`
	Trace string `json:"trace,omitempty"`
}

func decodeGatewayJSON(raw string, out any, limit int) error {
	if raw == "" || len(raw) > limit {
		return errors.New("invalid JSON size")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON input")
	}
	return nil
}

func validGatewayEndpoint(raw string, _ bool) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http"
}

func gatewayCreate(raw string, protect ProtectFunc) (int64, error) {
	var cfg gatewayABIConfig
	if err := decodeGatewayJSON(raw, &cfg, gatewayMaxConfigBytes); err != nil {
		return 0, err
	}
	if cfg.PublicKeyPEM == "" || len(cfg.PublicKeyPEM) > 16384 ||
		len(cfg.S3PrimaryEndpoints)+len(cfg.S3FallbackEndpoints) > 32 ||
		!validGatewayEndpoint(cfg.GatewayEndpoint, cfg.IsDevEnvironment) {
		return 0, errors.New("invalid gateway config")
	}
	for _, endpoint := range append(append([]string{}, cfg.S3PrimaryEndpoints...), cfg.S3FallbackEndpoints...) {
		if !validGatewayEndpoint(endpoint, cfg.IsDevEnvironment) {
			return 0, errors.New("invalid storage endpoint")
		}
	}
	for _, timeout := range []int{cfg.RequestTimeoutMsecs, cfg.ProxyRequestTimeoutMsecs, cfg.ProxyStorageTimeoutMsecs, cfg.ProxyHealthTimeoutMsecs} {
		if timeout < 0 || timeout > 120000 {
			return 0, errors.New("invalid gateway timeout")
		}
	}
	box, err := newGatewayClient(gateway.Config{
		GatewayEndpoint:     cfg.GatewayEndpoint,
		PublicKeyPEM:        []byte(cfg.PublicKeyPEM),
		S3PrimaryEndpoints:  cfg.S3PrimaryEndpoints,
		S3FallbackEndpoints: cfg.S3FallbackEndpoints,
		IsDevEnvironment:    cfg.IsDevEnvironment,
		RequestTimeout:      time.Duration(cfg.RequestTimeoutMsecs) * time.Millisecond,
		ProxyRequestTimeout: time.Duration(cfg.ProxyRequestTimeoutMsecs) * time.Millisecond,
		ProxyStorageTimeout: time.Duration(cfg.ProxyStorageTimeoutMsecs) * time.Millisecond,
		ProxyHealthTimeout:  time.Duration(cfg.ProxyHealthTimeoutMsecs) * time.Millisecond,
	}, protect)
	if err != nil {
		return 0, err
	}
	id := gatewayNextHandle.Add(1)
	gatewayHandlesMu.Lock()
	gatewayHandles[id] = box
	gatewayHandlesMu.Unlock()
	return id, nil
}

var (
	gatewayHandlesMu  sync.RWMutex
	gatewayHandles    = make(map[int64]*gatewayClient)
	gatewayNextHandle atomic.Int64
)

func gatewayFromHandle(id int64) *gatewayClient {
	gatewayHandlesMu.RLock()
	defer gatewayHandlesMu.RUnlock()
	return gatewayHandles[id]
}

func gatewayABIJSON(result gatewayABIResult) string {
	raw, _ := json.Marshal(result)
	return string(raw)
}

func gatewayABIPostResult(resp gateway.Response, err error) string {
	result := gatewayABIResult{Body: string(resp.Body), Trace: resp.Trace.String()}
	if err == nil {
		return gatewayABIJSON(result)
	}
	result.Code = int(gateway.NetworkError)
	var gatewayErr *gateway.Error
	var cancelledErr *gateway.CancelledError
	switch {
	case errors.Is(err, errGatewayClosed):
		result.Code = gatewayInvalidArgument
	case errors.As(err, &gatewayErr):
		result.Code = int(gatewayErr.Code)
		result.Trace = gatewayErr.Trace.String()
	case errors.As(err, &cancelledErr):
		result.Code = gatewayCancelled
		result.Trace = cancelledErr.Trace.String()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		result.Code = gatewayCancelled
	}
	return gatewayABIJSON(result)
}

func gatewayPost(id int64, endpoint, payload, options string) string {
	box := gatewayFromHandle(id)
	if box == nil || endpoint == "" || len(endpoint) > 4096 || len(payload) > gatewayMaxPayloadBytes {
		return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
	}
	var opts gatewayABIOptions
	if options != "" {
		if err := decodeGatewayJSON(options, &opts, gatewayMaxConfigBytes); err != nil {
			return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
		}
	}
	resp, err := box.post(context.Background(), endpoint, []byte(payload), gateway.PostOptions{
		ServiceType: opts.ServiceType, UserCountryCode: opts.UserCountryCode,
	})
	return gatewayABIPostResult(resp, err)
}

func gatewayExportState(id int64) (string, bool) {
	box := gatewayFromHandle(id)
	if box == nil {
		return "", false
	}
	return string(box.client.ExportState()), true
}

func gatewayImportState(id int64, state string) bool {
	box := gatewayFromHandle(id)
	return box != nil && len(state) <= gatewayMaxPayloadBytes && box.client.ImportState([]byte(state)) == nil
}

func gatewayClose(id int64) {
	gatewayHandlesMu.Lock()
	box := gatewayHandles[id]
	delete(gatewayHandles, id)
	gatewayHandlesMu.Unlock()
	if box != nil {
		box.close()
	}
}
