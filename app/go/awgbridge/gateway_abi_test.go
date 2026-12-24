package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/amnezia-vpn/libagw/gateway"
)

func gatewayTestConfigJSON(t *testing.T, endpoint string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"gateway_endpoint":      endpoint,
		"public_key_pem":        string(gatewayTestPublicKey(t)),
		"s3_primary_endpoints":  []string{},
		"s3_fallback_endpoints": []string{},
		"is_dev_environment":    true,
		"request_timeout_msecs": 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestValidGatewayEndpointAllowsHttpsAndOfficialHttp(t *testing.T) {
	if !validGatewayEndpoint("https://gw.amnezia.org/", false) {
		t.Fatal(`validGatewayEndpoint("https://gw.amnezia.org/", false) = false, want true`)
	}
	if !validGatewayEndpoint("http://gw.amnezia.org:80/", false) {
		t.Fatal(`validGatewayEndpoint("http://gw.amnezia.org:80/", false) = false, want true`)
	}
	if !validGatewayEndpoint("http://127.0.0.1:80/", true) {
		t.Fatal(`validGatewayEndpoint("http://127.0.0.1:80/", true) = false, want true`)
	}
	if validGatewayEndpoint("ftp://gw.amnezia.org/", false) {
		t.Fatal(`validGatewayEndpoint("ftp://gw.amnezia.org/", false) = true, want false`)
	}
}

func TestGatewayABIFailsClosedOnMalformedConfig(t *testing.T) {
	valid := gatewayTestConfigJSON(t, "http://127.0.0.1:9")
	cases := []string{
		"", "{}", "not json", valid + "{}", valid[:len(valid)-1] + `,"unknown":true}`,
	}
	for _, raw := range cases {
		if id, err := gatewayCreate(raw, func(int) bool { return true }); err == nil || id != 0 {
			t.Errorf("gatewayCreate(%q) = (%d, %v), want (0, error)", raw, id, err)
		}
	}
	if id, err := gatewayCreate(valid, nil); err == nil || id != 0 {
		t.Fatalf("nil protect = (%d, %v), want (0, error)", id, err)
	}
}

func TestGatewayABIClosedErrorUsesInvalidArgument(t *testing.T) {
	raw := gatewayABIPostResult(gateway.Response{}, errGatewayClosed)
	var result gatewayABIResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatal(err)
	}
	if result.Code != gatewayInvalidArgument {
		t.Fatalf("closed post code=%d, want %d: %s", result.Code, gatewayInvalidArgument, raw)
	}
}

func TestGatewayTransportSelfTest(t *testing.T) {
	var protected atomic.Int32
	raw := gatewayTransportSelfTest(func(fd int) bool {
		if fd < 0 {
			return false
		}
		protected.Add(1)
		return true
	})
	var result struct {
		OK             bool `json:"ok"`
		Code           int  `json:"code"`
		StateRoundtrip bool `json:"state_roundtrip"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatalf("invalid selftest JSON %q: %v", raw, err)
	}
	if !result.OK || result.Code != 6 || !result.StateRoundtrip || protected.Load() == 0 {
		t.Fatalf("selftest=%s protected=%d", raw, protected.Load())
	}
}

func TestGatewayABILifecycleStateAndResultJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>blocked</html>"))
	}))
	defer srv.Close()
	id, err := gatewayCreate(gatewayTestConfigJSON(t, srv.URL), func(int) bool { return true })
	if err != nil || id == 0 {
		t.Fatalf("gatewayCreate = (%d, %v)", id, err)
	}

	raw := gatewayPost(id, "v1/services", "{}", `{"service_type":"premium","user_country_code":"ru"}`)
	var result gatewayABIResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatalf("invalid result JSON %q: %v", raw, err)
	}
	if result.Code != 7 || result.Trace == "" {
		t.Fatalf("result = %+v, want decrypt code and trace", result)
	}
	if got := gatewayPost(id, "v1/services", "{}", `{"unknown":true}`); got == raw {
		t.Fatal("malformed options must return a distinct invalid-argument result")
	} else {
		var invalid gatewayABIResult
		if json.Unmarshal([]byte(got), &invalid) != nil || invalid.Code != 2 {
			t.Fatalf("malformed options result = %s", got)
		}
	}

	state, ok := gatewayExportState(id)
	if !ok || !json.Valid([]byte(state)) {
		t.Fatalf("gatewayExportState = (%q, %v)", state, ok)
	}
	if !gatewayImportState(id, state) || gatewayImportState(id, "not json") {
		t.Fatal("state import validation failed")
	}
	gatewayClose(id)
	gatewayClose(id)
	if _, ok := gatewayExportState(id); ok {
		t.Fatal("closed handle must not export state")
	}
	closed := gatewayPost(id, "v1/services", "{}", "")
	var closedResult gatewayABIResult
	if json.Unmarshal([]byte(closed), &closedResult) != nil || closedResult.Code != 2 {
		t.Fatalf("closed handle result = %s", closed)
	}
}
