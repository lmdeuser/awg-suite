package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"time"

	"github.com/amnezia-vpn/libagw/gateway"
)

type gatewaySelfTestResult struct {
	OK             bool `json:"ok"`
	Code           int  `json:"code"`
	StateRoundtrip bool `json:"state_roundtrip"`
}

func gatewayTransportSelfTest(protect ProtectFunc) string {
	result := gatewaySelfTestResult{Code: int(gateway.NetworkError)}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
	}
	endpoint := "http://" + listener.Addr().String()
	_ = listener.Close()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	box, err := newGatewayClient(gateway.Config{
		GatewayEndpoint:  endpoint,
		PublicKeyPEM:     pub,
		IsDevEnvironment: true,
		RequestTimeout:   250 * time.Millisecond,
	}, protect)
	if err != nil {
		return gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument})
	}
	defer box.close()
	_, postErr := box.post(context.Background(), "v1/services", []byte(`{}`), gateway.PostOptions{})
	var gatewayErr *gateway.Error
	if errors.As(postErr, &gatewayErr) {
		result.Code = int(gatewayErr.Code)
	}
	state := box.client.ExportState()
	result.StateRoundtrip = box.client.ImportState(state) == nil
	result.OK = result.Code == int(gateway.NetworkError) && result.StateRoundtrip
	raw, _ := json.Marshal(result)
	return string(raw)
}
