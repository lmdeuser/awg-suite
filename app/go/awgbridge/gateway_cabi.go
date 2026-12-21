package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef int (*awg_gateway_protect_cb)(void* ctx, int fd);

static inline int awg_gateway_invoke_protect(void* fn, void* ctx, int fd) {
	if (!fn) {
		return 0;
	}
	return ((awg_gateway_protect_cb)fn)(ctx, fd);
}
*/
import "C"

import (
	"unsafe"
)

func gatewayGoStringN(input *C.char, limit int) (string, bool) {
	if input == nil {
		return "", false
	}
	length := C.strnlen(input, C.size_t(limit+1))
	if length > C.size_t(limit) {
		return "", false
	}
	return C.GoStringN(input, C.int(length)), true
}

//export awgbridge_gateway_create
func awgbridge_gateway_create(configJSON *C.char, protectFn unsafe.Pointer, protectCtx unsafe.Pointer) C.int64_t {
	defer func() { _ = recover() }()
	if configJSON == nil || protectFn == nil {
		return 0
	}
	raw, ok := gatewayGoStringN(configJSON, gatewayMaxConfigBytes)
	if !ok {
		return 0
	}
	protect := func(fd int) bool {
		return C.awg_gateway_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	id, err := gatewayCreate(raw, protect)
	if err != nil {
		return 0
	}
	return C.int64_t(id)
}

//export awgbridge_gateway_post
func awgbridge_gateway_post(handle C.int64_t, endpoint, payload, options *C.char) *C.char {
	defer func() { _ = recover() }()
	if endpoint == nil || payload == nil {
		return nil
	}
	ep, epOK := gatewayGoStringN(endpoint, 4096)
	body, bodyOK := gatewayGoStringN(payload, gatewayMaxPayloadBytes)
	opts, optsOK := "", true
	if options != nil {
		opts, optsOK = gatewayGoStringN(options, gatewayMaxConfigBytes)
	}
	if !epOK || !bodyOK || !optsOK {
		return C.CString(gatewayABIJSON(gatewayABIResult{Code: gatewayInvalidArgument}))
	}
	return C.CString(gatewayPost(int64(handle), ep, body, opts))
}

//export awgbridge_gateway_export_state
func awgbridge_gateway_export_state(handle C.int64_t) *C.char {
	defer func() { _ = recover() }()
	state, ok := gatewayExportState(int64(handle))
	if !ok {
		return nil
	}
	return C.CString(state)
}

//export awgbridge_gateway_import_state
func awgbridge_gateway_import_state(handle C.int64_t, stateJSON *C.char) C.int32_t {
	defer func() { _ = recover() }()
	if stateJSON == nil {
		return gatewayInvalidArgument
	}
	state, ok := gatewayGoStringN(stateJSON, gatewayMaxPayloadBytes)
	if !ok || !gatewayImportState(int64(handle), state) {
		return gatewayInvalidArgument
	}
	return 0
}

//export awgbridge_gateway_self_test
func awgbridge_gateway_self_test(protectFn unsafe.Pointer, protectCtx unsafe.Pointer) *C.char {
	defer func() { _ = recover() }()
	if protectFn == nil {
		return nil
	}
	protect := func(fd int) bool {
		return C.awg_gateway_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	return C.CString(gatewayTransportSelfTest(protect))
}

//export awgbridge_gateway_close
func awgbridge_gateway_close(handle C.int64_t) {
	defer func() { _ = recover() }()
	gatewayClose(int64(handle))
}
