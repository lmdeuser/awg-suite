package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef int (*awg_xray_protect_cb)(void* ctx, int fd);

static inline int awg_xray_invoke_protect(void* fn, void* ctx, int fd) {
	if (!fn) {
		return 0;
	}
	return ((awg_xray_protect_cb)fn)(ctx, fd);
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

type xraySession struct {
	spec    XraySpec
	protect ProtectFunc
	txBytes atomic.Uint64
	rxBytes atomic.Uint64
}

var (
	xraySessionsMu sync.RWMutex
	xraySessions   = make(map[int64]*xraySession)
	xrayNextHandle atomic.Int64
)

func xrayCreate(specJSON string, protect ProtectFunc) (int64, error) {
	if protect == nil {
		return 0, errProtectDenied
	}
	var spec XraySpec
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		return 0, err
	}
	proto := strings.ToLower(spec.Protocol)
	if (proto != "vless" && proto != "shadowsocks" && proto != "trojan") ||
		spec.Host == "" || spec.Port < 1 || spec.Port > 65535 {
		return 0, errors.New("invalid_xray_spec")
	}
	id := xrayNextHandle.Add(1)
	xraySessionsMu.Lock()
	xraySessions[id] = &xraySession{spec: spec, protect: protect}
	xraySessionsMu.Unlock()
	return id, nil
}

func xrayClose(handle int64) {
	xraySessionsMu.Lock()
	delete(xraySessions, handle)
	xraySessionsMu.Unlock()
}

//export awgbridge_xray_create
func awgbridge_xray_create(specJSON *C.char, protectFn unsafe.Pointer, protectCtx unsafe.Pointer) C.int64_t {
	defer func() { _ = recover() }()
	if specJSON == nil || protectFn == nil {
		return 0
	}
	raw, ok := gatewayGoStringN(specJSON, 64*1024)
	if !ok {
		return 0
	}
	protect := func(fd int) bool {
		return C.awg_xray_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	id, err := xrayCreate(raw, protect)
	if err != nil {
		return 0
	}
	return C.int64_t(id)
}

//export awgbridge_xray_self_test
func awgbridge_xray_self_test(protectFn unsafe.Pointer, protectCtx unsafe.Pointer) *C.char {
	defer func() { _ = recover() }()
	if protectFn == nil {
		return nil
	}
	protect := func(fd int) bool {
		return C.awg_xray_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	return C.CString(xrayTransportSelfTest(protect))
}

//export awgbridge_xray_close
func awgbridge_xray_close(handle C.int64_t) {
	defer func() { _ = recover() }()
	xrayClose(int64(handle))
}
