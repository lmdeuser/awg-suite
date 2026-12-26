package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef int (*awg_dvpn_protect_cb)(void* ctx, int fd);

static inline int awg_dvpn_invoke_protect(void* fn, void* ctx, int fd) {
	if (!fn) {
		return 0;
	}
	return ((awg_dvpn_protect_cb)fn)(ctx, fd);
}
*/
import "C"

import "unsafe"

//export awgbridge_double_vpn_create
func awgbridge_double_vpn_create(outerMTU C.int32_t, hop1Uapi, hop2Uapi *C.char, protectFn, protectCtx unsafe.Pointer) C.int64_t {
	defer func() { _ = recover() }()
	if hop1Uapi == nil || hop2Uapi == nil || protectFn == nil {
		return 0
	}
	u1, ok1 := gatewayGoStringN(hop1Uapi, 64*1024)
	u2, ok2 := gatewayGoStringN(hop2Uapi, 64*1024)
	if !ok1 || !ok2 {
		return 0
	}
	protect := func(fd int) bool {
		return C.awg_dvpn_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	id, err := doubleVpnCreate(int(outerMTU), u1, u2, protect)
	if err != nil {
		return 0
	}
	return C.int64_t(id)
}

//export awgbridge_double_vpn_self_test
func awgbridge_double_vpn_self_test(protectFn unsafe.Pointer, protectCtx unsafe.Pointer) *C.char {
	defer func() { _ = recover() }()
	if protectFn == nil {
		return nil
	}
	protect := func(fd int) bool {
		return C.awg_dvpn_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	return C.CString(doubleVpnSelfTest(protect))
}

//export awgbridge_double_vpn_close
func awgbridge_double_vpn_close(handle C.int64_t) {
	defer func() { _ = recover() }()
	doubleVpnClose(int64(handle))
}
