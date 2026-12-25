package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef int (*awg_protect_cb)(void* ctx, int fd);

static inline int awg_invoke_protect(void* fn, void* ctx, int fd) {
	if (!fn) {
		return 0;
	}
	return ((awg_protect_cb)fn)(ctx, fd);
}
*/
import "C"

import (
	"bytes"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

const (
	bridgeABIVersion   int32 = 1
	bridgeMemLimit           = 24 << 20
	bridgeMemLimitArm        = 12 << 20
	bridgeGCPercent          = 50
	bridgeGCPercentArm       = 35
)

func init() {
	if runtime.GOARCH == "arm" {
		debug.SetMemoryLimit(bridgeMemLimitArm)
		debug.SetGCPercent(bridgeGCPercentArm)
	} else {
		debug.SetMemoryLimit(bridgeMemLimit)
		debug.SetGCPercent(bridgeGCPercent)
	}
}

func abiVersion() int32   { return bridgeABIVersion }
func healthCheck() string { return "ok:abi=1" }

//export awgbridge_abi_version
func awgbridge_abi_version() int32 {
	defer func() { _ = recover() }()
	return abiVersion()
}

//export awgbridge_health_check
func awgbridge_health_check() *C.char {
	defer func() { _ = recover() }()
	return C.CString(healthCheck())
}

//export awgbridge_free_str
func awgbridge_free_str(p *C.char) {
	defer func() { _ = recover() }()
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

type awgSession struct {
	dev *device.Device
	tun *ChanTun
}

var (
	awgSessionsMu sync.RWMutex
	awgSessions   = make(map[int64]*awgSession)
	awgNextHandle atomic.Int64
)

func getSession(handle int64) *awgSession {
	awgSessionsMu.RLock()
	defer awgSessionsMu.RUnlock()
	return awgSessions[handle]
}

func awgCreate(mtu int, protect ProtectFunc) int64 {
	if mtu <= 0 {
		mtu = 1280
	}
	ct := newChanTun("awg0", mtu)
	pb := newProtectedBind(nil, protect)
	dev := device.NewDevice(ct, pb, device.NewLogger(device.LogLevelSilent, ""))
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	id := awgNextHandle.Add(1)
	awgSessionsMu.Lock()
	awgSessions[id] = &awgSession{dev: dev, tun: ct}
	awgSessionsMu.Unlock()
	return id
}

func awgSetUapi(handle int64, uapi string) int32 {
	s := getSession(handle)
	if s == nil {
		return -1
	}
	if err := s.dev.IpcSetOperation(strings.NewReader(uapi)); err != nil {
		return -2
	}
	return 0
}

func awgGetUapi(handle int64) (string, int32) {
	s := getSession(handle)
	if s == nil {
		return "", -1
	}
	var buf bytes.Buffer
	if err := s.dev.IpcGetOperation(&buf); err != nil {
		return "", -2
	}
	return buf.String(), 0
}

func awgUp(handle int64) int32 {
	s := getSession(handle)
	if s == nil || s.dev.Up() != nil {
		return -1
	}
	return 0
}

func awgDown(handle int64) int32 {
	s := getSession(handle)
	if s == nil || s.dev.Down() != nil {
		return -1
	}
	return 0
}

func awgRebind(handle int64) int32 {
	s := getSession(handle)
	if s == nil || s.dev.BindUpdate() != nil {
		return -1
	}
	return 0
}

func awgWritePacket(handle int64, pkt []byte) int32 {
	s := getSession(handle)
	if s == nil || s.tun.PushInbound(pkt) != nil {
		return -1
	}
	return 0
}

func awgReadPacket(handle int64, out []byte, timeoutMs int32) int32 {
	s := getSession(handle)
	if s == nil {
		return -1
	}
	pkt, err := s.tun.PopOutbound(int(timeoutMs))
	if err != nil {
		return -1
	}
	if len(pkt) == 0 {
		return 0
	}
	if len(pkt) > len(out) {
		return -2
	}
	copy(out, pkt)
	return int32(len(pkt))
}

func awgStats(handle int64) (uint64, uint64, int64, int32) {
	raw, rc := awgGetUapi(handle)
	if rc != 0 {
		return 0, 0, 0, rc
	}
	var tx, rx uint64
	var lastHs int64
	for _, line := range strings.Split(raw, "\n") {
		if v, ok := strings.CutPrefix(line, "tx_bytes="); ok {
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				tx += n
			}
		} else if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				rx += n
			}
		} else if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > lastHs {
				lastHs = n
			}
		}
	}
	return tx, rx, lastHs, 0
}

func awgClose(handle int64) {
	awgSessionsMu.Lock()
	s := awgSessions[handle]
	delete(awgSessions, handle)
	awgSessionsMu.Unlock()
	if s != nil {
		s.dev.Close()
	}
}

//export awgbridge_awg_create
func awgbridge_awg_create(mtu C.int32_t, protectFn unsafe.Pointer, protectCtx unsafe.Pointer) C.int64_t {
	defer func() { _ = recover() }()
	protect := func(fd int) bool {
		return C.awg_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	return C.int64_t(awgCreate(int(mtu), protect))
}

//export awgbridge_awg_set_uapi
func awgbridge_awg_set_uapi(handle C.int64_t, uapi *C.char) C.int32_t {
	defer func() { _ = recover() }()
	if uapi == nil {
		return -1
	}
	return C.int32_t(awgSetUapi(int64(handle), C.GoString(uapi)))
}

//export awgbridge_awg_get_uapi
func awgbridge_awg_get_uapi(handle C.int64_t) *C.char {
	defer func() { _ = recover() }()
	raw, rc := awgGetUapi(int64(handle))
	if rc != 0 {
		return nil
	}
	return C.CString(raw)
}

//export awgbridge_awg_up
func awgbridge_awg_up(handle C.int64_t) C.int32_t {
	defer func() { _ = recover() }()
	return C.int32_t(awgUp(int64(handle)))
}

//export awgbridge_awg_down
func awgbridge_awg_down(handle C.int64_t) C.int32_t {
	defer func() { _ = recover() }()
	return C.int32_t(awgDown(int64(handle)))
}

//export awgbridge_awg_rebind
func awgbridge_awg_rebind(handle C.int64_t) C.int32_t {
	defer func() { _ = recover() }()
	return C.int32_t(awgRebind(int64(handle)))
}

//export awgbridge_awg_write_packet
func awgbridge_awg_write_packet(handle C.int64_t, buf unsafe.Pointer, length C.int32_t) C.int32_t {
	defer func() { _ = recover() }()
	if buf == nil || length < 0 {
		return -1
	}
	return C.int32_t(awgWritePacket(int64(handle), C.GoBytes(buf, C.int(length))))
}

//export awgbridge_awg_read_packet
func awgbridge_awg_read_packet(handle C.int64_t, buf unsafe.Pointer, capLen C.int32_t, timeoutMs C.int32_t) C.int32_t {
	defer func() { _ = recover() }()
	if buf == nil || capLen <= 0 {
		return -1
	}
	out := unsafe.Slice((*byte)(buf), int(capLen))
	return C.int32_t(awgReadPacket(int64(handle), out, int32(timeoutMs)))
}

//export awgbridge_awg_stats
func awgbridge_awg_stats(handle C.int64_t, txOut *C.uint64_t, rxOut *C.uint64_t, lastHsOut *C.int64_t) C.int32_t {
	defer func() { _ = recover() }()
	tx, rx, lastHs, rc := awgStats(int64(handle))
	if rc != 0 {
		return C.int32_t(rc)
	}
	if txOut != nil {
		*txOut = C.uint64_t(tx)
	}
	if rxOut != nil {
		*rxOut = C.uint64_t(rx)
	}
	if lastHsOut != nil {
		*lastHsOut = C.int64_t(lastHs)
	}
	return 0
}

//export awgbridge_awg_close
func awgbridge_awg_close(handle C.int64_t) {
	defer func() { _ = recover() }()
	awgClose(int64(handle))
}

func main() {}
