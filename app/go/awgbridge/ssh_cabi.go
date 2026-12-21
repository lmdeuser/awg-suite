package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef int (*awg_ssh_protect_cb)(void* ctx, int fd);

static inline int awg_ssh_invoke_protect(void* fn, void* ctx, int fd) {
	if (!fn) {
		return 0;
	}
	return ((awg_ssh_protect_cb)fn)(ctx, fd);
}
*/
import "C"

import (
	"encoding/json"
	"unsafe"
)

const sshMaxSpecBytes = 256 * 1024

func sshMarshalResult(res sshExecResult) string {
	raw, err := json.Marshal(res)
	if err != nil {
		return `{"ok":false,"exit_code":-1,"stdout":"","stderr":"","error":"marshal_failed"}`
	}
	return string(raw)
}

func sshExecJSON(rawJSON string, protect ProtectFunc) string {
	if protect == nil {
		return sshMarshalResult(sshExecResult{ExitCode: -1, Error: errProtectDenied.Error()})
	}
	if rawJSON == "" || len(rawJSON) > sshMaxSpecBytes {
		return sshMarshalResult(sshExecResult{ExitCode: -1, Error: "invalid ssh spec size"})
	}
	var spec sshExecSpec
	if err := decodeGatewayJSON(rawJSON, &spec, sshMaxSpecBytes); err != nil {
		return sshMarshalResult(sshExecResult{ExitCode: -1, Error: err.Error()})
	}
	res, _ := sshExec(spec, protect)
	return sshMarshalResult(res)
}

//export awgbridge_ssh_exec
func awgbridge_ssh_exec(specJSON *C.char, protectFn unsafe.Pointer, protectCtx unsafe.Pointer) *C.char {
	defer func() { _ = recover() }()
	if specJSON == nil || protectFn == nil {
		return nil
	}
	raw, ok := gatewayGoStringN(specJSON, sshMaxSpecBytes)
	if !ok {
		return C.CString(sshMarshalResult(sshExecResult{ExitCode: -1, Error: "invalid ssh spec size"}))
	}
	protect := func(fd int) bool {
		return C.awg_ssh_invoke_protect(protectFn, protectCtx, C.int(fd)) != 0
	}
	return C.CString(sshExecJSON(raw, protect))
}
