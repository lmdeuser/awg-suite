package dev.awg.suite.gateway

import dev.awg.suite.AwgCoreBridge
import java.io.Closeable

class SocketProtector(
    private val vpnProtect: (Int) -> Boolean,
    private val isTunnelOrKillSwitchActive: () -> Boolean,
    private val resolveUid: ((Int, Int, Int, Int, Int) -> Int)? = null,
) {
    @Suppress("unused")
    fun protect(fd: Int): Boolean {
        if (fd < 0) return false
        if (vpnProtect(fd)) return true
        return !isTunnelOrKillSwitchActive()
    }

    @Suppress("unused")
    fun resolveConnectionOwnerUid(
        proto: Int,
        srcIp: Int,
        srcPort: Int,
        dstIp: Int,
        dstPort: Int,
    ): Int = resolveUid?.invoke(proto, srcIp, srcPort, dstIp, dstPort) ?: -1
}

class GatewayTransport private constructor(
    private val handle: Long,
    private val store: GatewayConfigStore?,
) : Closeable {
    @Volatile private var closed = false

    fun post(endpoint: String, payload: String, options: String? = null): String {
        check(!closed) { "Gateway transport is closed" }
        return AwgCoreBridge.nativeGatewayPost(handle, endpoint, payload, options)
            ?: throw IllegalStateException("Gateway transport returned no result")
    }

    fun exportState(): String? {
        check(!closed) { "Gateway transport is closed" }
        return AwgCoreBridge.nativeGatewayExportState(handle)
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        try {
            if (store != null) {
                AwgCoreBridge.nativeGatewayExportState(handle)?.let { state ->
                    store.putSecret(GatewaySecretKind.PROXY_STATE, state.toByteArray())
                }
            }
        } finally {
            AwgCoreBridge.nativeGatewayClose(handle)
        }
    }

    companion object {
        fun create(
            config: GatewayConfig,
            netHandle: Long,
            protector: Any,
            store: GatewayConfigStore? = null,
        ): GatewayTransport {
            AwgCoreBridge.nativeSetProtectCallback(protector)
            val handle = AwgCoreBridge.nativeGatewayCreate(config.toAbiJson(), netHandle)
            require(handle != 0L) { "Invalid Gateway transport config or protector" }
            try {
                if (store != null) {
                    val state = runCatching { store.getSecret(GatewaySecretKind.PROXY_STATE) }.getOrElse {
                        runCatching { store.deleteSecret(GatewaySecretKind.PROXY_STATE) }
                        null
                    }
                    if (state != null) {
                        val imported = try {
                            AwgCoreBridge.nativeGatewayImportState(handle, String(state)) == 0
                        } finally {
                            state.fill(0)
                        }
                        if (!imported) runCatching { store.deleteSecret(GatewaySecretKind.PROXY_STATE) }
                    }
                }
                return GatewayTransport(handle, store)
            } catch (failure: RuntimeException) {
                AwgCoreBridge.nativeGatewayClose(handle)
                throw failure
            }
        }
    }
}
