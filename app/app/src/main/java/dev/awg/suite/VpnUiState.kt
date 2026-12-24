package dev.awg.suite

import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.math.roundToLong

enum class VpnConnectionState { DISCONNECTED, CONNECTING, RECONNECTING, CONNECTED, ERROR }

data class VpnStateSnapshot(
    val state: VpnConnectionState = VpnConnectionState.DISCONNECTED,
    val connectedSinceMs: Long = 0L,
    val activeCountryCode: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val rxMbps: Double = 0.0,
    val txMbps: Double = 0.0,
    val rxHistory: List<Float> = emptyList(),
    val txHistory: List<Float> = emptyList(),
    val errorReason: String = "",
)

object VpnUiState {
    const val MAX_HISTORY_SAMPLES = 24
    private const val FALLBACK_PACKET_BYTES = 1280L

    private val lock = Any()
    @Volatile private var current = VpnStateSnapshot()
    private var lastSampleMs: Long = 0L
    private val listeners = CopyOnWriteArrayList<(VpnStateSnapshot) -> Unit>()

    fun snapshot(): VpnStateSnapshot = current
    fun addListener(listener: (VpnStateSnapshot) -> Unit) { listeners.addIfAbsent(listener) }
    fun removeListener(listener: (VpnStateSnapshot) -> Unit) { listeners.remove(listener) }

    fun setState(
        state: VpnConnectionState,
        activeCountryCode: String? = null,
        errorReason: String = "",
        nowMs: Long = System.currentTimeMillis(),
    ) {
        val updated = synchronized(lock) {
            val cur = current
            val country = activeCountryCode ?: cur.activeCountryCode
            val next = when (state) {
                VpnConnectionState.DISCONNECTED -> {
                    lastSampleMs = 0L
                    VpnStateSnapshot(state = VpnConnectionState.DISCONNECTED, activeCountryCode = country, errorReason = errorReason)
                }
                VpnConnectionState.CONNECTING -> {
                    lastSampleMs = 0L
                    cur.copy(
                        state = VpnConnectionState.CONNECTING, connectedSinceMs = 0L, activeCountryCode = country,
                        rxBytes = 0L, txBytes = 0L, rxMbps = 0.0, txMbps = 0.0,
                        rxHistory = emptyList(), txHistory = emptyList(), errorReason = "",
                    )
                }
                VpnConnectionState.RECONNECTING -> cur.copy(state = VpnConnectionState.RECONNECTING, activeCountryCode = country, errorReason = "")
                VpnConnectionState.CONNECTED -> {
                    val since = if (cur.connectedSinceMs > 0L) cur.connectedSinceMs else nowMs
                    cur.copy(state = VpnConnectionState.CONNECTED, connectedSinceMs = since, activeCountryCode = country, errorReason = "")
                }
                VpnConnectionState.ERROR -> {
                    lastSampleMs = 0L
                    cur.copy(
                        state = VpnConnectionState.ERROR, connectedSinceMs = 0L, activeCountryCode = country,
                        rxMbps = 0.0, txMbps = 0.0, errorReason = errorReason,
                    )
                }
            }
            current = next
            next
        }
        notifyListeners(updated)
    }

    fun recordSample(rxBytes: Long, txBytes: Long, nowMs: Long = System.currentTimeMillis()) {
        val safeRx = rxBytes.coerceAtLeast(0L)
        val safeTx = txBytes.coerceAtLeast(0L)
        val updated = synchronized(lock) {
            val cur = current
            val elapsed = if (lastSampleMs > 0L && nowMs > lastSampleMs) nowMs - lastSampleMs else 0L
            val rxMbps = if (elapsed > 0L) computeMbps((safeRx - cur.rxBytes).coerceAtLeast(0L), elapsed) else 0.0
            val txMbps = if (elapsed > 0L) computeMbps((safeTx - cur.txBytes).coerceAtLeast(0L), elapsed) else 0.0
            lastSampleMs = nowMs
            val next = cur.copy(
                rxBytes = safeRx, txBytes = safeTx, rxMbps = rxMbps, txMbps = txMbps,
                rxHistory = (cur.rxHistory + rxMbps.toFloat()).takeLast(MAX_HISTORY_SAMPLES),
                txHistory = (cur.txHistory + txMbps.toFloat()).takeLast(MAX_HISTORY_SAMPLES),
            )
            current = next
            next
        }
        notifyListeners(updated)
    }

    fun reset() {
        val updated = synchronized(lock) {
            lastSampleMs = 0L
            VpnStateSnapshot().also { current = it }
        }
        notifyListeners(updated)
    }

    fun applyConfigSwitch(country: String, rawConfig: String, startTunnel: (String, String) -> Boolean): Boolean {
        val prevCountry = snapshot().activeCountryCode
        setState(VpnConnectionState.RECONNECTING, activeCountryCode = prevCountry)
        val ok = runCatching { startTunnel(country, rawConfig) }.getOrDefault(false)
        if (ok) {
            setState(VpnConnectionState.CONNECTED, activeCountryCode = country)
            return true
        }
        setState(VpnConnectionState.ERROR, activeCountryCode = prevCountry, errorReason = "switch_failed")
        return false
    }

    fun resolveUiUapi(raw: String, converter: (String, String) -> String?): String? {
        if (raw.isBlank()) return null
        if (raw.lineSequence().any { it.startsWith("private_key=") } && raw.contains("replace_peers=")) {
            return raw
        }
        return converter(raw, "awg.conf")?.takeIf { it.isNotBlank() }
    }

    fun formatDuration(elapsedSec: Long): String {
        val c = elapsedSec.coerceAtLeast(0L)
        return String.format(Locale.US, "%02d:%02d:%02d", c / 3600L, (c % 3600L) / 60L, c % 60L)
    }

    fun computeMbps(deltaBytes: Long, elapsedMs: Long): Double =
        if (deltaBytes <= 0L || elapsedMs <= 0L) 0.0 else (deltaBytes.toDouble() * 8.0) / (elapsedMs.toDouble() * 1000.0)

    fun formatThroughput(mbps: Double): String {
        if (!mbps.isFinite() || mbps <= 0.0) return "0"
        val tenths = (mbps * 10.0).roundToLong()
        if (tenths <= 0L) return "0"
        return if (tenths % 10L == 0L) (tenths / 10L).toString() else String.format(Locale.US, "%.1f", tenths / 10.0)
    }

    fun parseNetstackBytes(json: String): Pair<Long, Long> {
        if (json.isBlank()) return 0L to 0L
        val rx = extractJsonLong(json, "vpn_rx_bytes")
            ?: extractJsonLong(json, "vpn_rx_packets")?.times(FALLBACK_PACKET_BYTES) ?: 0L
        val tx = extractJsonLong(json, "vpn_tx_bytes")
            ?: extractJsonLong(json, "vpn_tx_packets")?.times(FALLBACK_PACKET_BYTES) ?: 0L
        return rx.coerceAtLeast(0L) to tx.coerceAtLeast(0L)
    }

    private fun extractJsonLong(json: String, key: String): Long? =
        Regex(""""$key"\s*:\s*(-?\d+)""").find(json)?.groupValues?.get(1)?.toLongOrNull()?.coerceAtLeast(0L)

    private fun notifyListeners(snapshot: VpnStateSnapshot) {
        for (listener in listeners) runCatching { listener(snapshot) }
    }
}
