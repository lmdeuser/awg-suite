package dev.awg.suite

/** Address plan for the tun0 interface. */
object TunnelAddressing {
    /** Tunnel-local DNS address intercepted by the native resolver. */
    const val DEFAULT_LOCAL_DNS = "10.255.0.1"

    /** Used instead when the tunnel address itself sits in 10.255.0.0/24. */
    const val ALT_LOCAL_DNS = "10.254.0.1"

    fun localDnsFor(addressV4: String): String =
        if (addressV4.trim().startsWith("10.255.0.")) ALT_LOCAL_DNS else DEFAULT_LOCAL_DNS
}
