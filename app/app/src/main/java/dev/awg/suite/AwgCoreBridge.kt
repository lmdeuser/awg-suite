package dev.awg.suite

object AwgCoreBridge {
    init {
        System.loadLibrary("awgcore")
    }

    external fun nativePolicyReplay(): String
    external fun nativeAbiVersion(): Int
    external fun nativeImportProfile(text: String, hint: String): Int
    external fun nativeProfileToUapi(text: String, hint: String): String?
    external fun nativeDecodeQrRgba(rgba: ByteArray, width: Int, height: Int): ByteArray?
    @JvmStatic external fun nativeDecodeQrLuma(luma: ByteArray, width: Int, height: Int, rowStride: Int): ByteArray?
    @JvmStatic external fun nativeDecodeVpnUri(input: String): String?

    external fun nativeX25519PrivateKey(): ByteArray?
    external fun nativeX25519PublicKey(privateKey: ByteArray): String?

    external fun nativeGatewayCreate(configJson: String, netHandle: Long): Long
    external fun nativeGatewayPost(handle: Long, endpoint: String, payload: String, options: String?): String?
    external fun nativeGatewayExportState(handle: Long): String?
    external fun nativeGatewayImportState(handle: Long, state: String): Int
    external fun nativeGatewayClose(handle: Long)
    external fun nativeGatewayTransportSelfTest(netHandle: Long): String
    @JvmStatic external fun nativeBuildPremiumV2VpnKey(
        name: String,
        description: String,
        serviceType: String,
        serviceProtocol: String,
        userCountryCode: String,
        apiKey: String,
    ): String?
    @JvmStatic external fun nativeExtractGatewayConfig(
        responseJson: String,
        privateKeyB64: String,
        primaryDns: String,
        secondaryDns: String,
    ): String?

    external fun nativeAwgCreateSession(uapi: String, netHandle: Long): Int
    external fun nativeAwgTeardown()
    external fun nativeAwgProbeSendPayload(spec: String, netHandle: Long): String
    external fun nativeAwgWatchdogStatusJson(): String
    external fun nativeAwgWatchdogSelfTest(privKeyHex: String, peerPubKeyHex: String): String

    external fun nativeHealthCheck(): String

    @JvmStatic external fun nativeProbeLatenciesJson(targetsJson: String, netHandle: Long): String
    external fun nativeProbeSetSockNetwork(netHandle: Long): Int

    external fun nativeSetProtectCallback(protector: Any?)
    external fun nativeResolverInit(stateDir: String, rootKeyPath: String, tlsBundlePath: String, disableIpv6: Boolean, compactCache: Boolean): Int
    external fun nativeResolverResolveWire(queryWire: ByteArray): ByteArray
    external fun nativeResolverQueryForTest(qname: String, qtype: Int, netHandle: Long, overrideBundle: String, overrideHostPort: String): String
    external fun nativeResolverStatusJson(): String
    external fun nativeResolverShutdown()

    external fun nativeTunnelStart(tunFd: Int, uapi: String, netHandle: Long, splitMode: String): Int
    external fun nativeTunnelStop()
    external fun nativeOnNetworkChanged(netHandle: Long)
    external fun nativeNetstackStatsJson(): String

    @JvmStatic external fun nativeSshExec(specJson: String, netHandle: Long): String
    @JvmStatic external fun nativeSelfHostedOp(reqJson: String, netHandle: Long): String

    @JvmStatic external fun nativeFilterConfigure(
        dnsFilterEnabled: Boolean,
        adblockEnabled: Boolean,
        defaultRules: String,
        userRules: String,
        extraRules: String,
    ): Boolean
    @JvmStatic external fun nativeFilterStatsJson(): String
    @JvmStatic external fun nativeFilterLogJson(limit: Int): String
    @JvmStatic external fun nativeFilterClear()
    @JvmStatic external fun nativePolicyConfigure(policyJson: String): Boolean
    @JvmStatic external fun nativePolicyLoadRuCidrs(packedIntervals: ByteArray): Int
    @JvmStatic external fun nativePolicyAutoDomainsJson(): String
    @JvmStatic external fun nativePolicySetBlockClientDoh(enabled: Boolean)
    @JvmStatic external fun nativePolicyExplain(target: String, dstPort: Int, proto: Int, uid: Int): String
    @JvmStatic external fun nativeFeedValidate(candidate: String, previousValidRules: Long): String
    @JvmStatic external fun nativeHorizonProbe(fd: Int, netHandle: Long, spkiMatched: Boolean): Boolean
}
