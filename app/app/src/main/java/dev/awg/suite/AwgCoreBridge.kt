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
    external fun nativeTunnelStartStandby(tunFd: Int, netHandle: Long): Int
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
    @JvmStatic external fun nativePolicySetFirewallJson(firewallJson: String, transport: String): Int
    @JvmStatic external fun nativePolicySetTransport(transport: String)
    @JvmStatic external fun nativePauseStartJson(ttlSec: Int): String
    @JvmStatic external fun nativePauseResumeJson(): String
    @JvmStatic external fun nativePauseStatusJson(): String
    @JvmStatic external fun nativePolicyExplain(target: String, dstPort: Int, proto: Int, uid: Int): String
    @JvmStatic external fun nativePolicyApplyFiles(
        policyConf: String,
        directExceptionsConf: String,
        appSplitConf: String,
        splitMode: String,
        splitRoutes: String,
        tunnelActive: Boolean,
        horizonTrusted: Boolean,
        horizonStandby: Boolean,
        pkgUidMap: String,
    ): Boolean
    @JvmStatic external fun nativeCtrlExplainJson(target: String, dstPort: Int, proto: Int, uid: Int): String
    @JvmStatic external fun nativeCtrlAuditJson(resolverOk: Boolean, rootKeyWritable: Boolean): String
    @JvmStatic external fun nativeFeedValidate(candidate: String, previousValidRules: Long): String
    @JvmStatic external fun nativeAdblockProbeJson(blockedDomain: String, controlDomain: String, verdict: String, netHandle: Long): String
    @JvmStatic external fun nativeRuFeedPublishJson(rawZoneText: String, directExceptionsText: String, stateDir: String): String
    @JvmStatic external fun nativeRuFeedRollbackJson(stateDir: String, expectedSha256: String, directExceptionsText: String): String
    @JvmStatic external fun nativeHorizonProbe(fd: Int, netHandle: Long, spkiMatched: Boolean): Boolean
    @JvmStatic external fun nativeHorizonEvaluateJson(
        profilesConfText: String,
        uplinksText: String,
        netHandle: Long,
        autoHomeHorizon: Boolean,
        timeoutMs: Int,
    ): String
    @JvmStatic external fun nativeHorizonStatusJson(): String
    @JvmStatic external fun nativeTetherEvaluateJson(
        configuredMode: String,
        dumpsysText: String,
        ipAddrJson: String,
        tunnelActive: Boolean,
        lockdownEnabled: Boolean,
        killSwitch: Boolean,
        rootAvailable: Boolean,
        fullRulesInstalled: Boolean,
    ): String
    @JvmStatic external fun nativeTetherRootPlanJson(
        op: String,
        ifacesCsv: String,
        tunIface: String,
        fwmark: Int,
        tableId: Int,
        mssClamp: Int,
    ): String
    @JvmStatic external fun nativeTetherDetectLeftoversJson(
        ipRuleOut: String,
        mangleOut: String,
        natOut: String,
        filterOut: String,
        fwmark: Int,
        tableId: Int,
    ): String
    @JvmStatic external fun nativeParsePhase2ProfileJson(raw: String): String
    @JvmStatic external fun nativeParseSubscriptionPayloadJson(urlOrEmpty: String, payload: String): String
    @JvmStatic external fun nativeXraySelfTestJson(netHandle: Long): String
    @JvmStatic external fun nativeDoubleVpnPlanJson(
        hop1Uapi: String,
        hop2Uapi: String,
        hop1Mtu: Int,
        hop1Country: String,
        hop2Country: String,
    ): String
    @JvmStatic external fun nativeDoubleVpnSelfTestJson(netHandle: Long): String
    @JvmStatic external fun nativeHttpsCaEnsureJson(caDir: String): String
    @JvmStatic external fun nativeHttpsCaReset(caDir: String): Boolean
    @JvmStatic external fun nativeHttpsPolicyEvaluateJson(
        enabled: Boolean,
        optInPackagesCsv: String,
        packageName: String,
        sni: String,
    ): String
    @JvmStatic external fun nativeHttpsMitmSelfTestJson(caDir: String): String
}
