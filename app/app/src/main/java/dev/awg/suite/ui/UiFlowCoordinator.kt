package dev.awg.suite.ui

import android.app.Activity
import android.app.AlertDialog
import android.app.AppOpsManager
import android.content.Intent
import android.net.*
import android.os.*
import android.provider.Settings
import android.widget.Toast
import dev.awg.suite.*
import dev.awg.suite.ctrl.SubCtrlHandler
import dev.awg.suite.dns.ResolverRuntime
import dev.awg.suite.gateway.*
import dev.awg.suite.gateway.subscription.SubscriptionUiStore
import dev.awg.suite.geo.AndroidMockProviderPort
import dev.awg.suite.profile.*
import dev.awg.suite.storage.FilesDirIpc
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors

typealias SubOpDispatcher = (cmd: String, extras: Bundle, cb: (ok: Boolean, bundle: Bundle?, reason: String) -> Unit) -> Unit

class UiFlowCoordinator(
    private val activity: Activity,
    private val uiStore: SubscriptionUiStore,
) {
    private val main = Handler(Looper.getMainLooper())
    private val bgExec = Executors.newSingleThreadExecutor()
    private val importer by lazy { ProfileImporter(FilesDirIpc.fromFilesDir(activity.filesDir)) }
    private val gwStore by lazy { GatewayConfigStore.forContext(activity) }
    var fakeGpsSetupStage: Int = 0
    private var fakeGpsSetupDialog: AlertDialog? = null

    fun shutdown() { fakeGpsSetupDialog?.dismiss(); fakeGpsSetupDialog = null; bgExec.shutdownNow() }

    fun resolveNetHandle(): Long {
        val cm = activity.getSystemService(ConnectivityManager::class.java)
        val net = cm?.activeNetwork
        val caps = if (net != null) cm.getNetworkCapabilities(net) else null
        val nh = if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) net!!.networkHandle else 0L
        return if (nh != 0L) nh else ResolverRuntime.activeNetHandle()
    }

    fun loadMyServerItems(): List<MyServerItem> {
        val catalog = runCatching { importer.loadCatalog() }.getOrDefault(emptyList()).associateBy { it.id }
        val ids = (catalog.keys + runCatching { importer.listSavedIds() }.getOrDefault(emptyList())).distinct().sorted()
        val entries = ids.map { id -> catalog[id] ?: ProfileMetadata(id, id, ProfileMetadata.DEFAULT_PROTOCOL, false) }
        val specs = entries.mapNotNull { e -> runCatching { importer.loadSelfHostedSpec(e.id) }.getOrNull()?.let { e.id to it } }.toMap()
        return MyServersLogic.fromProfileMetadata(entries, specs, uiStore.activeCountryCode().orEmpty())
    }

    fun syncMyProfilesToUiStore() = uiStore.saveMyProfiles(loadMyServerItems().map(MyServersLogic::toServerItem))

    fun loadProbeConfigs(): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (item in loadMyServerItems()) {
            val raw = if (item.endpoint.isNotBlank()) "Endpoint = ${item.endpoint}"
            else runCatching { importer.open(item.id) }.getOrNull().orEmpty()
            if (raw.isNotBlank()) out[item.id] = raw
        }
        val activeCode = uiStore.activeCountryCode()?.trim().orEmpty()
        if (activeCode.isNotEmpty() && !out.containsKey(activeCode) && runCatching { gwStore.hasSecret(GatewaySecretKind.CACHED_CONFIG) }.getOrDefault(false)) {
            val bytes = runCatching { gwStore.getSecret(GatewaySecretKind.CACHED_CONFIG) }.getOrNull()
            val raw = try { bytes?.toString(Charsets.UTF_8).orEmpty() } finally { bytes?.fill(0) }
            val uapi = if (raw.isNotBlank()) runCatching { AwgCoreBridge.nativeProfileToUapi(raw, "") }.getOrNull().orEmpty() else ""
            val ep = uapi.lineSequence().firstOrNull { it.startsWith("endpoint=") }?.substringAfter('=')?.trim().orEmpty()
            if (ep.isNotEmpty()) out[activeCode] = "Endpoint = $ep"
        }
        return out
    }

    var onDispatchSubOp: SubOpDispatcher? = null
    var onSaveFile: ((suggestedName: String, content: String) -> Unit)? = null
    var onPickSshKey: (((String) -> Unit) -> Unit)? = null
    var onScanQr: (((String) -> Unit) -> Unit)? = null
    var onRefreshUi: (() -> Unit)? = null

    fun decodeQrFromUri(uri: Uri, onDecoded: (String?) -> Unit) = bgExec.execute {
        val text = runCatching {
            activity.contentResolver.openInputStream(uri)?.use { stream ->
                val img = ProfileImporter.bitmapToRgbaBounded(stream) ?: return@use null
                QrBitmapDecoder().decode(img.rgba, img.width, img.height)
            }
        }.getOrNull()
        main.post { onDecoded(text) }
    }

    fun isGatewaySubscriptionPayload(raw: String): Boolean {
        val trimmed = raw.trim()
        val json = when {
            trimmed.startsWith("vpn://", ignoreCase = true) ->
                runCatching { AwgCoreBridge.nativeDecodeVpnUri(trimmed) }.getOrNull()
                    ?: ProfileImporter.decodeVpnUriForLabel(trimmed)
                    ?: return false
            trimmed.startsWith("{") -> trimmed
            else -> return false
        }
        val obj = SettingsStore.parseObjectSafe(json)
        if (obj.isEmpty()) return false
        val version = (obj["config_version"] as? Number)?.toInt() ?: 0
        val authData = obj["auth_data"] as? Map<*, *>
        val apiKey = (authData?.get("api_key") as? String).orEmpty()
        val containers = obj["containers"] as? List<*>
        return version == 2 && apiKey.isNotBlank() && containers.isNullOrEmpty()
    }

    fun looksLikeSelfHostedOrWgPayload(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.contains("[Interface]", true) || trimmed.contains("[Peer]", true)) return true
        val decoded = when {
            trimmed.startsWith("vpn://", true) ->
                runCatching { AwgCoreBridge.nativeDecodeVpnUri(trimmed) }.getOrNull() ?: ProfileImporter.decodeVpnUriForLabel(trimmed)
            trimmed.startsWith("{") -> trimmed
            else -> null
        } ?: return false
        if (decoded.contains("[Interface]", true) || decoded.contains("[Peer]", true)) return true
        val obj = SettingsStore.parseObjectSafe(decoded)
        val containers = obj["containers"] as? List<*>
        return !containers.isNullOrEmpty()
    }

    fun isValidWgOrSelfHostedPayload(raw: String): Boolean =
        looksLikeSelfHostedOrWgPayload(raw) || runCatching { !AwgCoreBridge.nativeProfileToUapi(raw.trim(), "").isNullOrBlank() }.getOrDefault(false)

    fun looksLikeBareApiKeyToken(raw: String): Boolean {
        val t = raw.trim()
        return t.length in 16..256 && !t.contains("://") && t.all { it.isLetterOrDigit() || it in "-_.=" }
    }

    fun importFromPremiumQr(raw: String, onDone: () -> Unit): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) { toast(R.string.import_error_empty); return false }
        if (GatewayConfig.isBootstrapJson(trimmed)) return importRawConfig(trimmed, onDone)
        if (isGatewaySubscriptionPayload(trimmed)) {
            val dispatch = onDispatchSubOp ?: run { toast(R.string.import_error_invalid); return false }
            dispatch("sub-import-key", Bundle().apply { putString("key", trimmed) }) { ok, _, _ ->
                if (!ok) { toast(R.string.import_error_invalid); return@dispatch }
                dispatch("sub-refresh", Bundle()) { _, _, _ -> onDone() }
            }
            return true
        }
        if (isValidWgOrSelfHostedPayload(trimmed)) return importRawConfig(trimmed, onDone)
        toast(R.string.import_error_qr)
        return false
    }

    fun importRawConfig(raw: String, onDone: () -> Unit): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) { toast(R.string.import_error_empty); return false }
        if (GatewayConfig.isBootstrapJson(trimmed)) {
            val dispatch = onDispatchSubOp
            if (dispatch == null) { toast(R.string.import_error_invalid); return false }
            dispatch("sub-import-gateway", Bundle().apply { putString("gateway_json", trimmed) }) { ok, _, _ ->
                if (!ok) { toast(R.string.import_error_invalid); return@dispatch }
                toast(R.string.premium_mgr_gateway_ok)
                if (hasSubscriptionKey()) dispatch("sub-refresh", Bundle()) { _, _, _ -> onDone() } else onDone()
            }
            return true
        }
        if (isGatewaySubscriptionPayload(trimmed)) {
            val dispatch = onDispatchSubOp
            if (dispatch == null) { toast(R.string.import_error_invalid); return false }
            dispatch("sub-import-key", Bundle().apply { putString("key", trimmed) }) { ok, _, _ ->
                if (!ok) { toast(R.string.import_error_invalid); return@dispatch }
                dispatch("sub-refresh", Bundle()) { _, _, _ -> onDone() }
            }
            return true
        }
        return saveImported("imp-${(System.currentTimeMillis() and 0xFFFFFFFL).toString(16)}", trimmed.encodeToByteArray(), trimmed, onDone)
    }

    fun importFromUri(uri: Uri, isQr: Boolean, onDone: () -> Unit) = bgExec.execute {
        val res = runCatching {
            activity.contentResolver.openInputStream(uri)?.use { stream ->
                if (isQr) {
                    val img = ProfileImporter.bitmapToRgbaBounded(stream) ?: error("qr_decode")
                    QrBitmapDecoder().decode(img.rgba, img.width, img.height) ?: error("qr_decode")
                } else {
                    val out = ByteArrayOutputStream(); val buf = ByteArray(8192)
                    while (out.size() < FilesDirIpc.MAX_PAYLOAD_BYTES) {
                        val n = stream.read(buf, 0, minOf(buf.size, FilesDirIpc.MAX_PAYLOAD_BYTES - out.size()))
                        if (n <= 0) break; out.write(buf, 0, n)
                    }
                    out.toByteArray()
                }
            } ?: error("unreadable_uri")
        }
        main.post {
            res.onFailure { toast(if (isQr) R.string.import_error_qr else R.string.import_error_invalid) }.onSuccess { payload ->
                if (payload is String) importRawConfig(payload, onDone)
                else if (payload is ByteArray) {
                    val decoded = runCatching { payload.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
                    if (decoded != null && (isGatewaySubscriptionPayload(decoded) || GatewayConfig.isBootstrapJson(decoded))) {
                        importRawConfig(decoded, onDone)
                    } else {
                        val id = "imp-${(System.currentTimeMillis() and 0xFFFFFFFL).toString(16)}"
                        saveImported(id, payload, decoded, onDone)
                    }
                }
            }
        }
    }

    private fun saveImported(id: String, bytes: ByteArray, text: String?, onDone: () -> Unit): Boolean {
        val label = text?.let(ProfileImporter::extractDisplayLabel)?.ifBlank { id } ?: id
        val ok = runCatching {
            importer.importAuto(id, bytes)
            importer.saveMetadata(id, label, ProfileMetadata.DEFAULT_PROTOCOL, isSelfHosted = false)
            syncMyProfilesToUiStore()
        }.isSuccess
        if (ok) { toast(R.string.import_success, label); onDone() } else toast(R.string.import_error_invalid)
        return ok
    }

    fun wireServersMyActions(
        serversView: ServersPanelView,
        onOpenConfigPicker: () -> Unit,
        onOpenQrPicker: () -> Unit,
        onRefreshAll: () -> Unit,
        onOpenQrCamera: () -> Unit = onOpenQrPicker,
        onActivateRaw: (id: String, raw: String) -> Unit = { id, raw -> activateRawSwitch(id, raw) },
    ) {
        serversView.myActions = object : ServersPanelView.MyActions {
            override fun onImportRaw(raw: String) { importRawConfig(raw, onRefreshAll) }
            override fun onPickFile() = onOpenConfigPicker()
            override fun onPickQr() = onOpenQrPicker()
            override fun onScanCameraQr() = onOpenQrCamera()
            override fun onRunSelfHostedOp(reqJson: String) = AwgCoreBridge.nativeSelfHostedOp(reqJson, resolveNetHandle())
            override fun onSelfHostedSaved(result: SelfHostedOpResult, spec: SshServerSpec) {
                val id = "sh-${(System.currentTimeMillis() and 0xFFFFFFFL).toString(16)}"
                val label = spec.label.ifBlank { spec.host }.ifBlank { id }
                val ok = runCatching {
                    importer.saveSelfHostedSpec(id, result.serverProfileJson.ifBlank { MyServersLogic.encodeSpec(spec) })
                    if (result.clientVpnUri.isNotBlank()) importer.importAuto(id, result.clientVpnUri)
                    importer.saveMetadata(id, label, ProfileMetadata.DEFAULT_PROTOCOL, isSelfHosted = true); syncMyProfilesToUiStore()
                }.isSuccess
                if (ok) { toast(R.string.import_success, label); onRefreshAll() } else toast(R.string.import_error_invalid)
            }
            override fun onSelectMyServer(item: MyServerItem) {
                val raw = runCatching { importer.open(item.id) }.getOrNull()?.takeIf { it.isNotBlank() }
                if (raw == null) {
                    if (item.type == MyServerType.SELF_HOSTED) {
                        SelfHostedDialogs.showPeersDialog(
                            activity, item, bgExec, { req -> onRunSelfHostedOp(req) },
                            { prof -> onProfileUpdated(item.id, prof) }, { conf -> onConnectClientConf(conf) },
                            { id -> loadSshSpec(id) }, { n, c -> onSavePeerFile(n, c) },
                        )
                    } else toast(R.string.import_error_empty)
                    return
                }
                if (android.net.VpnService.prepare(activity) == null) {
                    uiStore.setActiveCountryCode(item.id); uiStore.setActiveProtocol(item.protocol)
                }
                onActivateRaw(item.id, raw)
            }
            override fun onDeleteMyServer(item: MyServerItem) {
                importer.deleteSavedProfile(item.id); if (uiStore.activeCountryCode() == item.id) uiStore.setActiveCountryCode(null)
                syncMyProfilesToUiStore(); onRefreshAll()
            }
            override fun onProfileUpdated(id: String, profileJson: String) { runCatching { importer.saveSelfHostedSpec(id, profileJson); syncMyProfilesToUiStore(); onRefreshAll() } }
            override fun onConnectClientConf(rawConfOrUri: String) {
                if (rawConfOrUri.isBlank()) return
                val sep = rawConfOrUri.indexOf('\n')
                val (targetId, payload) = if (rawConfOrUri.startsWith("AWG_BIND_ID:") && sep > 12) {
                    rawConfOrUri.substring(12, sep).trim() to rawConfOrUri.substring(sep + 1)
                } else {
                    "peer-${(System.currentTimeMillis() and 0xFFFFFL).toString(16)}" to rawConfOrUri
                }
                val valid = runCatching { !AwgCoreBridge.nativeProfileToUapi(payload, "").isNullOrBlank() }.getOrDefault(false)
                if (!valid) { toast(R.string.import_error_invalid); return }
                val inCatalog = runCatching { importer.loadCatalog().any { it.id == targetId } }.getOrDefault(false)
                val hadSpec = runCatching { importer.loadSelfHostedSpec(targetId) != null }.getOrDefault(false)
                val hadClient = targetId in runCatching { importer.listSavedIds() }.getOrDefault(emptyList())
                val prevRaw = if (hadClient) runCatching { importer.open(targetId) }.getOrNull() else null
                val saved = runCatching {
                    importer.importAuto(targetId, payload)
                    if (!targetId.startsWith("sh-")) {
                        val lbl = ProfileImporter.extractDisplayLabel(payload).ifBlank { targetId }
                        importer.saveMetadata(targetId, lbl, ProfileMetadata.DEFAULT_PROTOCOL, isSelfHosted = false)
                    }
                    syncMyProfilesToUiStore()
                }.isSuccess
                if (!saved) {
                    if (!hadClient && !inCatalog && !hadSpec && !targetId.startsWith("sh-")) runCatching { importer.deleteSavedProfile(targetId) }
                    else if (!hadClient) runCatching { importer.deleteClientConfigOnly(targetId) }
                    else if (prevRaw != null) runCatching { importer.importAuto(targetId, prevRaw) }
                    toast(R.string.import_error_invalid); return
                }
                if (android.net.VpnService.prepare(activity) == null) {
                    uiStore.setActiveCountryCode(targetId)
                    uiStore.setActiveProtocol(ProfileMetadata.DEFAULT_PROTOCOL)
                }
                onActivateRaw(targetId, payload)
            }
            override fun onSavePeerFile(suggestedName: String, content: String) { onSaveFile?.invoke(suggestedName, content) }
            override fun onPickSshKeyFile(onLoaded: (String) -> Unit) { onPickSshKey?.invoke(onLoaded) }
            override fun loadSshSpec(id: String) = runCatching { importer.loadSelfHostedSpec(id)?.let(MyServersLogic::decodeSpec) }.getOrNull()
        }
    }

    fun activateRawSwitch(id: String, raw: String) {
        if (VpnService.prepare(activity) != null) return
        val hasSaved = runCatching { !importer.open(id).isNullOrBlank() }.getOrDefault(false)
        activity.startForegroundService(Intent(activity, AwgVpnService::class.java).apply {
            action = AwgVpnService.ACTION_UI_SWITCH_COUNTRY
            putExtra(AwgVpnService.EXTRA_COUNTRY, id)
            if (hasSaved) putExtra(AwgVpnService.EXTRA_MY_PROFILE_ID, id)
            else putExtra(AwgVpnService.EXTRA_UAPI, raw)
        })
    }

    fun wireRoutesPanel(routesView: RoutesPanelView) {
        var lastApps = RoutesStore.load(activity).let { it.appMode to it.selectedApps }
        routesView.onApplyPolicy = { json ->
            val cur = RoutesStore.load(activity).let { it.appMode to it.selectedApps }
            val appsChanged = cur != lastApps
            lastApps = cur
            bgExec.execute { runCatching { AwgCoreBridge.nativePolicyConfigure(json) } }
            val st = VpnUiState.snapshot().state
            if (appsChanged && (st == VpnConnectionState.CONNECTED || st == VpnConnectionState.CONNECTING) && VpnService.prepare(activity) == null) {
                activity.startForegroundService(Intent(activity, AwgVpnService::class.java).apply { action = AwgVpnService.ACTION_UI_CONNECT })
            }
        }
        routesView.onProbeHorizon = {
            bgExec.execute {
                val resJson = runCatching {
                    dev.awg.suite.horizon.HorizonRuntime.evaluateLive(
                        activity,
                        autoHomeHorizon = true,
                        physicalNetHandle = resolveNetHandle(),
                    )
                }.getOrDefault("{}")
                val t = dev.awg.suite.horizon.HorizonRuntime.isTrustedJson(resJson)
                main.post { routesView.setHorizonTrusted(t) }
            }
            RoutesStore.load(activity).horizonTrusted
        }
    }

    fun wireProtectionPanel(protectionView: ProtectionPanelView) {
        protectionView.onApplyFilter = { st -> bgExec.execute { runCatching { FilterFeedUpdater.ensureFilterConfigured(activity, st, force = true) } } }
        protectionView.onApplyKillSwitch = { ks ->
            runCatching { android.util.Log.i("AWGCTRL", "kill_switch_sync enabled=$ks ok=${ProtectionStore.syncSystemKillSwitch(activity, ks)}") }
            bgExec.execute {
                val rs = RoutesStore.load(activity)
                val st = VpnUiState.snapshot().state
                val active = st == VpnConnectionState.CONNECTED || st == VpnConnectionState.CONNECTING
                val json = RoutesStore.buildPolicyJson(rs, ks, RoutesStore.buildUidMap(activity, rs), active, FilterFeedUpdater.loadRuEcosystemDomains(activity))
                RoutesStore.savePolicyJson(activity, json, rs.ruBypass); runCatching { AwgCoreBridge.nativePolicyConfigure(json) }
            }
            runCatching {
                activity.startForegroundService(Intent(activity, AwgVpnService::class.java).apply {
                    action = AwgVpnService.ACTION_KILL_SWITCH_CHANGED
                })
            }
        }
        protectionView.onApplyHttpsFilter = { enabled ->
            bgExec.execute {
                val dir = HttpsFilterStore.caDir(activity).absolutePath
                val cur = HttpsFilterStore.load(activity)
                if (enabled) {
                    val status = HttpsFilterStore.parseCaStatusJson(
                        runCatching { AwgCoreBridge.nativeHttpsCaEnsureJson(dir) }.getOrDefault("{}"),
                    )
                    HttpsFilterStore.save(activity, cur.copy(enabled = status.ok, caFingerprint = status.fingerprintSha256))
                    if (!status.ok) main.post { protectionView.refresh() }
                } else {
                    HttpsFilterStore.save(activity, cur.copy(enabled = false))
                }
            }
        }
        protectionView.onFetchStats = { runCatching { AwgCoreBridge.nativeFilterStatsJson() }.getOrDefault("{}") }
        protectionView.onFetchDnsLog = { runCatching { AwgCoreBridge.nativeFilterLogJson(128) }.getOrDefault("[]") }
        protectionView.onClearDnsLog = { runCatching { AwgCoreBridge.nativeFilterClear() } }
        protectionView.onUpdateFilters = { st ->
            val cm = activity.getSystemService(ConnectivityManager::class.java)
            val net = cm?.activeNetwork
            FilterFeedUpdater.updateAllFeeds(activity, net, st)
        }
    }

    fun wireSettingsPanel(
        settingsView: SettingsPanelView,
        dispatchSubOp: SubOpDispatcher,
        onLanguageChange: (String) -> Unit,
        onOpenDiagnostics: () -> Unit,
    ) {
        settingsView.premiumActions = object : PremiumKeySheet.Actions {
            override fun onImportKey(raw: String, callback: (Boolean, String) -> Unit) =
                dispatchSubOp("sub-import-key", Bundle().apply { putString("key", raw) }) { ok, _, r -> callback(ok, r) }
            override fun onRefreshInfo(callback: (Boolean, PremiumSummary?, String) -> Unit) =
                dispatchSubOp("sub-refresh", Bundle()) { ok, _, r ->
                    val summary = buildPremiumSummary()
                    if (!ok) callback(false, summary, r)
                    else callback(true, summary, "")
                }
            override fun onRenameSubscription(name: String, callback: (Boolean, String) -> Unit) {
                uiStore.setSubscriptionName(name)
                callback(true, "")
            }
            override fun onRenewalLink(callback: (Boolean, String) -> Unit) = subPayload("sub-renewal-link", "renewal_url", "empty_renewal_url", dispatchSubOp, callback)
            override fun onExportV2Key(callback: (Boolean, String) -> Unit) = subPayload("sub-export-key", "vpn_key", "export_failed", dispatchSubOp, callback)
            override fun onExportNativeConf(callback: (Boolean, String) -> Unit) = onExportNativeConfFor(targetCountry(), callback)
            override fun onExportNativeConfFor(countryCode: String, callback: (Boolean, String) -> Unit) {
                val c = countryCode.trim(); if (c.isEmpty()) { callback(false, "no_country_selected"); return }
                subPayload("sub-native-config", "native_config", "export_failed", dispatchSubOp, callback, Bundle().apply { putString("country", c) })
            }
            override fun onRevokeNativeConf(callback: (Boolean, String) -> Unit) = onRevokeNativeConfFor(targetCountry(), callback)
            override fun onRevokeNativeConfFor(countryCode: String, callback: (Boolean, String) -> Unit) {
                val c = countryCode.trim(); if (c.isEmpty()) { callback(false, "no_country_selected"); return }
                dispatchSubOp("sub-revoke-native-config", Bundle().apply { putString("country", c) }) { ok, _, r -> callback(ok, r) }
            }
            override fun onReloadApiConfig(callback: (Boolean, String) -> Unit) {
                if (isTunnelActive()) { callback(false, "vpn_active"); return }
                val c = targetCountry(); if (c.isEmpty()) { callback(false, "no_country_selected"); return }
                dispatchSubOp("sub-reload-config", Bundle().apply { putString("country", c) }) { ok, _, r -> callback(ok, r) }
            }
            override fun onRevokeThisDevice(callback: (Boolean, String) -> Unit) =
                dispatchSubOp("sub-revoke", Bundle().apply { uiStore.activeCountryCode()?.let { putString("country", it) } }) { ok, _, r -> callback(ok, r) }
            override fun onRevokeUuid(uuid: String, callback: (Boolean, String) -> Unit) = onRevokeSlot(uuid, uiStore.activeCountryCode().orEmpty(), false, callback)
            override fun onRevokeSlot(uuid: String, countryCode: String, isCurrent: Boolean, callback: (Boolean, String) -> Unit) {
                if (isCurrent) { onRevokeThisDevice(callback); return }
                if (uuid.isBlank()) { callback(false, "missing_uuid"); return }
                dispatchSubOp("sub-revoke-device", Bundle().apply { putString("uuid", uuid); if (countryCode.isNotBlank()) putString("country", countryCode) }) { ok, _, r -> callback(ok, r) }
            }
            override fun onDeleteSubscription(callback: (Boolean, String) -> Unit) =
                dispatchSubOp("sub-delete-subscription", Bundle()) { ok, _, r -> callback(ok, r) }
            override fun onSaveFile(suggestedName: String, content: String) { onSaveFile?.invoke(suggestedName, content) }
            override fun onScanQr(onResult: (String) -> Unit) {
                onScanQr?.invoke { raw ->
                    val t = raw.trim()
                    when {
                        GatewayConfig.isBootstrapJson(t) || isGatewaySubscriptionPayload(t) || looksLikeBareApiKeyToken(t) -> onResult(t)
                        isValidWgOrSelfHostedPayload(t) -> importRawConfig(t) { onRefreshUi?.invoke() }
                        else -> toast(R.string.import_error_qr)
                    }
                }
            }
            override fun isTunnelActive(): Boolean = VpnUiState.snapshot().state == VpnConnectionState.CONNECTED
        }
        settingsView.onFakeGpsToggle = { enabled ->
            val binder = SubCtrlHandler.sharedGeoBinder(activity)
            if (!enabled) {
                fakeGpsSetupStage = 0
                uiStore.setFakeGpsEnabled(false); binder.unbind(); renderSettings(settingsView, false)
            } else if (!isMockLocationAllowed()) {
                uiStore.setFakeGpsEnabled(false); binder.unbind(); renderSettings(settingsView, true)
                showFakeGpsSetupDialog(settingsView)
            } else {
                fakeGpsSetupStage = 0
                enableFakeGpsInternal(settingsView)
            }
        }
        settingsView.onProtocolClick = { bgExec.execute { val st = runCatching { AwgCoreBridge.nativeAwgWatchdogStatusJson() }.getOrDefault("{}"); main.post { DiagnosticsDialogs.showProtocolDialog(activity, st) } } }
        settingsView.onDiagnosticsClick = onOpenDiagnostics
        settingsView.onAboutClick = { DiagnosticsDialogs.showAboutDialog(activity) }
        settingsView.onLanguageSelect = onLanguageChange
    }

    fun openDiagnosticsDialog() = DiagnosticsDialogs.showDiagnosticsDialog(
        activity,
        onExplain = { t -> runCatching { AwgCoreBridge.nativePolicyExplain(t.ifBlank { "example.com" }, 443, 6, -1) }.getOrDefault("{}") },
        fetchStatusJson = { Triple(runCatching { AwgCoreBridge.nativeResolverStatusJson() }.getOrDefault("{}"), runCatching { AwgCoreBridge.nativeNetstackStatsJson() }.getOrDefault("{}"), runCatching { AwgCoreBridge.nativeFilterStatsJson() }.getOrDefault("{}")) },
        onOpenAudit = { openNetworkAuditDialog() },
    )

    fun buildAuditContext(): AuditContext {
        val snap = VpnUiState.snapshot()
        val activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
        val probeCfg = loadProbeConfigs()[activeCode].orEmpty()
        val epRaw = probeCfg.lineSequence().firstOrNull { it.trim().startsWith("Endpoint", true) }?.substringAfter('=')?.trim().orEmpty()
        val epHost = if (epRaw.startsWith("[")) epRaw.substringAfter('[').substringBefore(']') else epRaw.substringBeforeLast(':')
        val statusObj = SettingsStore.parseObjectSafe(runCatching { SubCtrlHandler.handle(activity, "sub-status") }.getOrDefault("{}"))
        val tz = java.util.TimeZone.getDefault()
        return AuditContext(
            vpnActive = snap.state == VpnConnectionState.CONNECTED, activeCode = activeCode, activeEndpointIp = epHost.trim(),
            ruBypass = RoutesStore.load(activity).ruBypass,
            fakeGpsActive = statusObj["geo_active"] == true, fakeGpsPlaceId = (statusObj["geo_place_id"] as? String).orEmpty(),
            tzId = tz.id, utcOffsetHours = tz.getOffset(System.currentTimeMillis()) / 3600000.0,
            localeTag = java.util.Locale.getDefault().toLanguageTag(),
            privateDnsMode = runCatching { android.provider.Settings.Global.getString(activity.contentResolver, "private_dns_mode")?.trim()?.lowercase(java.util.Locale.ROOT).orEmpty() }.getOrDefault(""),
            policyExplain = { t, p, pr, u -> AwgCoreBridge.nativePolicyExplain(t, p, pr, u) },
            profileAudit = { auditSavedProfiles(activity.filesDir, activeCode) },
        )
    }

    fun openNetworkAuditDialog() = NetworkAuditDialog.show(
        activity,
        { progress, onCancel -> NetworkAuditSuite.runLiveAudit(buildAuditContext(), progress, onRegisterCancel = onCancel) },
        onSaveFile,
    )

    companion object {
        fun auditSavedProfiles(filesDir: java.io.File, activeCode: String = ""): List<AuditItem> {
            val imp = ProfileImporter(FilesDirIpc.fromFilesDir(filesDir))
            val ipcDir = java.io.File(filesDir, "ipc")
            val catFile = java.io.File(ipcDir, "profile-catalog.json")
            val catBad = catFile.isFile && runCatching {
                val obj = dev.awg.suite.gateway.subscription.SubscriptionJson.parseObject(catFile.readText(Charsets.UTF_8))
                require(obj["profiles"] is List<*>)
            }.isFailure
            val listBad = ipcDir.isDirectory && ipcDir.list() == null
            val errs = ArrayList<AuditItem>()
            if (catBad) errs += AuditItem("prof_cat", "Profile Catalog", AuditStatus.WARN, "Unreadable catalog JSON")
            if (listBad) errs += AuditItem("prof_list", "Saved Profiles", AuditStatus.WARN, "Unreadable ipc directory")
            val catalog = if (catBad) emptyMap() else runCatching { imp.loadCatalog() }.getOrDefault(emptyList()).associateBy { it.id }
            val savedIds = if (listBad) emptyList() else runCatching { imp.listSavedIds() }.getOrDefault(emptyList())
            val ids = (catalog.keys + savedIds).distinct().sorted()
            val entries = ids.map { id -> catalog[id] ?: ProfileMetadata(id, id, ProfileMetadata.DEFAULT_PROTOCOL, false) }
            val badSpecs = HashSet<String>()
            val specs = HashMap<String, String>()
            entries.forEach { e ->
                runCatching { imp.loadSelfHostedSpec(e.id) }
                    .onSuccess { if (it != null) specs[e.id] = it }
                    .onFailure { badSpecs += e.id }
            }
            return errs + MyServersLogic.fromProfileMetadata(entries, specs, activeCode).map { item ->
                if (item.id in badSpecs) return@map AuditItem("prof_${item.id}", item.label, AuditStatus.FAIL, "Unreadable self-hosted spec")
                val raw = runCatching { imp.open(item.id) }.getOrNull().orEmpty()
                if (raw.isBlank()) AuditItem("prof_${item.id}", item.label, AuditStatus.WARN, "No local client config yet (${item.type.name})")
                else {
                    val uapi = runCatching { AwgCoreBridge.nativeProfileToUapi(raw, "") }.getOrNull().orEmpty()
                    val hasEp = uapi.contains("endpoint="); val hasCps = uapi.contains("jc=") && uapi.contains("s1=") && uapi.contains("h1=")
                    if (uapi.isBlank()) AuditItem("prof_${item.id}", item.label, AuditStatus.FAIL, "Invalid config syntax")
                    else AuditItem("prof_${item.id}", item.label, if (hasEp) AuditStatus.PASS else AuditStatus.WARN, "parsed=ok ep=$hasEp awg_cps=$hasCps")
                }
            }
        }
    }

    fun isMockLocationAllowed(): Boolean = runCatching {
        val aom = activity.getSystemService(AppOpsManager::class.java) ?: return@runCatching false
        aom.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_MOCK_LOCATION, Process.myUid(), activity.packageName) == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    fun isDeveloperOptionsEnabled(): Boolean = runCatching {
        Settings.Global.getInt(activity.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) != 0
    }.getOrDefault(false)

    fun syncFakeGpsWithSystem(settingsView: SettingsPanelView, autoEnableIfPending: Boolean) {
        val allowed = isMockLocationAllowed()
        if (uiStore.isFakeGpsEnabled() && !allowed) {
            fakeGpsSetupStage = 0
            uiStore.setFakeGpsEnabled(false)
            runCatching { SubCtrlHandler.sharedGeoBinder(activity).unbind() }
            renderSettings(settingsView, mockDenied = true)
            return
        }
        if (autoEnableIfPending && fakeGpsSetupStage > 0) {
            when {
                allowed -> {
                    fakeGpsSetupStage = 0
                    fakeGpsSetupDialog?.dismiss()
                    enableFakeGpsInternal(settingsView)
                }
                fakeGpsSetupStage == 1 && isDeveloperOptionsEnabled() -> {
                    showFakeGpsSetupDialog(settingsView)
                }
                else -> {
                    fakeGpsSetupStage = 0
                }
            }
        }
    }

    private fun enableFakeGpsInternal(settingsView: SettingsPanelView) {
        val binder = SubCtrlHandler.sharedGeoBinder(activity)
        val snap = VpnUiState.snapshot()
        val vpnState = snap.state
        val activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
        val place = if (vpnState == VpnConnectionState.CONNECTED || vpnState == VpnConnectionState.CONNECTING || vpnState == VpnConnectionState.RECONNECTING) {
            SubCtrlHandler.resolveGeoPlace(activity, activeCode)
        } else null
        if (place != null) {
            val bound = runCatching { binder.bindForPlace(place, SubCtrlHandler.loadGeoConfig(activity)) }.getOrNull()
            if (bound?.applied == true) {
                uiStore.setFakeGpsEnabled(true); renderSettings(settingsView, false)
            } else {
                binder.unbind()
                val denied = bound == null || bound.reason == "mock_location_denied"
                uiStore.setFakeGpsEnabled(false); renderSettings(settingsView, denied)
                if (denied) showFakeGpsSetupDialog(settingsView)
                else Toast.makeText(activity, bound.reason, Toast.LENGTH_SHORT).show()
            }
        } else {
            runCatching { binder.unbind() }
            val port = AndroidMockProviderPort(activity)
            val ok = runCatching { port.registerAll() }.getOrDefault(false)
            if (ok) runCatching { port.unregisterAll() }
            uiStore.setFakeGpsEnabled(ok); renderSettings(settingsView, !ok)
            if (!ok) showFakeGpsSetupDialog(settingsView)
        }
    }

    private fun showFakeGpsSetupDialog(settingsView: SettingsPanelView) {
        if (activity.isDestroyed || activity.isFinishing) return
        fakeGpsSetupDialog?.dismiss()
        val devOn = isDeveloperOptionsEnabled()
        val msgRes = if (devOn) R.string.fake_gps_setup_dev_msg else R.string.fake_gps_setup_about_msg
        val btnRes = if (devOn) R.string.fake_gps_setup_dev_btn else R.string.fake_gps_setup_about_btn
        val action = if (devOn) Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS else Settings.ACTION_DEVICE_INFO_SETTINGS
        fakeGpsSetupDialog = AmoledTheme.disableForceDark(
            AlertDialog.Builder(activity)
                .setTitle(R.string.fake_gps_setup_title)
                .setMessage(msgRes)
                .setPositiveButton(btnRes) { _, _ ->
                    fakeGpsSetupStage = if (devOn) 2 else 1
                    runCatching { activity.startActivity(Intent(action)) }
                        .onFailure { runCatching { activity.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
                }
                .setNegativeButton(R.string.common_close) { _, _ ->
                    fakeGpsSetupStage = 0
                    renderSettings(settingsView, mockDenied = false)
                }
                .setOnCancelListener { fakeGpsSetupStage = 0 }
                .show()
        )
    }

    fun renderSettings(settingsView: SettingsPanelView, mockDenied: Boolean = false) {
        val allowed = isMockLocationAllowed()
        val revoked = uiStore.isFakeGpsEnabled() && !allowed
        if (revoked) {
            uiStore.setFakeGpsEnabled(false)
            runCatching { SubCtrlHandler.sharedGeoBinder(activity).unbind() }
        }
        val obj = SettingsStore.parseObjectSafe(runCatching { SubCtrlHandler.handle(activity, "sub-status") }.getOrDefault("{}"))
        val geoBind = if (obj["geo_active"] == true && allowed) (obj["geo_place_id"] as? String).orEmpty() else ""
        settingsView.render(buildPremiumSummary(), SettingsStore.load(activity), uiStore.isFakeGpsEnabled() && allowed, geoBind, mockDenied || revoked)
    }

    fun hasSubscriptionKey(): Boolean = runCatching { gwStore.hasSecret(GatewaySecretKind.API_KEY) }.getOrDefault(false)

    fun purgeStaleSubscriptionIfNoKey(): Boolean {
        if (hasSubscriptionKey()) return false
        val hasStale = uiStore.loadServices().isNotEmpty() || uiStore.loadAccountInfo() != null || uiStore.subscriptionVpnKey() != null
        if (hasStale) {
            val savedIds = runCatching { importer.listSavedIds().toSet() }.getOrDefault(emptySet())
            uiStore.clearSubscriptionState(savedIds)
        }
        return true
    }

    fun buildPremiumSummary(infoJson: String = ""): PremiumSummary {
        val statusJson = runCatching { SubCtrlHandler.handle(activity, "sub-status") }.getOrDefault("{}")
        val gwCfg = runCatching { gwStore.loadBootstrap() }.getOrNull()
        val hasKey = hasSubscriptionKey()
        val infoObj = SettingsStore.parseObjectSafe(infoJson)
        val acct = if (hasKey) uiStore.loadAccountInfo() else null
        val selfUuid = uiStore.installationUuid()
        val (devSlots, countrySlots) = if (acct != null) SettingsStore.slotsFromIssuedConfigs(acct.issuedConfigs, selfUuid) else emptyList<DeviceSlot>() to emptyList<DeviceSlot>()
        val base = SettingsStore.parsePremiumSummary(
            statusJson, (infoObj["subscription_status"] as? String).orEmpty(), uiStore.subscriptionEndDate(),
            gwCfg != null, gwCfg?.gatewayEndpoint.orEmpty(), hasKey, selfUuid, infoJson,
        )
        return if (!hasKey) base else base.copy(
            devices = devSlots.ifEmpty { base.devices },
            countryConfigs = countrySlots,
            customName = uiStore.subscriptionName(),
            description = acct?.subscriptionDescription.orEmpty().ifBlank { uiStore.subscriptionDescription() },
            isRenewalAvailable = acct?.isRenewalAvailable == true,
            isInAppPurchase = acct?.isInAppPurchase == true,
            supportInfo = acct?.supportInfo ?: dev.awg.suite.gateway.subscription.SupportInfo(),
            availableCountries = uiStore.loadServices().map { it.code to ServersBindingLogic.localizedCountryName(it.code, it.countryName, it.countryCodeL10n) },
        )
    }

    private fun subPayload(cmd: String, key: String, emptyErr: String, dispatch: SubOpDispatcher, cb: (Boolean, String) -> Unit, extras: Bundle = Bundle()) =
        dispatch(cmd, extras) { ok, b, r -> val v = b?.getString(key).orEmpty(); cb(ok && v.isNotBlank(), v.ifBlank { r.ifBlank { emptyErr } }) }
    private fun targetCountry() = uiStore.activeCountryCode()?.takeIf { SubCtrlHandler.isValidCountryCode(it) } ?: uiStore.loadServices().firstOrNull()?.code.orEmpty()
    private fun toast(resId: Int, vararg args: Any) = Toast.makeText(activity, if (args.isEmpty()) activity.getString(resId) else activity.getString(resId, *args), Toast.LENGTH_SHORT).show()
}
