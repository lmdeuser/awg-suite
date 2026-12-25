package dev.awg.suite

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ResultReceiver
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import dev.awg.suite.ctrl.SubCtrlHandler
import dev.awg.suite.gateway.subscription.*
import dev.awg.suite.ui.*
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : Activity() {
    private val navState = BottomNavState(); private val mainHandler = Handler(Looper.getMainLooper())
    private val networkBusy = AtomicBoolean(false); private var pendingCaptchaCountry: String? = null
    private var pendingSwitchCountry: String? = null; private var pendingSwitchCaptcha: CaptchaSolution? = null
    private var pendingSwitchRaw: Pair<String, String>? = null
    private var pendingSwitchRawId: String = ""
    private var pendingSwitchRawProto: String = ""
    private var pendingSaveContent: String? = null
    private var pendingSshKeyCallback: ((String) -> Unit)? = null
    private var pendingQrScanCallback: ((String) -> Unit)? = null
    private var pendingQrTarget: String = ""
    private var pendingQrUri: String = ""
    private var inFlightQrUri: String = ""
    private var pendingQrPrefill: String = ""
    private var galleryQrSeq: Int = 0
    private var inFlightQrSeq: Int = 0
    private val sshExec by lazy { Executors.newSingleThreadExecutor() }
    private val isDebuggable by lazy { (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0 }
    private val isPreviewFixture: Boolean get() = isDebuggable && intent.getBooleanExtra("preview_fixture", false)
    private val uiStore by lazy { SubCtrlHandler.sharedUiStore(applicationContext) }
    private val flow by lazy { UiFlowCoordinator(this, uiStore) }
    private lateinit var homeView: HomePanelView; private lateinit var serversView: ServersPanelView
    private lateinit var routesView: RoutesPanelView; private lateinit var protectionView: ProtectionPanelView
    private lateinit var settingsView: SettingsPanelView; private lateinit var bannerView: TextView; private lateinit var bottomNav: BottomNavBar
    private lateinit var tabViews: Map<MainTab, View>
    private var lastLiveStateKey: String = ""
    private var cachedServers: List<ServerItem> = emptyList()
    private var waitingForPrivateDnsOff: Boolean = false
    private var privateDnsBannerShowing: Boolean = false
    private val vpnListener: (VpnStateSnapshot) -> Unit = { snap ->
        ui {
            val key = "${snap.state.name}|${snap.activeCountryCode}|${snap.errorReason}"
            if (key == lastLiveStateKey) renderTelemetryTick(snap) else renderLive()
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AmoledTheme.wrapLocale(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        actionBar?.hide(); window.statusBarColor = Color.BLACK; window.navigationBarColor = Color.BLACK
        window.decorView.isForceDarkAllowed = false
        val mp = ViewGroup.LayoutParams.MATCH_PARENT; val wc = ViewGroup.LayoutParams.WRAP_CONTENT
        homeView = HomePanelView(this).apply {
            onPowerClick = { if (!isPreviewFixture) handlePowerClick() }; onOpenServers = { selectTab(MainTab.SERVERS) }
            onRefreshSubscription = { if (!isPreviewFixture) refreshSubscription() }; onRevokeConfig = { if (!isPreviewFixture) revokeActiveConfig() }
            onMenuImport = { if (!isPreviewFixture) SelfHostedDialogs.showImportDialog(this@MainActivity, { flow.importRawConfig(it) { renderLive() } }, { launchPicker(REQ_PICK_CONFIG, "*/*") }, { launchPicker(REQ_PICK_QR, "image/*") }, { launchQrScanner() }) }
            onMenuAddSsh = { if (!isPreviewFixture) { val act = serversView.myActions; SelfHostedDialogs.showSshDialog(this@MainActivity, sshExec, { r -> act?.onRunSelfHostedOp(r) ?: "{}" }, { res, sp -> act?.onSelfHostedSaved(res, sp) }, act?.let { a -> { cb -> a.onPickSshKeyFile(cb) } }) } }
            onMenuDiagnostics = { if (!isPreviewFixture) flow.openDiagnosticsDialog() }
            onMenuAudit = { if (!isPreviewFixture) flow.openNetworkAuditDialog() }
        }
        serversView = ServersPanelView(this).apply {
            onRefreshClick = { if (!isPreviewFixture) { refreshSubscription(); triggerLatencyProbe(force = true, allowCountryAnchors = true) } }
            onSelectServer = { item ->
                if (!isPreviewFixture) {
                    val myItem = flow.loadMyServerItems().firstOrNull { it.id.equals(item.code, ignoreCase = true) }
                    if (item.isMyProfile || myItem != null) myItem?.let { serversView.myActions?.onSelectMyServer(it) }
                    else runServerSwitch(item.code)
                }
            }
            onToggleFavorite = { code -> if (!isPreviewFixture) { uiStore.toggleFavorite(code); renderLive() } }
            onManagePremiumClick = { if (!isPreviewFixture) settingsView.openPremiumSheet() }
        }
        routesView = RoutesPanelView(this); protectionView = ProtectionPanelView(this); settingsView = SettingsPanelView(this)
        flow.wireServersMyActions(serversView, { launchPicker(REQ_PICK_CONFIG, "*/*") }, { launchPicker(REQ_PICK_QR, "image/*") }, { renderLive() }, { launchQrScanner("general") }) { id, raw -> startRawSwitch(id, raw) }
        flow.onScanQr = { cb -> launchQrScanner("premium", cb) }
        flow.onRefreshUi = { renderLive() }
        flow.wireRoutesPanel(routesView); flow.wireProtectionPanel(protectionView)
        protectionView.onOpenAudit = { if (!isPreviewFixture) flow.openNetworkAuditDialog() }
        flow.wireSettingsPanel(settingsView, { cmd, ex, cb -> dispatchVpnSubOp("", 0, cmd, extras = ex, onResult = cb) }, { recreate() }, { flow.openDiagnosticsDialog() })
        flow.onDispatchSubOp = { cmd, ex, cb -> dispatchVpnSubOp(getString(R.string.servers_refresh_cd), R.string.servers_refresh_failed, cmd, extras = ex, onResult = cb) }
        flow.onSaveFile = { name, content ->
            pendingSaveContent = content
            runCatching {
                startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/plain").putExtra(Intent.EXTRA_TITLE, name), REQ_SAVE_FILE)
            }.onFailure {
                pendingSaveContent = null
                showBanner(getString(R.string.import_error_invalid), true)
            }
        }
        flow.onPickSshKey = { cb ->
            pendingSshKeyCallback = cb
            launchPicker(REQ_PICK_SSH_KEY, "*/*")
        }
        tabViews = mapOf(MainTab.HOME to homeView, MainTab.SERVERS to serversView, MainTab.ROUTES to routesView, MainTab.PROTECTION to protectionView, MainTab.SETTINGS to settingsView)
        bannerView = TextView(this).apply { visibility = View.GONE; textSize = 13f; gravity = Gravity.CENTER; setPadding(dp(14f), dp(8f), dp(14f), dp(8f)); setBackgroundColor(AmoledTheme.CARD_SURFACE) }
        bottomNav = BottomNavBar(this).apply { onSelectTab = { selectTab(it) } }
        val content = FrameLayout(this).apply { setBackgroundColor(AmoledTheme.BG_BLACK); tabViews.values.forEach { addView(it, FrameLayout.LayoutParams(mp, mp)) } }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(AmoledTheme.BG_BLACK)
            setOnApplyWindowInsetsListener { v, ins ->
                if (Build.VERSION.SDK_INT >= 30) {
                    val b = ins.getInsets(WindowInsets.Type.systemBars())
                    v.setPadding(b.left, b.top, b.right, b.bottom)
                } else {
                    @Suppress("DEPRECATION")
                    v.setPadding(ins.systemWindowInsetLeft, ins.systemWindowInsetTop, ins.systemWindowInsetRight, ins.systemWindowInsetBottom)
                }
                ins
            }
            addView(content, LinearLayout.LayoutParams(mp, 0, 1f)); addView(bannerView, LinearLayout.LayoutParams(mp, wc)); addView(bottomNav, LinearLayout.LayoutParams(mp, wc))
        }
        setContentView(root)
        val initialTab = if (savedInstanceState != null) {
            pendingQrTarget = savedInstanceState.getString(STATE_QR_TARGET, "").orEmpty()
            pendingQrUri = savedInstanceState.getString(STATE_QR_URI, "").orEmpty()
            pendingQrPrefill = savedInstanceState.getString(STATE_QR_PREFILL, "").orEmpty()
            pendingSwitchRawId = savedInstanceState.getString(STATE_SWITCH_RAW_ID, "").orEmpty()
            pendingSwitchRawProto = savedInstanceState.getString(STATE_SWITCH_RAW_PROTO, "").orEmpty()
            pendingSwitchCountry = savedInstanceState.getString(STATE_SWITCH_COUNTRY)
            pendingCaptchaCountry = savedInstanceState.getString(STATE_CAPTCHA_COUNTRY)
            flow.fakeGpsSetupStage = savedInstanceState.getInt(STATE_FAKE_GPS_STAGE, 0)
            waitingForPrivateDnsOff = savedInstanceState.getBoolean(STATE_PRIVATE_DNS_WAIT, false)
            MainTab.values().forEach { navState.saveScroll(it, savedInstanceState.getInt(STATE_SCROLL_PREFIX + it.name, 0)) }
            MainTab.values().firstOrNull { it.name == savedInstanceState.getString(STATE_TAB) } ?: MainTab.HOME
        } else (if (isDebuggable) parseTab(intent.getStringExtra("initial_tab")) else null) ?: MainTab.HOME
        selectTab(initialTab, saveCurrentScroll = false)
        if (isPreviewFixture) renderPreviewFixture() else { renderLive(); if (savedInstanceState == null) handleViewIntent(intent) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (isDebuggable) {
            parseTab(intent.getStringExtra("initial_tab"))?.let { selectTab(it, saveCurrentScroll = false) }
        }
        if (isPreviewFixture) {
            VpnUiState.removeListener(vpnListener)
            renderPreviewFixture()
        } else {
            VpnUiState.addListener(vpnListener)
            handleViewIntent(intent)
            renderLive()
        }
    }

    override fun onStart() {
        super.onStart()
        if (!isPreviewFixture) {
            VpnUiState.addListener(vpnListener); renderLive(); triggerLatencyProbe(force = false, allowCountryAnchors = false)
            if (pendingQrUri.isNotEmpty() && inFlightQrUri != pendingQrUri) {
                startGalleryQrDecode(android.net.Uri.parse(pendingQrUri), pendingQrTarget, pendingQrScanCallback)
            }
            if (pendingQrPrefill.isNotEmpty()) {
                val tok = pendingQrPrefill; pendingQrPrefill = ""
                settingsView.openPremiumSheet(tok)
            }
        }
    }
    override fun onResume() {
        super.onResume()
        if (!isPreviewFixture) {
            flow.syncFakeGpsWithSystem(settingsView, autoEnableIfPending = true)
            val snap = VpnUiState.snapshot()
            if (waitingForPrivateDnsOff && !isPrivateDnsBlocking()) {
                waitingForPrivateDnsOff = false
                clearPrivateDnsBanner()
                if (snap.state == VpnConnectionState.ERROR && snap.errorReason == "private_dns_required") {
                    handlePowerClick()
                }
            }
        }
    }
    override fun onStop() { if (!isPreviewFixture) VpnUiState.removeListener(vpnListener); super.onStop() }
    override fun onDestroy() {
        sshExec.shutdownNow()
        flow.shutdown()
        if (::serversView.isInitialized) serversView.shutdown()
        super.onDestroy()
    }
    override fun onSaveInstanceState(outState: Bundle) {
        scrollViewFor(navState.selectedTab)?.let { navState.saveScroll(navState.selectedTab, it.scrollY) }
        outState.putString(STATE_TAB, navState.selectedTab.name)
        outState.putString(STATE_QR_TARGET, pendingQrTarget)
        outState.putString(STATE_QR_URI, pendingQrUri)
        outState.putString(STATE_QR_PREFILL, pendingQrPrefill)
        outState.putString(STATE_SWITCH_RAW_ID, pendingSwitchRawId)
        outState.putString(STATE_SWITCH_RAW_PROTO, pendingSwitchRawProto)
        outState.putString(STATE_SWITCH_COUNTRY, pendingSwitchCountry)
        outState.putString(STATE_CAPTCHA_COUNTRY, pendingCaptchaCountry)
        outState.putInt(STATE_FAKE_GPS_STAGE, flow.fakeGpsSetupStage)
        outState.putBoolean(STATE_PRIVATE_DNS_WAIT, waitingForPrivateDnsOff)
        MainTab.values().forEach { outState.putInt(STATE_SCROLL_PREFIX + it.name, navState.scrollFor(it)) }
        super.onSaveInstanceState(outState)
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PREPARE) {
            val pendingCountry = pendingSwitchCountry; val pendingCaptcha = pendingSwitchCaptcha
            val hadRawIntent = pendingSwitchRaw != null || pendingSwitchRawId.isNotEmpty()
            val rawPair = pendingSwitchRaw ?: pendingSwitchRawId.takeIf { it.isNotEmpty() }?.let { id ->
                runCatching { dev.awg.suite.profile.ProfileImporter(dev.awg.suite.storage.FilesDirIpc.fromFilesDir(filesDir)).open(id) }
                    .getOrNull()?.takeIf { it.isNotBlank() }?.let { id to it }
            }
            val rawProto = pendingSwitchRawProto.ifBlank { dev.awg.suite.profile.ProfileMetadata.DEFAULT_PROTOCOL }
            pendingSwitchCountry = null; pendingSwitchCaptcha = null; pendingSwitchRaw = null; pendingSwitchRawId = ""; pendingSwitchRawProto = ""
            if (resultCode == RESULT_OK) {
                when {
                    rawPair != null -> {
                        val (rid, rraw) = rawPair
                        uiStore.setActiveCountryCode(rid); uiStore.setActiveProtocol(rawProto)
                        flow.activateRawSwitch(rid, rraw); selectTab(MainTab.HOME)
                    }
                    hadRawIntent -> showBanner(getString(R.string.servers_switch_failed), true)
                    !pendingCountry.isNullOrEmpty() -> runServerSwitch(pendingCountry, pendingCaptcha)
                    else -> startConnectService()
                }
            } else if (hadRawIntent || !pendingCountry.isNullOrEmpty()) {
                showBanner(getString(R.string.servers_switch_failed), true)
            }
        }
        if (requestCode == REQ_CAPTCHA) {
            val country = pendingCaptchaCountry; pendingCaptchaCountry = null
            val sol = if (resultCode == RESULT_OK) CaptchaActivity.solutionFromResult(data) else null
            if (sol != null && !country.isNullOrEmpty()) runServerSwitch(country, sol) else showBanner(getString(R.string.servers_switch_failed), true)
        }
        if (requestCode == REQ_PICK_CONFIG && resultCode == RESULT_OK) data?.data?.let { flow.importFromUri(it, isQr = false) { renderLive() } }
        if (requestCode == REQ_PICK_QR && resultCode == RESULT_OK) data?.data?.let { flow.importFromUri(it, isQr = true) { renderLive() } }
        if (requestCode == REQ_SCAN_QR) {
            val cb = pendingQrScanCallback; val target = pendingQrTarget
            pendingQrScanCallback = null
            if (resultCode == RESULT_OK && data != null) {
                val scanned = data.getStringExtra(QrScannerActivity.EXTRA_QR_TEXT)
                if (!scanned.isNullOrBlank()) {
                    pendingQrTarget = ""; pendingQrUri = ""
                    deliverQrPayload(scanned, target, cb)
                } else data.data?.let { uri ->
                    pendingQrUri = uri.toString()
                    startGalleryQrDecode(uri, target, cb)
                } ?: run { pendingQrTarget = ""; pendingQrUri = "" }
            } else {
                pendingQrTarget = ""; pendingQrUri = ""
            }
        }
        if (requestCode == REQ_SAVE_FILE) {
            val payload = pendingSaveContent; pendingSaveContent = null
            if (resultCode == RESULT_OK && payload != null) data?.data?.let { uri ->
                runCatching { contentResolver.openOutputStream(uri)?.use { it.write(payload.toByteArray(Charsets.UTF_8)) } }
            }
        }
        if (requestCode == REQ_PICK_SSH_KEY) {
            val cb = pendingSshKeyCallback; pendingSshKeyCallback = null
            if (resultCode == RESULT_OK && cb != null) data?.data?.let { uri ->
                val text = runCatching {
                    contentResolver.openInputStream(uri)?.use { ins ->
                        val buf = ByteArray(65536)
                        val out = java.io.ByteArrayOutputStream()
                        var total = 0
                        while (total < 65536) {
                            val n = ins.read(buf, 0, minOf(buf.size, 65536 - total))
                            if (n <= 0) break
                            out.write(buf, 0, n); total += n
                        }
                        out.toByteArray().toString(Charsets.UTF_8)
                    }
                }.getOrNull()
                if (!text.isNullOrBlank()) cb(text)
            }
        }
    }

    private fun selectTab(tab: MainTab, saveCurrentScroll: Boolean = true) {
        if (saveCurrentScroll) scrollViewFor(navState.selectedTab)?.let { navState.saveScroll(navState.selectedTab, it.scrollY) }
        navState.select(tab)
        tabViews.forEach { (t, v) -> v.visibility = if (t == tab) View.VISIBLE else View.GONE }
        bottomNav.setSelectedTab(tab)
        scrollViewFor(tab)?.let { sv -> sv.post { sv.scrollTo(0, navState.scrollFor(tab)) } }
        if (!isPreviewFixture && (tab == MainTab.SERVERS || tab == MainTab.HOME)) triggerLatencyProbe(force = false, allowCountryAnchors = tab == MainTab.SERVERS)
    }
    private fun triggerLatencyProbe(force: Boolean, allowCountryAnchors: Boolean) {
        val servers = (if (flow.hasSubscriptionKey()) uiStore.loadServices() else emptyList()) + uiStore.loadMyProfiles()
        if (servers.isEmpty()) return
        val nh = flow.resolveNetHandle()
        LatencyProber.probeAsync(uiStore, servers, { flow.loadProbeConfigs() }, nh, force = force, allowCountryAnchors = allowCountryAnchors) { ui { renderLive() } }
    }

    private fun renderPreviewFixture() {
        homeView.render(HomeBindingLogic.previewFixture()); serversView.render(SubscriptionUiStore.previewFixtureServers(), "NL", emptySet())
        routesView.render(RoutesState(
            appMode = AppRouteMode.BYPASS_SELECTED, selectedApps = (1..12).map { "app.pkg.$it" }.toSet(),
            domainRules = (1..27).map { "d$it.example" }, ruBypass = true,
            ipRules = (1..6).map { "10.0.$it.0/24" }, homeBypass = true, horizonTrusted = true,
        ))
        protectionView.renderPreview(FilterStatsSnapshot(
            blockedToday = 1248L, totalQueries = 6912L,
            hourlyBlocked = listOf(14L, 10L, 8L, 6L, 12L, 22L, 38L, 58L, 82L, 96L, 72L, 64L, 70L, 78L, 62L, 50L, 58L, 72L, 88L, 102L, 78L, 48L, 36L, 24L),
        ))
        settingsView.render(PremiumSummary(PremiumStatus.ACTIVE, 3, 7, "NL", "AWG 3.1", "2027-01-01", "2027-01-01", true, "gw.amnezia.org", true), SettingsPrefs(), false, "nl-ams (preview)")
    }
    private fun renderTelemetryTick(snap: VpnStateSnapshot) {
        val activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
        homeView.render(HomeBindingLogic.fromLive(snap, cachedServers.firstOrNull { it.code.equals(activeCode, ignoreCase = true) }))
        if (navState.selectedTab == MainTab.PROTECTION) protectionView.refreshStatsOnly()
    }
    private fun renderLive() {
        val noKey = flow.purgeStaleSubscriptionIfNoKey()
        val snap = VpnUiState.snapshot()
        lastLiveStateKey = "${snap.state.name}|${snap.activeCountryCode}|${snap.errorReason}"
        val subServers = if (noKey) emptyList() else uiStore.loadServices()
        val servers = subServers + uiStore.loadMyProfiles()
        cachedServers = servers
        val activeCode = snap.activeCountryCode.ifBlank { uiStore.activeCountryCode().orEmpty() }
        homeView.render(HomeBindingLogic.fromLive(snap, servers.firstOrNull { it.code.equals(activeCode, ignoreCase = true) }))
        serversView.setSubscriptionInfo(!noKey, uiStore.subscriptionName())
        serversView.render(servers, activeCode, uiStore.favorites()); serversView.setMyServers(flow.loadMyServerItems(), activeCode)
        routesView.render(RoutesStore.load(this)); protectionView.refresh(); flow.renderSettings(settingsView)
        if (snap.state == VpnConnectionState.ERROR && snap.errorReason == "private_dns_required") {
            privateDnsBannerShowing = true
            showBanner(getString(R.string.banner_private_dns_action), true) {
                waitingForPrivateDnsOff = true
                runCatching { startActivity(Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS)) }
            }
        } else if (privateDnsBannerShowing || waitingForPrivateDnsOff) {
            waitingForPrivateDnsOff = false
            clearPrivateDnsBanner()
        }
    }
    private fun clearPrivateDnsBanner() {
        if (privateDnsBannerShowing) {
            privateDnsBannerShowing = false
            bannerView.visibility = View.GONE
            bannerView.setOnClickListener(null)
            bannerView.isClickable = false
        }
    }
    private fun isPrivateDnsBlocking(): Boolean = runCatching {
        android.provider.Settings.Global.getString(contentResolver, "private_dns_mode")?.trim()?.equals("hostname", ignoreCase = true) == true
    }.getOrDefault(false)
    private fun handlePowerClick() {
        val st = VpnUiState.snapshot().state
        if (st == VpnConnectionState.CONNECTED || st == VpnConnectionState.CONNECTING || st == VpnConnectionState.RECONNECTING) {
            waitingForPrivateDnsOff = false
            clearPrivateDnsBanner()
            startForegroundService(Intent(this, AwgVpnService::class.java).setAction(AwgVpnService.ACTION_UI_DISCONNECT)); return
        }
        pendingSwitchCountry = null; pendingSwitchCaptcha = null
        VpnService.prepare(this)?.let { startActivityForResult(it, REQ_VPN_PREPARE) } ?: startConnectService()
    }
    private fun startConnectService() = startForegroundService(Intent(this, AwgVpnService::class.java).apply {
        action = AwgVpnService.ACTION_UI_CONNECT; putExtra(AwgVpnService.EXTRA_COUNTRY, uiStore.activeCountryCode().orEmpty())
    })

    private fun dispatchVpnSubOp(
        pendingMsg: String, failRes: Int, cmd: String, country: String = "", captcha: CaptchaSolution? = null,
        extras: Bundle = Bundle(), onResult: (ok: Boolean, data: Bundle?, reason: String) -> Unit = { _, _, _ -> },
    ) {
        if (cmd == "sub-switch") {
            VpnService.prepare(this)?.let { prepIntent ->
                pendingSwitchCountry = country; pendingSwitchCaptcha = captcha; pendingSwitchRaw = null
                startActivityForResult(prepIntent, REQ_VPN_PREPARE); return
            }
        }
        if (!networkBusy.compareAndSet(false, true)) { onResult(false, null, "busy"); return }
        if (pendingMsg.isNotEmpty()) showBanner(pendingMsg, false)
        val rr = object : ResultReceiver(mainHandler) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                networkBusy.set(false); if (isDestroyed) return
                val ok = resultCode == 0 && (resultData?.getBoolean("ok", true) == true)
                if (ok) { renderLive(); onResult(true, resultData, ""); return }
                val cid = resultData?.getString("captcha_id").orEmpty(); val cimg = resultData?.getString("captcha_image").orEmpty()
                if (cid.isNotEmpty() && cimg.isNotEmpty()) {
                    val ch = CaptchaChallenge(cid, cimg, resultData?.getString("captcha_hint").orEmpty())
                    bannerView.visibility = View.GONE; pendingCaptchaCountry = country
                    startActivityForResult(CaptchaActivity.createIntent(this@MainActivity, ch), REQ_CAPTCHA)
                    onResult(false, resultData, "captcha_required"); return
                }
                val reason = resultData?.getString("reason").orEmpty().ifBlank { "unknown_error" }
                if (failRes != 0) showBanner("${getString(failRes)} ($reason)", true)
                renderLive(); onResult(false, resultData, reason)
            }
        }
        val svcIntent = Intent(this, AwgVpnService::class.java).apply {
            putExtras(extras); action = AwgVpnService.ACTION_SUB_OP
            putExtra(AwgVpnService.EXTRA_RESULT_RECEIVER, rr); putExtra("sub_cmd", cmd)
            if (country.isNotEmpty()) putExtra("country", country); putExtra("geo_enable", cmd == "sub-switch" && uiStore.isFakeGpsEnabled())
            if (captcha != null) { putExtra("captcha_id", captcha.captchaId); putExtra("captcha_answer", captcha.answer) }
        }
        try { startForegroundService(svcIntent) } catch (t: RuntimeException) {
            networkBusy.set(false)
            val err = t.message ?: t.javaClass.simpleName
            if (failRes != 0) showBanner("${getString(failRes)} ($err)", true)
            onResult(false, null, err)
        }
    }
    private fun runServerSwitch(country: String, captcha: CaptchaSolution? = null) =
        dispatchVpnSubOp(getString(R.string.servers_switching), R.string.servers_switch_failed, "sub-switch", country, captcha) { ok, _, _ ->
            if (ok) { bannerView.visibility = View.GONE; selectTab(MainTab.HOME) }
        }
    private fun refreshSubscription() =
        dispatchVpnSubOp(getString(R.string.servers_refresh_cd), R.string.servers_refresh_failed, "sub-refresh") { ok, _, _ ->
            if (ok) showBanner(getString(R.string.servers_refreshed), false)
        }
    private fun revokeActiveConfig() {
        val target = uiStore.activeCountryCode().orEmpty(); if (target.isEmpty()) return
        dispatchVpnSubOp(getString(R.string.home_menu_revoke), R.string.servers_switch_failed, "sub-revoke", target) { ok, _, _ ->
            if (ok) bannerView.visibility = View.GONE
        }
    }
    private fun startRawSwitch(id: String, raw: String) {
        VpnService.prepare(this)?.let { prep ->
            pendingSwitchRaw = id to raw; pendingSwitchRawId = id
            pendingSwitchRawProto = flow.loadMyServerItems().firstOrNull { it.id == id }?.protocol ?: dev.awg.suite.profile.ProfileMetadata.DEFAULT_PROTOCOL
            pendingSwitchCountry = null; pendingSwitchCaptcha = null
            startActivityForResult(prep, REQ_VPN_PREPARE); return
        }
        flow.activateRawSwitch(id, raw); selectTab(MainTab.HOME)
    }
    private fun handleViewIntent(i: Intent?) {
        if (i?.action != Intent.ACTION_VIEW) return
        if ((i.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return
        val uri = i.data ?: return
        setIntent(Intent(this, MainActivity::class.java))
        if (uri.scheme.equals("vpn", ignoreCase = true)) flow.importRawConfig(uri.toString()) { selectTab(MainTab.SERVERS); renderLive() }
        else flow.importFromUri(uri, isQr = false) { selectTab(MainTab.SERVERS); renderLive() }
    }
    private fun deliverQrPayload(raw: String, target: String, cb: ((String) -> Unit)?) {
        if (isDestroyed || isFinishing) return
        when {
            cb != null -> cb(raw)
            target == "premium" -> {
                if (dev.awg.suite.gateway.GatewayConfig.isBootstrapJson(raw) || flow.isGatewaySubscriptionPayload(raw) || flow.isValidWgOrSelfHostedPayload(raw)) flow.importFromPremiumQr(raw) { renderLive() }
                else if (flow.looksLikeBareApiKeyToken(raw)) settingsView.openPremiumSheet(raw.trim())
                else showBanner(getString(R.string.import_error_qr), true)
            }
            else -> flow.importRawConfig(raw) { selectTab(MainTab.SERVERS); renderLive() }
        }
    }
    private fun startGalleryQrDecode(uri: android.net.Uri, target: String, cb: ((String) -> Unit)?) {
        val uriStr = uri.toString()
        val seq = ++galleryQrSeq
        inFlightQrUri = uriStr; inFlightQrSeq = seq
        flow.decodeQrFromUri(uri) { decoded ->
            if (inFlightQrSeq != seq || pendingQrUri != uriStr) return@decodeQrFromUri
            inFlightQrUri = ""; inFlightQrSeq = 0
            if (isDestroyed || isFinishing) return@decodeQrFromUri
            pendingQrUri = ""; pendingQrTarget = ""
            if (decoded.isNullOrBlank()) showBanner(getString(R.string.import_error_qr), true)
            else deliverQrPayload(decoded, target, cb)
        }
    }
    private fun launchQrScanner(target: String = "general", onResult: ((String) -> Unit)? = null) {
        pendingQrTarget = target; pendingQrUri = ""; pendingQrScanCallback = onResult
        startActivityForResult(Intent(this, QrScannerActivity::class.java), REQ_SCAN_QR)
    }
    private fun launchPicker(reqCode: Int, mime: String) {
        runCatching {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(mime), reqCode)
        }.onFailure { showBanner(getString(R.string.import_error_invalid), true) }
    }
    private fun ui(block: () -> Unit) { mainHandler.post { if (!isDestroyed) block() } }
    private fun showBanner(msg: String, isError: Boolean, onClick: (() -> Unit)? = null) {
        bannerView.text = msg
        bannerView.setTextColor(if (isError) AmoledTheme.RED_ERROR else AmoledTheme.MINT)
        bannerView.visibility = View.VISIBLE
        bannerView.isClickable = onClick != null
        bannerView.setOnClickListener(onClick?.let { cb -> View.OnClickListener { cb() } })
    }
    private fun scrollViewFor(tab: MainTab): ScrollView? = (tabViews[tab] as? ScrollView) ?: (tabViews[tab] as? ViewGroup)?.let { vg -> (0 until vg.childCount).map { vg.getChildAt(it) }.filterIsInstance<ScrollView>().firstOrNull() }
    private fun parseTab(raw: String?) = MainTab.values().firstOrNull { it.name.equals(raw?.trim(), ignoreCase = true) }
    private fun dp(v: Float): Int = AmoledTheme.dp(this, v)
    companion object { private const val REQ_VPN_PREPARE = 1001; private const val REQ_CAPTCHA = 1002; private const val REQ_PICK_CONFIG = 1003; private const val REQ_PICK_QR = 1004; private const val REQ_SAVE_FILE = 1005; private const val REQ_PICK_SSH_KEY = 1006; private const val REQ_SCAN_QR = 1007; private const val STATE_TAB = "selected_tab"; private const val STATE_QR_TARGET = "qr_target"; private const val STATE_QR_URI = "qr_uri"; private const val STATE_QR_PREFILL = "qr_prefill"; private const val STATE_SWITCH_RAW_ID = "switch_raw_id"; private const val STATE_SWITCH_RAW_PROTO = "switch_raw_proto"; private const val STATE_SWITCH_COUNTRY = "switch_country"; private const val STATE_CAPTCHA_COUNTRY = "captcha_country"; private const val STATE_FAKE_GPS_STAGE = "fake_gps_stage"; private const val STATE_PRIVATE_DNS_WAIT = "private_dns_wait"; private const val STATE_SCROLL_PREFIX = "scroll_" }
}
