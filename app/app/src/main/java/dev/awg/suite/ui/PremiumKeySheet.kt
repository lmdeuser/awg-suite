package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R

object PremiumKeySheet {
    interface Actions {
        fun onImportKey(raw: String, callback: (ok: Boolean, message: String) -> Unit)
        fun onRefreshInfo(callback: (ok: Boolean, summary: PremiumSummary?, message: String) -> Unit)
        fun onRenameSubscription(name: String, callback: (ok: Boolean, message: String) -> Unit) = callback(false, "unsupported")
        fun onRenewalLink(callback: (ok: Boolean, urlOrError: String) -> Unit)
        fun onExportV2Key(callback: (ok: Boolean, keyOrError: String) -> Unit)
        fun onExportNativeConf(callback: (ok: Boolean, confOrError: String) -> Unit) = callback(false, "unsupported")
        fun onExportNativeConfFor(countryCode: String, callback: (ok: Boolean, confOrError: String) -> Unit) = onExportNativeConf(callback)
        fun onRevokeNativeConf(callback: (ok: Boolean, message: String) -> Unit) = callback(false, "unsupported")
        fun onRevokeNativeConfFor(countryCode: String, callback: (ok: Boolean, message: String) -> Unit) = onRevokeNativeConf(callback)
        fun onReloadApiConfig(callback: (ok: Boolean, message: String) -> Unit) = callback(false, "unsupported")
        fun onRevokeThisDevice(callback: (ok: Boolean, message: String) -> Unit)
        fun onRevokeUuid(uuid: String, callback: (ok: Boolean, message: String) -> Unit) = callback(false, "unsupported")
        fun onRevokeSlot(uuid: String, countryCode: String, isCurrent: Boolean, callback: (ok: Boolean, message: String) -> Unit) = onRevokeUuid(uuid, callback)
        fun onDeleteSubscription(callback: (ok: Boolean, message: String) -> Unit) = callback(false, "unsupported")
        fun onSaveFile(suggestedName: String, content: String) = Unit
        fun onScanQr(onResult: (String) -> Unit) = Unit
        fun isTunnelActive(): Boolean = false
    }

    private val main = Handler(Looper.getMainLooper())
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    fun show(ctx: Context, initial: PremiumSummary, actions: Actions, prefillKey: String = "", onUpdated: (PremiumSummary) -> Unit = {}) {
        fun lp(top: Float = 0f) = LinearLayout.LayoutParams(mp, wc).apply { if (top > 0f) topMargin = dp(ctx, top) }
        fun tv(sz: Float, col: Int, bold: Boolean = false) = TextView(ctx).apply { textSize = sz; setTextColor(col); if (bold) typeface = Typeface.DEFAULT_BOLD }
        val nameTv = tv(14.5f, AmoledTheme.TEXT_PRIMARY, true)
        val descTv = tv(12f, AmoledTheme.TEXT_SECONDARY)
        val badgeTv = tv(12f, AmoledTheme.MINT, true).apply { setPadding(dp(ctx, 10f), dp(ctx, 4f), dp(ctx, 10f), dp(ctx, 4f)) }
        val quotaTv = tv(14f, AmoledTheme.TEXT_PRIMARY, true); val expTv = tv(12.5f, AmoledTheme.TEXT_SECONDARY)
        val gwTv = tv(12.5f, AmoledTheme.TEXT_SECONDARY); val statusTv = tv(12.5f, AmoledTheme.TEXT_SECONDARY).apply { visibility = View.GONE }
        val prog = ProgressBar(ctx).apply { visibility = View.GONE }
        val outBox = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; visibility = View.GONE; setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        }
        val outTv = tv(12f, AmoledTheme.TEXT_PRIMARY).apply { setTextIsSelectable(true) }
        var outPayload = ""; var outFileName = "amnezia-key.vpn"
        var current = initial
        val copyOutBtn = btn(ctx, R.string.peers_copy_uri) { copyText(ctx, "awg_premium", outPayload) }
        val shareOutBtn = btn(ctx, R.string.peers_share) {
            runCatching { ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, outPayload), ctx.getString(R.string.peers_share))) }
        }
        val saveOutBtn = btn(ctx, R.string.premium_mgr_save_file) { actions.onSaveFile(outFileName, outPayload) }
        val qrOutBtn = btn(ctx, R.string.premium_mgr_show_qr) { showQrDialog(ctx, outPayload) }
        outBox.addView(outTv)
        outBox.addView(LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; addView(copyOutBtn, LinearLayout.LayoutParams(0, wc, 1f))
            addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 6f), 1)); addView(shareOutBtn, LinearLayout.LayoutParams(0, wc, 1f))
        }, lp(6f))
        outBox.addView(LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; addView(saveOutBtn, LinearLayout.LayoutParams(0, wc, 1f))
            addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 6f), 1)); addView(qrOutBtn, LinearLayout.LayoutParams(0, wc, 1f))
        }, lp(6f))
        val devicesBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val routerBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val supportBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val keyIn = input(ctx, R.string.premium_mgr_import_hint, true).apply { if (prefillKey.isNotBlank()) setText(prefillKey) }
        val renewBtn = btn(ctx, R.string.premium_mgr_renew_browser, accent = true) {}
        lateinit var dlg: AlertDialog
        lateinit var renderSummary: (PremiumSummary) -> Unit
        fun runBg(fileName: String = "amnezia-key.vpn", showQr: Boolean = false, onPayload: ((String) -> Unit)? = null, copyRes: Int = R.string.peers_copy_uri, refreshAfter: Boolean = false, task: ((Boolean, String) -> Unit) -> Unit) {
            prog.visibility = View.VISIBLE; statusTv.visibility = View.GONE
            Thread {
                task { ok, msg ->
                    main.post {
                        if (!dlg.isShowing) return@post
                        prog.visibility = View.GONE; statusTv.visibility = View.VISIBLE
                        if (ok) {
                            statusTv.setTextColor(AmoledTheme.MINT); statusTv.text = ctx.getString(R.string.premium_mgr_action_done)
                            if (onPayload != null && msg.isNotBlank()) {
                                outPayload = msg; outFileName = fileName; outTv.text = msg
                                copyOutBtn.text = ctx.getString(copyRes); qrOutBtn.visibility = if (showQr) View.VISIBLE else View.GONE
                                outBox.visibility = View.VISIBLE; onPayload(msg)
                            }
                            if (refreshAfter) actions.onRefreshInfo { rOk, next, _ -> if (next != null && (rOk || !next.hasKey)) main.post { if (dlg.isShowing) { renderSummary(next); onUpdated(next) } } }
                        } else {
                            statusTv.setTextColor(AmoledTheme.RED_ERROR)
                            statusTv.text = ctx.getString(R.string.premium_mgr_action_failed, msg.ifBlank { "error" })
                        }
                    }
                }
            }.start()
        }
        renderSummary = { s ->
            current = s
            val (labelRes, fg, bg, border) = when (s.status) {
                PremiumStatus.ACTIVE -> Quad(R.string.settings_premium_active, AmoledTheme.MINT, AmoledTheme.MINT_DARK_FILL, AmoledTheme.MINT)
                PremiumStatus.EXPIRING -> Quad(R.string.settings_premium_expiring, AmoledTheme.AMBER, AmoledTheme.BG_BLACK, AmoledTheme.AMBER)
                PremiumStatus.EXPIRED -> Quad(R.string.settings_premium_expired, AmoledTheme.RED_ERROR, AmoledTheme.BG_BLACK, AmoledTheme.RED_ERROR)
                PremiumStatus.NONE -> Quad(R.string.settings_premium_none, AmoledTheme.TEXT_SECONDARY, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER)
            }
            nameTv.text = s.customName.ifBlank { ctx.getString(R.string.settings_premium_title) }
            descTv.text = s.description; descTv.visibility = if (s.description.isNotBlank()) View.VISIBLE else View.GONE
            badgeTv.text = ctx.getString(labelRes); badgeTv.setTextColor(fg); badgeTv.background = AmoledTheme.cardDrawable(ctx, bg, border, 8f, 1f)
            quotaTv.text = if (s.hasKey) ctx.getString(R.string.settings_premium_devices_fmt, s.activeDevices, s.maxDevices) else ctx.getString(R.string.premium_mgr_not_connected)
            expTv.text = ctx.getString(R.string.premium_mgr_expires_fmt, s.endDate.ifBlank { s.expiresAt }.ifBlank { "-" })
            val gwState = ctx.getString(if (s.gatewayConfigured) R.string.premium_mgr_gateway_ok else R.string.premium_mgr_gateway_none)
            gwTv.text = "${ctx.getString(R.string.premium_mgr_gateway_label)}: ${s.gatewayUrl.ifBlank { "gw.amnezia.org" }} ($gwState)"
            renewBtn.visibility = if (s.hasKey && s.isRenewalAvailable && !s.isInAppPurchase) View.VISIBLE else View.GONE
            devicesBox.removeAllViews()
            if (s.devices.isEmpty()) devicesBox.addView(tv(12.5f, AmoledTheme.TEXT_SECONDARY).apply { text = ctx.getString(R.string.premium_mgr_devices_empty) })
            else s.devices.forEach { dev ->
                val label = dev.name.ifBlank { dev.platform.ifBlank { dev.uuid } } + (if (dev.isCurrent) " [this]" else "") + (if (dev.serverCountryCode.isNotBlank()) " - ${dev.serverCountryCode}" else "")
                val row = LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setPadding(0, dp(ctx, 4f), 0, dp(ctx, 4f))
                    addView(LinearLayout(ctx).apply {
                        orientation = LinearLayout.VERTICAL
                        addView(tv(12.5f, if (dev.isCurrent) AmoledTheme.MINT else AmoledTheme.TEXT_PRIMARY, dev.isCurrent).apply { text = label; maxLines = 1; ellipsize = TextUtils.TruncateAt.END })
                        addView(tv(11f, AmoledTheme.TEXT_SECONDARY).apply { text = dev.uuid + (if (dev.lastDownloaded.isNotBlank()) "  ${dev.lastDownloaded}" else ""); maxLines = 1; ellipsize = TextUtils.TruncateAt.MIDDLE })
                    }, LinearLayout.LayoutParams(0, wc, 1f))
                    addView(btn(ctx, R.string.premium_mgr_unlink_device, fg = AmoledTheme.RED_ERROR) {
                        if (dev.isCurrent && actions.isTunnelActive()) {
                            Toast.makeText(ctx, R.string.premium_mgr_unlink_active_blocked, Toast.LENGTH_SHORT).show(); return@btn
                        }
                        AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setMessage(ctx.getString(R.string.premium_mgr_unlink_confirm, label))
                            .setPositiveButton(R.string.premium_mgr_unlink_device) { _, _ -> runBg(refreshAfter = true) { cb -> actions.onRevokeSlot(dev.uuid, dev.serverCountryCode, dev.isCurrent, cb) } }
                            .setNegativeButton(R.string.common_close, null).show())
                    })
                }
                devicesBox.addView(row)
            }
            routerBox.removeAllViews()
            if (s.countryConfigs.isEmpty()) routerBox.addView(tv(12.5f, AmoledTheme.TEXT_SECONDARY).apply { text = ctx.getString(R.string.premium_mgr_router_empty) })
            else s.countryConfigs.forEach { slot ->
                val cc = slot.serverCountryCode.ifBlank { "?" }
                val badge = if (slot.hasUpdate) " [" + ctx.getString(R.string.premium_mgr_router_update) + "]" else ""
                routerBox.addView(LinearLayout(ctx).apply {
                    orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; setPadding(0, dp(ctx, 3f), 0, dp(ctx, 3f))
                    addView(tv(12.5f, if (slot.hasUpdate) AmoledTheme.AMBER else AmoledTheme.TEXT_PRIMARY).apply { text = "$cc$badge" }, LinearLayout.LayoutParams(0, wc, 1f))
                    addView(btn(ctx, R.string.premium_mgr_export_conf) { runBg(fileName = "$cc.conf", onPayload = {}, copyRes = R.string.peers_copy_conf) { cb -> actions.onExportNativeConfFor(cc, cb) } })
                    addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 4f), 1))
                    addView(btn(ctx, R.string.premium_mgr_unlink_device, fg = AmoledTheme.RED_ERROR) { runBg(refreshAfter = true) { cb -> actions.onRevokeNativeConfFor(cc, cb) } })
                })
            }
            supportBox.removeAllViews()
            val sup = s.supportInfo
            listOf("Telegram" to sup.telegram, "Email" to sup.email, "Billing" to sup.billingEmail, "Website" to sup.website)
                .filter { it.second.isNotBlank() }.forEach { (k, v) ->
                    supportBox.addView(tv(12f, AmoledTheme.MINT).apply {
                        text = "$k: $v"; setPadding(0, dp(ctx, 2f), 0, dp(ctx, 2f))
                        setOnClickListener { if (v.startsWith("http")) runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(v))) } else copyText(ctx, k, v) }
                    })
                }
            if (s.installationUuid.isNotBlank()) supportBox.addView(tv(11.5f, AmoledTheme.TEXT_SECONDARY).apply {
                text = ctx.getString(R.string.premium_mgr_support_tag, s.installationUuid)
                setOnClickListener { copyText(ctx, "support_tag", s.installationUuid) }
            })
        }
        renewBtn.setOnClickListener {
            runBg(fileName = "renewal-url.txt", onPayload = { url -> if (url.startsWith("http")) runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } }) { cb -> actions.onRenewalLink(cb) }
        }
        val infoCard = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
            setPadding(dp(ctx, 12f), dp(ctx, 10f), dp(ctx, 12f), dp(ctx, 10f))
            addView(LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; addView(nameTv, LinearLayout.LayoutParams(0, wc, 1f)); addView(badgeTv) })
            addView(descTv); addView(quotaTv, lp(4f)); addView(expTv, lp(2f)); addView(gwTv, lp(2f))
        }
        val pickRouterBtn = btn(ctx, R.string.premium_mgr_pick_country) {
            val list = current.availableCountries
            if (list.isEmpty()) { Toast.makeText(ctx, R.string.servers_empty, Toast.LENGTH_SHORT).show(); return@btn }
            val labels = list.map { "${it.second} (${it.first})" }.toTypedArray()
            AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setTitle(R.string.premium_mgr_pick_country).setItems(labels) { _, idx ->
                val cc = list[idx].first
                runBg(fileName = "$cc.conf", onPayload = {}, copyRes = R.string.peers_copy_conf, refreshAfter = true) { cb -> actions.onExportNativeConfFor(cc, cb) }
            }.show())
        }
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            addView(infoCard); addView(renewBtn, lp(8f))
            addView(btn(ctx, R.string.premium_mgr_rename) {
                val nmIn = input(ctx, R.string.premium_mgr_name_hint, false).apply { setText(current.customName) }
                AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setTitle(R.string.premium_mgr_rename).setView(nmIn)
                    .setPositiveButton(R.string.common_save) { _, _ -> runBg(refreshAfter = true) { cb -> actions.onRenameSubscription(nmIn.text.toString().trim(), cb) } }
                    .setNegativeButton(R.string.common_close, null).show())
            }, lp(6f))
            addView(keyIn, lp(8f))
            addView(btn(ctx, R.string.premium_mgr_import_btn, accent = true) { runBg(refreshAfter = true) { cb -> actions.onImportKey(keyIn.text.toString().trim(), cb) } }, lp(6f))
            addView(btn(ctx, R.string.qr_scan_btn) {
                actions.onScanQr { scanned ->
                    if (!dlg.isShowing) return@onScanQr
                    val t = scanned.trim()
                    keyIn.setText(t)
                    if (t.startsWith("vpn://", ignoreCase = true) || t.startsWith("{")) {
                        runBg(refreshAfter = true) { cb -> actions.onImportKey(t, cb) }
                    } else {
                        statusTv.visibility = View.VISIBLE; statusTv.setTextColor(AmoledTheme.AMBER)
                        statusTv.text = ctx.getString(R.string.premium_mgr_import_btn)
                    }
                }
            }, lp(6f))
            addView(LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; addView(prog); addView(statusTv) }, lp(6f))
            addView(outBox, lp(6f))
            addView(btn(ctx, R.string.premium_mgr_refresh_info) {
                prog.visibility = View.VISIBLE; statusTv.visibility = View.GONE
                Thread { actions.onRefreshInfo { ok, next, msg -> main.post { if (dlg.isShowing) {
                    prog.visibility = View.GONE; statusTv.visibility = View.VISIBLE
                    if (ok && next != null) { renderSummary(next); onUpdated(next); statusTv.setTextColor(AmoledTheme.MINT); statusTv.text = ctx.getString(R.string.premium_mgr_action_done) }
                    else { statusTv.setTextColor(AmoledTheme.RED_ERROR); statusTv.text = ctx.getString(R.string.premium_mgr_action_failed, msg.ifBlank { "error" }) }
                } } } }.start()
            }, lp(8f))
            addView(btn(ctx, R.string.premium_mgr_export_v2) { runBg(fileName = "amnezia-premium.vpn", showQr = true, onPayload = {}, copyRes = R.string.peers_copy_uri) { cb -> actions.onExportV2Key(cb) } }, lp(6f))
            addView(btn(ctx, R.string.premium_mgr_reload_api) { runBg { cb -> actions.onReloadApiConfig(cb) } }, lp(6f))
            addView(tv(13f, AmoledTheme.TEXT_PRIMARY, true).apply { text = ctx.getString(R.string.premium_mgr_router_header) }, lp(10f))
            addView(pickRouterBtn, lp(4f)); addView(routerBox, lp(4f))
            addView(tv(13f, AmoledTheme.TEXT_PRIMARY, true).apply { text = ctx.getString(R.string.premium_mgr_devices_header) }, lp(10f))
            addView(devicesBox, lp(4f))
            addView(btn(ctx, R.string.premium_mgr_revoke_this, fg = AmoledTheme.RED_ERROR) {
                if (actions.isTunnelActive()) { Toast.makeText(ctx, R.string.premium_mgr_unlink_active_blocked, Toast.LENGTH_SHORT).show(); return@btn }
                runBg(refreshAfter = true) { cb -> actions.onRevokeThisDevice(cb) }
            }, lp(6f))
            addView(tv(13f, AmoledTheme.TEXT_PRIMARY, true).apply { text = ctx.getString(R.string.premium_mgr_support_header) }, lp(10f))
            addView(supportBox, lp(4f))
            addView(btn(ctx, R.string.premium_mgr_remove_app, fg = AmoledTheme.RED_ERROR) {
                AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setMessage(R.string.premium_mgr_remove_confirm)
                    .setPositiveButton(R.string.servers_my_delete) { _, _ ->
                        runBg { cb -> actions.onDeleteSubscription { ok, m -> cb(ok, m); if (ok) main.post { onUpdated(PremiumSummary()); dlg.dismiss() } } }
                    }.setNegativeButton(R.string.common_close, null).show())
            }, lp(10f))
            addView(btn(ctx, R.string.common_close) { dlg.dismiss() }, lp(8f))
        }

        renderSummary(initial)
        val wrap = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 12f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(ctx).apply { text = ctx.getString(R.string.premium_mgr_title); textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
            addView(Space(ctx), LinearLayout.LayoutParams(1, dp(ctx, 10f)))
            addView(ScrollView(ctx).apply { addView(body, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, wc))
        }
        dlg = AlertDialog.Builder(ctx).setView(wrap).create().apply {
            show(); AmoledTheme.disableForceDark(this); window?.setBackgroundDrawable(AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
    }

    private data class Quad(val res: Int, val fg: Int, val bg: Int, val border: Int)

    private fun input(c: Context, hintRes: Int, multiLine: Boolean) = EditText(c).apply {
        hint = c.getString(hintRes); setHintTextColor(AmoledTheme.TEXT_SECONDARY); setTextColor(AmoledTheme.TEXT_PRIMARY); textSize = 13.5f
        inputType = if (multiLine) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE else InputType.TYPE_CLASS_TEXT
        minLines = if (multiLine) 2 else 1; maxLines = if (multiLine) 4 else 1
        background = AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setPadding(dp(c, 10f), dp(c, 10f), dp(c, 10f), dp(c, 10f))
    }

    private fun btn(c: Context, labelRes: Int, accent: Boolean = false, fg: Int = if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY, onClick: () -> Unit) = Button(c).apply {
        text = c.getString(labelRes); isAllCaps = false; textSize = 13f; setTextColor(fg)
        minimumHeight = dp(c, AmoledTheme.MIN_TOUCH_DP); minHeight = dp(c, AmoledTheme.MIN_TOUCH_DP)
        background = if (accent) AmoledTheme.cardDrawable(c, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f) else AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setOnClickListener { onClick() }
    }

    fun showQrDialog(ctx: Context, payload: String) {
        val box = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL; setPadding(dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 16f), dp(ctx, 12f))
            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(ctx).apply { text = ctx.getString(R.string.premium_mgr_qr_title); textSize = 16f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
            addView(Space(ctx), LinearLayout.LayoutParams(1, dp(ctx, 12f)))
            addView(QrCodeView(ctx, payload))
        }
        AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setView(box).setPositiveButton(R.string.common_close, null).show())
    }

    private fun copyText(c: Context, label: String, value: String) {
        (c.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.setPrimaryClip(ClipData.newPlainText(label, value))
        Toast.makeText(c, R.string.peers_copied, Toast.LENGTH_SHORT).show()
    }
}
