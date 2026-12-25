package dev.awg.suite.ui

import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Space
import android.widget.TextView
import android.widget.Toast
import dev.awg.suite.R
import java.util.concurrent.Executor

object SelfHostedDialogs {
    private val main = Handler(Looper.getMainLooper())
    private val mp = ViewGroup.LayoutParams.MATCH_PARENT
    private val wc = ViewGroup.LayoutParams.WRAP_CONTENT
    private fun dp(c: Context, v: Float) = AmoledTheme.dp(c, v)

    private fun amoledDialog(c: Context, title: String, body: View): AlertDialog {
        val wrap = LinearLayout(c).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(c, 18f), dp(c, 16f), dp(c, 18f), dp(c, 14f))
            background = AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER)
            addView(TextView(c).apply { text = title; textSize = 18f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
            addView(Space(c), LinearLayout.LayoutParams(1, dp(c, 10f)))
            addView(ScrollView(c).apply { addView(body, LinearLayout.LayoutParams(mp, wc)) }, LinearLayout.LayoutParams(mp, wc))
        }
        return AlertDialog.Builder(c).setView(wrap).create().apply {
            show()
            AmoledTheme.disableForceDark(this)
            window?.setBackgroundDrawable(AmoledTheme.cardDrawable(c, AmoledTheme.CARD_SURFACE, AmoledTheme.CARD_BORDER))
        }
    }

    private fun input(c: Context, hintRes: Int, value: String = "", type: Int = InputType.TYPE_CLASS_TEXT, lines: Int = 1) = EditText(c).apply {
        hint = c.getString(hintRes); setHintTextColor(AmoledTheme.TEXT_SECONDARY); setTextColor(AmoledTheme.TEXT_PRIMARY)
        setText(value); textSize = 14f; inputType = type; minLines = lines; maxLines = if (lines > 1) 6 else 1
        background = AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setPadding(dp(c, 10f), dp(c, 10f), dp(c, 10f), dp(c, 10f))
    }

    private fun btn(c: Context, labelRes: Int, accent: Boolean = false, fg: Int = if (accent) Color.BLACK else AmoledTheme.TEXT_PRIMARY, onClick: () -> Unit) = Button(c).apply {
        text = c.getString(labelRes); isAllCaps = false; textSize = 13f; setTextColor(fg)
        minimumHeight = dp(c, 48f); minHeight = dp(c, 48f)
        background = if (accent) AmoledTheme.cardDrawable(c, AmoledTheme.MINT, Color.TRANSPARENT, 10f, 0f) else AmoledTheme.cardDrawable(c, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
        setOnClickListener { onClick() }
    }

    private fun copyText(c: Context, label: String, text: String) {
        (c.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(c, R.string.peers_copied, Toast.LENGTH_SHORT).show()
    }
    fun showImportDialog(ctx: Context, onSubmitRaw: (String) -> Unit, onPickFile: () -> Unit, onPickQr: () -> Unit, onScanCameraQr: (() -> Unit)? = null) {
        val rawIn = input(ctx, R.string.import_paste_hint, type = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE, lines = 3)
        lateinit var dlg: AlertDialog
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            addView(TextView(ctx).apply { text = ctx.getString(R.string.import_paste_label); textSize = 13f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
            addView(rawIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btn(ctx, R.string.import_from_clipboard) {
                val clip = (ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager)?.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString().orEmpty()
                if (clip.isBlank()) Toast.makeText(ctx, R.string.import_error_empty, Toast.LENGTH_SHORT).show() else rawIn.setText(clip)
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            if (onScanCameraQr != null) addView(btn(ctx, R.string.qr_scan_camera_btn) { dlg.dismiss(); onScanCameraQr() }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btn(ctx, R.string.import_from_file) { dlg.dismiss(); onPickFile() }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btn(ctx, R.string.import_from_qr) { dlg.dismiss(); onPickQr() }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btn(ctx, R.string.import_submit, accent = true) {
                val v = rawIn.text.toString().trim()
                if (v.isEmpty()) Toast.makeText(ctx, R.string.import_error_empty, Toast.LENGTH_SHORT).show() else { dlg.dismiss(); onSubmitRaw(v) }
            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 10f) })
        }
        dlg = amoledDialog(ctx, ctx.getString(R.string.import_title), body)
    }
    fun showSshDialog(ctx: Context, executor: Executor, runOp: (String) -> String, onSaved: (SelfHostedOpResult, SshServerSpec) -> Unit, onPickKeyFile: (((String) -> Unit) -> Unit)? = null) {
        val nameIn = input(ctx, R.string.ssh_server_name_hint)
        val hostIn = input(ctx, R.string.ssh_host_hint)
        val portIn = input(ctx, R.string.ssh_port_hint, "22", InputType.TYPE_CLASS_NUMBER)
        val userIn = input(ctx, R.string.ssh_user_hint, "root")
        val secretIn = input(ctx, R.string.ssh_secret_hint, type = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val passIn = input(ctx, R.string.ssh_passphrase_hint, type = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply { visibility = View.GONE }
        val pickKeyBtn = btn(ctx, R.string.ssh_pick_key_file) {
            onPickKeyFile?.invoke { content -> main.post { secretIn.setText(content) } }
        }.apply { visibility = View.GONE }
        val listenPortIn = input(ctx, R.string.ssh_listen_port_hint, "51820", InputType.TYPE_CLASS_NUMBER)
        val fpIn = input(ctx, R.string.ssh_fingerprint_hint)
        val pwRb = RadioButton(ctx).apply { id = View.generateViewId(); text = ctx.getString(R.string.ssh_auth_password); setTextColor(AmoledTheme.TEXT_PRIMARY); buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); isChecked = true }
        val keyRb = RadioButton(ctx).apply { id = View.generateViewId(); text = ctx.getString(R.string.ssh_auth_key); setTextColor(AmoledTheme.TEXT_PRIMARY); buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT) }
        val authGrp = RadioGroup(ctx).apply {
            orientation = LinearLayout.HORIZONTAL; addView(pwRb); addView(keyRb)
            setOnCheckedChangeListener { _, id ->
                val isKey = id == keyRb.id
                secretIn.inputType = if (isKey) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE else InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                secretIn.minLines = if (isKey) 3 else 1; secretIn.maxLines = if (isKey) 8 else 1
                passIn.visibility = if (isKey) View.VISIBLE else View.GONE
                pickKeyBtn.visibility = if (isKey && onPickKeyFile != null) View.VISIBLE else View.GONE
            }
        }
        val awg2Rb = RadioButton(ctx).apply { id = View.generateViewId(); text = "amnezia-awg2"; setTextColor(AmoledTheme.TEXT_PRIMARY); buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); isChecked = true }
        val awg1Rb = RadioButton(ctx).apply { id = View.generateViewId(); text = "amnezia-awg"; setTextColor(AmoledTheme.TEXT_PRIMARY); buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT) }
        val ctGrp = RadioGroup(ctx).apply { orientation = LinearLayout.HORIZONTAL; addView(awg2Rb); addView(awg1Rb) }
        val presetRbs = listOf("quic", "dns", "stun", "none").mapIndexed { idx, p ->
            p to RadioButton(ctx).apply { id = View.generateViewId(); text = p; setTextColor(AmoledTheme.TEXT_PRIMARY); buttonTintList = ColorStateList.valueOf(AmoledTheme.MINT); isChecked = idx == 0 }
        }
        val presetGrp = RadioGroup(ctx).apply { orientation = LinearLayout.HORIZONTAL; presetRbs.forEach { addView(it.second) } }
        val prog = ProgressBar(ctx).apply { visibility = View.GONE }
        val statusTv = TextView(ctx).apply { textSize = 13f; setTextColor(AmoledTheme.TEXT_SECONDARY) }
        lateinit var dlg: AlertDialog
        fun buildSpec(pinOverride: String? = null): SshServerSpec? {
            val h = hostIn.text.toString().trim(); if (h.isEmpty()) { statusTv.text = ctx.getString(R.string.ssh_status_failed, "Missing host"); statusTv.setTextColor(AmoledTheme.RED_ERROR); return null }
            val sec = secretIn.text.toString(); val ct = if (awg1Rb.isChecked) "amnezia-awg" else "amnezia-awg2"
            return SshServerSpec(h, portIn.text.toString().toIntOrNull() ?: 22, userIn.text.toString().trim().ifBlank { "root" }, if (pwRb.isChecked) sec else "", if (keyRb.isChecked) sec else "", if (keyRb.isChecked) passIn.text.toString() else "", pinnedHostKey = (pinOverride ?: fpIn.text.toString()).trim(), containerName = ct, label = nameIn.text.toString().trim())
        }
        fun execOp(mode: String, pinOverride: String? = null) {
            val sp = buildSpec(pinOverride) ?: return
            val lPort = (listenPortIn.text.toString().toIntOrNull() ?: 51820).coerceIn(1, 65535)
            val preset = presetRbs.firstOrNull { it.second.isChecked }?.first ?: "quic"
            prog.visibility = View.VISIBLE; statusTv.setTextColor(AmoledTheme.TEXT_SECONDARY); statusTv.text = ctx.getString(R.string.ssh_status_running)
            executor.execute {
                val req = when (mode) { "test" -> MyServersLogic.buildPreflightRequest(sp, lPort); "adopt" -> MyServersLogic.buildAdoptRequest(sp); else -> MyServersLogic.buildDeployRequest(sp, if (sp.containerName == "amnezia-awg") "1.5" else "2.0", preset, lPort) }
                val raw = runOp(req)
                val res = if (mode == "test") MyServersLogic.parseSimpleOpResponse(raw) else MyServersLogic.parseDeployOrAdoptResponse(raw, sp)
                main.post {
                    if (!dlg.isShowing) return@post; prog.visibility = View.GONE
                    if (res.hostKeyChanged && res.sshFingerprint.isNotEmpty()) {
                        AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setTitle(R.string.ssh_host_key_changed_title).setMessage(ctx.getString(R.string.ssh_host_key_changed_msg, sp.host, res.sshFingerprint))
                            .setPositiveButton(R.string.ssh_retrust) { _, _ -> fpIn.setText(res.sshFingerprint); execOp(mode, res.sshFingerprint) }.setNegativeButton(R.string.common_close, null).show()); return@post
                    }
                    if (res.needsTrustConfirm && res.sshFingerprint.isNotEmpty()) {
                        AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setTitle(R.string.ssh_trust_host_title).setMessage(ctx.getString(R.string.ssh_trust_host_msg, sp.host, res.sshFingerprint))
                            .setPositiveButton(R.string.captcha_submit) { _, _ -> fpIn.setText(res.sshFingerprint); execOp(mode, res.sshFingerprint) }.setNegativeButton(R.string.common_cancel, null).show()); return@post
                    }
                    if (!res.ok) { statusTv.setTextColor(AmoledTheme.RED_ERROR); statusTv.text = ctx.getString(R.string.ssh_status_failed, res.error); return@post }
                    statusTv.setTextColor(AmoledTheme.MINT)
                    statusTv.text = when (mode) { "test" -> ctx.getString(R.string.ssh_status_ok, res.osPrettyName.ifBlank { sp.host }); "adopt" -> ctx.getString(R.string.ssh_status_adopted, res.containerName); else -> ctx.getString(R.string.ssh_status_deployed_ver, if (sp.containerName == "amnezia-awg") "AWG 1.5" else "AWG 2.0", sp.host) }
                    if (mode != "test") { onSaved(res, sp.copy(containerName = res.containerName.ifBlank { sp.containerName })); dlg.dismiss() }
                }
            }
        }
        val deployBtn = btn(ctx, R.string.ssh_action_deploy, accent = true) { execOp("deploy") }.apply {
            text = ctx.getString(R.string.ssh_action_deploy_ver, "AWG 2.0")
        }
        ctGrp.setOnCheckedChangeListener { _, id ->
            deployBtn.text = ctx.getString(R.string.ssh_action_deploy_ver, if (id == awg1Rb.id) "AWG 1.5" else "AWG 2.0")
        }
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            addView(nameIn); addView(hostIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; addView(portIn, LinearLayout.LayoutParams(0, wc, 1f)); addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 8f), 1)); addView(userIn, LinearLayout.LayoutParams(0, wc, 1f)) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(authGrp, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) }); addView(secretIn); addView(pickKeyBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) }); addView(passIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(ctGrp, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) }); addView(listenPortIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) }); addView(presetGrp, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(TextView(ctx).apply { text = ctx.getString(R.string.ssh_fingerprint_label); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(fpIn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 4f) })
            addView(TextView(ctx).apply { text = ctx.getString(R.string.ssh_adopt_hint); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL; addView(prog); addView(statusTv, LinearLayout.LayoutParams(0, wc, 1f)) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(btn(ctx, R.string.ssh_action_test) { execOp("test") }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            addView(btn(ctx, R.string.ssh_action_adopt) { execOp("adopt") }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
            addView(deployBtn, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
        }
        dlg = amoledDialog(ctx, ctx.getString(R.string.ssh_title), body)
    }

    fun showPeersDialog(ctx: Context, serverItem: MyServerItem, executor: Executor, runOp: (String) -> String, onProfileUpdated: (String) -> Unit, onConnectClientConf: (String) -> Unit, specProvider: (String) -> SshServerSpec? = { null }, onSaveFile: ((String, String) -> Unit)? = null) {
        val sp = specProvider(serverItem.id) ?: SshServerSpec(serverItem.endpoint, containerName = serverItem.containerName.ifBlank { "amnezia-awg2" })
        val nameIn = input(ctx, R.string.peers_name_hint); val listBox = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
        val statusTv = TextView(ctx).apply { textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) }
        lateinit var dlg: AlertDialog
        fun showOneTime(cRes: CreatePeerResult) {
            val payload = cRes.vpnUri.ifBlank { cRes.rawConf }
            lateinit var oneDlg: AlertDialog
            val box = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                addView(TextView(ctx).apply { text = ctx.getString(R.string.peers_one_time_warn); textSize = 13f; setTextColor(AmoledTheme.AMBER) })
                addView(TextView(ctx).apply { text = "${cRes.assignedIp}\n$payload"; textSize = 12f; setTextColor(AmoledTheme.TEXT_PRIMARY); setTextIsSelectable(true); setPadding(dp(ctx, 8f), dp(ctx, 8f), dp(ctx, 8f), dp(ctx, 8f)); background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 8f) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
                addView(btn(ctx, R.string.peers_copy_uri) { copyText(ctx, "vpn", cRes.vpnUri.ifBlank { cRes.rawConf }) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
                addView(btn(ctx, R.string.peers_copy_conf) { copyText(ctx, "conf", cRes.rawConf.ifBlank { cRes.vpnUri }) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                if (onSaveFile != null) {
                    addView(btn(ctx, R.string.premium_mgr_save_file) {
                        val isUri = cRes.vpnUri.isNotBlank()
                        onSaveFile(if (isUri) "peer.vpn" else "peer.conf", payload)
                    }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                }
                addView(btn(ctx, R.string.premium_mgr_show_qr) { PremiumKeySheet.showQrDialog(ctx, payload) }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                addView(btn(ctx, R.string.peers_share) { runCatching { ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, payload), ctx.getString(R.string.peers_share))) } }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                addView(btn(ctx, R.string.peers_connect_phone, accent = true) {
                    oneDlg.dismiss(); dlg.dismiss()
                    onConnectClientConf("AWG_BIND_ID:${serverItem.id}\n${cRes.rawConf.ifBlank { cRes.vpnUri }}")
                }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 8f) })
            }
            oneDlg = amoledDialog(ctx, ctx.getString(R.string.peers_one_time_title), box)
        }
        fun reload() {
            statusTv.text = ctx.getString(R.string.ssh_status_running)
            executor.execute {
                val res = MyServersLogic.parsePeersResponse(runOp(MyServersLogic.buildListPeersRequest(sp)))
                main.post {
                    if (!dlg.isShowing) return@post; listBox.removeAllViews(); statusTv.text = if (res.ok) "" else res.error
                    if (res.ok && res.peers.isEmpty()) listBox.addView(TextView(ctx).apply { text = ctx.getString(R.string.peers_empty); textSize = 13f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
                    val nowSec = System.currentTimeMillis() / 1000L
                    res.peers.forEach { p ->
                        val row = LinearLayout(ctx).apply {
                            orientation = LinearLayout.VERTICAL; setPadding(dp(ctx, 10f), dp(ctx, 8f), dp(ctx, 10f), dp(ctx, 8f))
                            background = AmoledTheme.cardDrawable(ctx, AmoledTheme.BG_BLACK, AmoledTheme.CARD_BORDER, 10f)
                            addView(TextView(ctx).apply { text = "${p.clientName}  ${p.allowedIps}"; textSize = 14f; setTextColor(AmoledTheme.TEXT_PRIMARY); typeface = Typeface.DEFAULT_BOLD })
                            addView(TextView(ctx).apply { text = ctx.getString(R.string.peers_handshake_fmt, formatHandshakeLocalized(ctx, p.latestHandshakeEpoch, nowSec)) + "  " + ctx.getString(R.string.peers_traffic_fmt, MyServersLogic.formatBytes(p.rxBytes), MyServersLogic.formatBytes(p.txBytes)); textSize = 12f; setTextColor(AmoledTheme.TEXT_SECONDARY) })
                            addView(LinearLayout(ctx).apply {
                                orientation = LinearLayout.HORIZONTAL
                                addView(btn(ctx, R.string.peers_rename) {
                                    val rnIn = input(ctx, R.string.peers_name_hint, p.clientName)
                                    AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setTitle(R.string.peers_rename).setView(rnIn).setPositiveButton(R.string.peers_rename) { _, _ ->
                                        val nn = rnIn.text.toString().trim(); if (nn.isNotEmpty()) executor.execute {
                                            val r = MyServersLogic.parseSimpleOpResponse(runOp(MyServersLogic.buildRenamePeerRequest(sp, p.clientId, nn)))
                                            main.post { if (!r.ok) { statusTv.setTextColor(AmoledTheme.RED_ERROR); statusTv.text = r.error } else reload() }
                                        }
                                    }.setNegativeButton(R.string.common_cancel, null).show())
                                }, LinearLayout.LayoutParams(0, wc, 1f))
                                addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 6f), 1))
                                addView(btn(ctx, R.string.peers_revoke, fg = AmoledTheme.RED_ERROR) {
                                    AmoledTheme.disableForceDark(AlertDialog.Builder(ctx).setMessage(ctx.getString(R.string.peers_revoke_confirm, p.clientName)).setPositiveButton(R.string.peers_revoke) { _, _ ->
                                        executor.execute {
                                            val r = MyServersLogic.parseSimpleOpResponse(runOp(MyServersLogic.buildRevokePeerRequest(sp, p.clientId)))
                                            main.post { if (!r.ok) { statusTv.setTextColor(AmoledTheme.RED_ERROR); statusTv.text = r.error } else reload() }
                                        }
                                    }.setNegativeButton(R.string.common_cancel, null).show())
                                }, LinearLayout.LayoutParams(0, wc, 1f))
                            }, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                        }
                        listBox.addView(row, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 6f) })
                    }
                }
            }
        }
        val body = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            addView(LinearLayout(ctx).apply {
                orientation = LinearLayout.HORIZONTAL; addView(nameIn, LinearLayout.LayoutParams(0, wc, 1f)); addView(Space(ctx), LinearLayout.LayoutParams(dp(ctx, 6f), 1))
                addView(btn(ctx, R.string.peers_new_key, accent = true) {
                    val nm = nameIn.text.toString().trim().ifBlank { "Device" }; nameIn.setText(""); statusTv.text = ctx.getString(R.string.ssh_status_running)
                    executor.execute {
                        val cr = MyServersLogic.parseCreatePeerResponse(runOp(MyServersLogic.buildCreatePeerRequest(sp, nm)), sp)
                        main.post {
                            if (!dlg.isShowing) return@post; if (!cr.ok) { statusTv.text = cr.error; return@post }
                            if (cr.updatedProfileJson.isNotEmpty()) onProfileUpdated(cr.updatedProfileJson); reload(); showOneTime(cr)
                        }
                    }
                })
            })
            addView(statusTv, LinearLayout.LayoutParams(mp, wc).apply { topMargin = dp(ctx, 4f) }); addView(listBox)
        }
        dlg = amoledDialog(ctx, ctx.getString(R.string.peers_title, serverItem.label), body); reload()
    }

    private fun formatHandshakeLocalized(ctx: Context, epochSec: Long, nowEpochSec: Long): String {
        if (epochSec <= 0L) return ctx.getString(R.string.peers_hs_never)
        val d = (nowEpochSec - epochSec).coerceAtLeast(0L)
        return when {
            d < 60L -> ctx.getString(R.string.peers_hs_s_ago, d)
            d < 3600L -> ctx.getString(R.string.peers_hs_m_ago, d / 60L)
            d < 86400L -> ctx.getString(R.string.peers_hs_h_ago, d / 3600L)
            else -> ctx.getString(R.string.peers_hs_d_ago, d / 86400L)
        }
    }
}
