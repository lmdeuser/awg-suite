package dev.awg.suite.dns

import dev.awg.suite.storage.FilesDirIpc
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object SystemCaBundleExporter {
    const val BUNDLE_NAME = "system-ca-bundle.pem"
    private val MIME_B64 = Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte()))
    private val KEY_B64 = Base64.getEncoder()

    data class ExportResult(val bundleFile: File, val certCount: Int)

    fun exportSystemCaBundlePem(trustManagers: Array<TrustManager>? = null): Pair<String, Int> {
        val managers = trustManagers
            ?: TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                .apply { init(null as KeyStore?) }
                .trustManagers
        val seen = LinkedHashSet<String>()
        val pem = StringBuilder()
        var count = 0
        for (tm in managers) {
            val x509 = tm as? X509TrustManager ?: continue
            for (cert: X509Certificate in x509.acceptedIssuers) {
                val der = cert.encoded
                if (der.isEmpty() || !seen.add(KEY_B64.encodeToString(der))) continue
                pem.append("-----BEGIN CERTIFICATE-----\n")
                    .append(MIME_B64.encodeToString(der))
                    .append("\n-----END CERTIFICATE-----\n")
                count++
            }
        }
        check(count >= 1) { "No X.509 trust anchor certificates exported" }
        return pem.toString() to count
    }

    fun exportToStateDir(
        filesDir: File,
        fileOps: FilesDirIpc.FileOps = FilesDirIpc.AndroidFileOps,
        trustManagers: Array<TrustManager>? = null,
    ): ExportResult {
        val (pem, count) = exportSystemCaBundlePem(trustManagers)
        val stateDir = File(filesDir, "state")
        FilesDirIpc(stateDir, fileOps).writeText(BUNDLE_NAME, pem)
        return ExportResult(File(stateDir, BUNDLE_NAME), count)
    }
}
