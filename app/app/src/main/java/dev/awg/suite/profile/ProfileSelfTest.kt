package dev.awg.suite.profile

import dev.awg.suite.AwgCoreBridge
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.Base64
import java.util.zip.DeflaterOutputStream

/** T32 uses synthetic inputs only and never writes an imported profile. */
internal object ProfileSelfTest {
    private fun key(seed: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { (seed + it).toByte() })

    private fun uri(json: String, version: Int, oversized: Boolean = false): String {
        val bytes = json.toByteArray()
        val buffer = ByteArrayOutputStream()
        val frame = DataOutputStream(buffer)
        if (version == 2) frame.writeInt(255)
        frame.writeInt(if (oversized) 4194305 else bytes.size)
        DeflaterOutputStream(frame).use { it.write(bytes) }
        return "vpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(buffer.toByteArray())
    }

    private fun decodeFixture(matrix: String): String {
        require(matrix.length == 73 * 73 && matrix.all { it == '0' || it == '1' })
        val side = 73 * 4
        val rgba = ByteArray(side * side * 4) { index ->
            val pixel = index / 4
            val module = (pixel / side / 4) * 73 + (pixel % side / 4)
            if (index % 4 == 3 || matrix[module] == '0') -1 else 0
        }
        return requireNotNull(QrBitmapDecoder().decode(rgba, side, side))
    }

    fun run(matrix: String) {
        val base = "[Interface]\nPrivateKey = ${key(1)}\nAddress = 10.8.1.3/32\n"
        val peer = "[Peer]\nPublicKey = ${key(2)}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.5:51820\n"
        val conf = base + "DNS = \$PRIMARY_DNS\n" + peer
        val config = conf.replace("\n", "\\n")
        val vpn = """{"config_version":2,"dns1":"1.1.1.1","defaultContainer":"amnezia-awg2","containers":[{"container":"amnezia-awg2","awg":{"last_config":{"config":"$config"}}}]}"""
        val backup = """{"Servers":{"defaultServerIndex":0,"serversList":[$vpn]}}"""
        val withHeaderKey = base + "HeaderProtectionKey = ${key(3)}\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\n"
        val hazard = base + "S1 = 16\nH1 = 1000-2000\nH2 = 3000\nH3 = 4000\nH4 = 5000\n"
        fun peers(input: String) = AwgCoreBridge.nativeImportProfile(input, "")
        check(peers(base + peer) == 1)
        check(peers(base + "I1 = <c>\n" + peer) < 0)
        check(peers(vpn) == 1)
        check(peers(uri(vpn, 1)) == 1)
        check(peers(uri(vpn, 2)) == 1)
        check(peers(backup) == 1)
        check(peers(decodeFixture(matrix)) > 0)
        check(peers(withHeaderKey + peer) == 1)
        check(peers(hazard + peer) == 1)
        check(peers(base + "PostUp = forbidden\n" + peer) < 0)
        check(peers(uri(vpn, 1, oversized = true)) < 0)
        check(peers(vpn.replace("1.1.1.1", "1.1.1.1\\nMTU = 1280")) < 0)
        for (i in 1..4) {
            check(peers(withHeaderKey.replace("S$i = 12", "S$i = 11") + peer) < 0)
        }
        check(peers(hazard + "RandomTrailers = on\n" + peer) < 0)
        val uapi = AwgCoreBridge.nativeProfileToUapi(base + peer, "sub.conf")
        check(uapi != null && uapi.contains("private_key=") && uapi.contains("replace_peers=true"))
        check(AwgCoreBridge.nativeProfileToUapi(base + "PostUp = forbidden\n" + peer, "sub.conf") == null)
    }
}
