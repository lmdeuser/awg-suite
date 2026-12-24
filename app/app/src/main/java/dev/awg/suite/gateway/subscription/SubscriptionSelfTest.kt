package dev.awg.suite.gateway.subscription

import dev.awg.suite.AwgCoreBridge

object SubscriptionSelfTest {
    fun run(): Int {
        var passed = 0
        val privateKey = AwgCoreBridge.nativeX25519PrivateKey() ?: error("native private key")
        val publicKey = AwgCoreBridge.nativeX25519PublicKey(privateKey) ?: error("native public key")
        require(privateKey.size == 44 && publicKey.length == 44 && publicKey != privateKey.decodeToString())
        privateKey.fill(0)
        passed++

        val account = SubscriptionClient(post = { _, _, _ ->
            envelope(mapOf(
                "active_device_count" to 7L,
                "max_device_count" to 7L,
                "public_key" to mapOf("expires_at" to "2023-11-14T22:13:20Z"),
            ))
        }).fetchAccountInfo()
        require(account.activeDevices == 7 && account.maxDevices == 7)
        passed++

        val config = SubscriptionClient(
            post = { _, _, _ ->
                envelope(mapOf(
                    "dns1" to "1.1.1.1",
                    "dns2" to "9.9.9.9",
                    "config" to "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\nDNS = \${PRIMARY_DNS}, \${SECONDARY_DNS}\n",
                    "public_key" to mapOf("expires_at" to "2023-11-14T22:13:20Z"),
                ))
            },
            keyFactory = { nativeKeys() },
        ).fetchConfig("de", "awg") as ConfigSuccess
        require(!config.rawConfig.contains("WIREGUARD_CLIENT_PRIVATE_KEY") && config.rawConfig.contains("DNS = 1.1.1.1, 9.9.9.9"))
        passed++

        var captchaCalls = 0
        val captcha = SubscriptionClient(
            post = { _, _, _ ->
                captchaCalls++
                if (captchaCalls == 1) {
                    envelope(mapOf("http_status" to 402L, "captcha_id" to "cap-1", "captcha_image" to "<svg xmlns=\"http://www.w3.org/2000/svg\"/>"))
                } else {
                    envelope(mapOf("config" to "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\n"))
                }
            },
            keyFactory = { nativeKeys() },
        )
        require(captcha.fetchConfig("de", "awg") is ConfigCaptchaRequired)
        require(captcha.fetchConfig("de", "awg", CaptchaSolution("cap-1", "1234")) is ConfigSuccess)
        passed++

        val raw = SubscriptionClient(
            post = { _, _, _ -> envelope(mapOf("format" to "conf", "native_config" to "[Interface]\nPrivateKey = \${WIREGUARD_CLIENT_PRIVATE_KEY}\n")) },
            keyFactory = { nativeKeys() },
        ).fetchNativeConfig("de", "awg")
        require(!raw.contains("WIREGUARD_CLIENT_PRIVATE_KEY"))
        require(SubscriptionClient(nowEpochSec = { 1_700_000_000L }).isKeyExpiringSoon("2023-11-14T22:13:20Z", 1_699_996_400L))
        require(SubscriptionClient(post = { _, _, _ -> envelope(mapOf("http_status" to 404L)) }).revokeConfig("de"))
        passed++
        return passed
    }

    private fun nativeKeys(): X25519KeyPair {
        val privateKey = AwgCoreBridge.nativeX25519PrivateKey() ?: error("native private key")
        val publicKey = AwgCoreBridge.nativeX25519PublicKey(privateKey) ?: error("native public key")
        return X25519KeyPair(privateKey, publicKey)
    }

    private fun envelope(body: Map<String, Any?>): String = SubscriptionJson.stringify(
        mapOf("code" to 0L, "body" to SubscriptionJson.stringify(body)),
    )
}
