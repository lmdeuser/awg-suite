package dev.awg.suite.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class KeyStoreCipherTest {
    private class FakeKeyProvider(
        private val failStrongBox: Boolean,
    ) : KeyStoreCipher.KeyProvider {
        private val keys = HashMap<String, SecretKey>()
        val strongBoxAttempts = ArrayList<Boolean>()

        override fun loadKey(alias: String): SecretKey? = keys[alias]

        override fun generateKey(alias: String, strongBox: Boolean): SecretKey {
            strongBoxAttempts.add(strongBox)
            if (strongBox && failStrongBox) {
                throw KeyStoreCipher.StrongBoxFallbackException("No StrongBox in test")
            }
            val kg = KeyGenerator.getInstance("AES")
            kg.init(256)
            return kg.generateKey().also { keys[alias] = it }
        }
    }

    @Test
    fun encryptsAndDecryptsWithVersionedEnvelopeAndAad() {
        val provider = FakeKeyProvider(failStrongBox = false)
        val cipher = KeyStoreCipher(provider)
        val plaintext = "wg-private-key-material".toByteArray(StandardCharsets.UTF_8)
        val aad = "profile:home".toByteArray(StandardCharsets.UTF_8)

        val env1 = cipher.encrypt("k1", plaintext, aad)
        val env2 = cipher.encrypt("k1", plaintext, aad)

        assertEquals(KeyStoreCipher.ENVELOPE_VERSION, env1[0])
        assertTrue(env1.size == 1 + KeyStoreCipher.IV_LENGTH + plaintext.size + KeyStoreCipher.TAG_LENGTH)
        assertFalse(env1.contentEquals(env2))
        assertArrayEquals(plaintext, cipher.decrypt("k1", env1, aad))
        assertArrayEquals(plaintext, cipher.decrypt("k1", env2, aad))
    }

    @Test
    fun fallsBackToTeeWhenStrongBoxUnavailable() {
        val provider = FakeKeyProvider(failStrongBox = true)
        val cipher = KeyStoreCipher(provider)
        val plain = "api-token-123".toByteArray(StandardCharsets.UTF_8)

        val env = cipher.encrypt("k_tee", plain)
        assertEquals(listOf(true, false), provider.strongBoxAttempts)
        assertFalse(cipher.lastKeyWasStrongBoxBacked)
        assertArrayEquals(plain, cipher.decrypt("k_tee", env))
    }

    @Test
    fun fallsBackToTeeOnProviderOrInvalidAlgorithmParameterException() {
        for (ex in listOf(java.security.ProviderException("hal_err"), java.security.InvalidAlgorithmParameterException("no_sb"))) {
            val attempts = ArrayList<Boolean>()
            val keys = HashMap<String, SecretKey>()
            val cipher = KeyStoreCipher(object : KeyStoreCipher.KeyProvider {
                override fun loadKey(alias: String): SecretKey? = keys[alias]
                override fun generateKey(alias: String, strongBox: Boolean): SecretKey {
                    attempts.add(strongBox)
                    if (strongBox) throw ex
                    val kg = KeyGenerator.getInstance("AES").apply { init(256) }
                    return kg.generateKey().also { keys[alias] = it }
                }
            })
            val pt = "fallback-secret".toByteArray(StandardCharsets.UTF_8)
            val env = cipher.encrypt("k_fb", pt)
            assertEquals(listOf(true, false), attempts)
            assertFalse(cipher.lastKeyWasStrongBoxBacked)
            assertArrayEquals(pt, cipher.decrypt("k_fb", env))
        }
    }

    @Test
    fun rejectsTamperedEnvelopeOrBadBounds() {
        val provider = FakeKeyProvider(failStrongBox = false)
        val cipher = KeyStoreCipher(provider)
        val env = cipher.encrypt("k2", "hello".toByteArray(StandardCharsets.UTF_8), "aad".toByteArray())

        val tampered = env.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        var authFailed = false
        try {
            cipher.decrypt("k2", tampered, "aad".toByteArray())
        } catch (_: GeneralSecurityException) {
            authFailed = true
        }
        assertTrue("Expected GeneralSecurityException on tampered ciphertext", authFailed)

        for (bad in listOf(ByteArray(0), ByteArray(KeyStoreCipher.MIN_ENVELOPE_BYTES - 1))) {
            var boundsFailed = false
            try {
                cipher.decrypt("k2", bad)
            } catch (_: IllegalArgumentException) {
                boundsFailed = true
            }
            assertTrue("Expected IllegalArgumentException on short envelope", boundsFailed)
        }

        val badVer = env.copyOf()
        badVer[0] = 0x02
        var versionFailed = false
        try {
            cipher.decrypt("k2", badVer)
        } catch (_: IllegalArgumentException) {
            versionFailed = true
        }
        assertTrue("Expected IllegalArgumentException on bad version", versionFailed)
    }
}
