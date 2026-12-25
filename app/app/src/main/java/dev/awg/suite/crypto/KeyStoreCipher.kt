package dev.awg.suite.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeyStoreCipher(
    private val keyProvider: KeyProvider = AndroidKeyStoreProvider,
) {
    interface KeyProvider {
        fun loadKey(alias: String): SecretKey?
        fun generateKey(alias: String, strongBox: Boolean): SecretKey
    }

    class StrongBoxFallbackException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

    @Volatile
    var lastKeyWasStrongBoxBacked: Boolean = false
        private set

    object AndroidKeyStoreProvider : KeyProvider {
        private const val PROVIDER = "AndroidKeyStore"

        override fun loadKey(alias: String): SecretKey? {
            val ks = KeyStore.getInstance(PROVIDER).apply { load(null) }
            return ks.getKey(alias, null) as? SecretKey
        }

        override fun generateKey(alias: String, strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(false)
                .setIsStrongBoxBacked(strongBox)
                .build()
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
            kg.init(spec)
            return kg.generateKey()
        }
    }

    fun encrypt(alias: String, plaintext: ByteArray, aad: ByteArray? = null): ByteArray {
        val key = getOrCreateKey(alias)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        val iv = cipher.iv
        require(iv.size == IV_LENGTH) { "Unexpected GCM IV length: ${iv.size}" }
        val ct = cipher.doFinal(plaintext)
        return ByteArray(1 + IV_LENGTH + ct.size).apply {
            this[0] = ENVELOPE_VERSION
            iv.copyInto(this, destinationOffset = 1)
            ct.copyInto(this, destinationOffset = 1 + IV_LENGTH)
        }
    }

    fun decrypt(alias: String, envelope: ByteArray, aad: ByteArray? = null): ByteArray {
        require(envelope.size >= MIN_ENVELOPE_BYTES) { "Envelope too short: ${envelope.size}" }
        require(envelope[0] == ENVELOPE_VERSION) { "Unsupported envelope version: ${envelope[0]}" }
        val key = keyProvider.loadKey(alias) ?: error("Missing key for alias: $alias")
        val iv = envelope.copyOfRange(1, 1 + IV_LENGTH)
        val ct = envelope.copyOfRange(1 + IV_LENGTH, envelope.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        if (aad != null && aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    private fun getOrCreateKey(alias: String): SecretKey {
        require(alias.isNotBlank()) { "Key alias must not be blank" }
        keyProvider.loadKey(alias)?.let { return it }
        return try {
            keyProvider.generateKey(alias, strongBox = true).also { lastKeyWasStrongBoxBacked = true }
        } catch (t: Throwable) {
            if (!isStrongBoxUnavailable(t)) throw t
            keyProvider.generateKey(alias, strongBox = false).also { lastKeyWasStrongBoxBacked = false }
        }
    }

    private fun isStrongBoxUnavailable(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is StrongBoxFallbackException ||
                cur is StrongBoxUnavailableException ||
                cur is java.security.ProviderException ||
                cur is java.security.InvalidAlgorithmParameterException
            ) return true
            if (cur.javaClass.name == "android.security.keystore.StrongBoxUnavailableException") return true
            cur = cur.cause
        }
        return false
    }

    companion object {
        const val ENVELOPE_VERSION: Byte = 0x01
        const val IV_LENGTH = 12
        const val TAG_LENGTH = 16
        const val TAG_BITS = TAG_LENGTH * 8
        const val MIN_ENVELOPE_BYTES = 1 + IV_LENGTH + TAG_LENGTH
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}
