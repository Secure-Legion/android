package com.securelegion.crypto

import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import android.util.Base64
import java.io.Closeable
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/** A warm session can seal new rows in the existing format without keeping the
 * seed, a database passphrase or a key capable of opening prior messages. */
internal class ReceiveContentWriter private constructor(
    private val store: KeyStore, private val prefix: String
) : Closeable {
    private val keys = mutableMapOf<String, SecretKey>()
    companion object {
        private const val PREFIX = "secure.receive.v1."
        private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        private var cleaned = false

        // A killed process never resumes its old authority. Clean up its aliases once.
        @Synchronized fun cleanup() {
            if (cleaned) return
            val store = store()
            store.aliases().toList().filter { it.startsWith(PREFIX) }.forEach { store.deleteEntry(it) }
            cleaned = true
        }

        fun create(derive: (String) -> ByteArray): ReceiveContentWriter {
            cleanup()
            val writer = ReceiveContentWriter(store(), PREFIX + UUID.randomUUID() + ".")
            try {
                for (purpose in listOf("text", "image", "voice")) {
                    val key = derive(purpose)
                    try { writer.install(purpose, key) } finally { key.fill(0) }
                }
                return writer
            } catch (e: Exception) {
                writer.close()
                throw e
            }
        }
    }

    private fun install(purpose: String, raw: ByteArray) {
        val alias = prefix + purpose
        val policy = KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build()
        store.setEntry(alias, KeyStore.SecretKeyEntry(SecretKeySpec(raw, "AES")), policy)
        keys[purpose] = store.getKey(alias, null) as SecretKey
    }

    private fun seal(purpose: String, bytes: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keys.getValue(purpose))
        val nonce = cipher.iv
        check(nonce.size == 12)
        return nonce + cipher.doFinal(bytes)
    }

    fun encryptText(text: String): String {
        if (text.isEmpty()) return ""
        val bytes = text.toByteArray()
        try { return "ENC1:" + Base64.encodeToString(seal("text", bytes), Base64.NO_WRAP) }
        finally { bytes.fill(0) }
    }
    fun encryptImage(bytes: ByteArray) = seal("image", bytes)
    fun encryptVoice(bytes: ByteArray) = seal("voice", bytes)

    override fun close() {
        keys.clear()
        for (purpose in listOf("text", "image", "voice"))
            runCatching { store.deleteEntry(prefix + purpose) }
    }
}
