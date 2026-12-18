package com.securelegion.crypto

import android.content.Context
import android.util.Base64
import android.util.Log
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.ContactKeyChain
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Manages progressive ephemeral key evolution for contacts
 * Provides per-message forward secrecy using symmetric key chains
 */
object KeyChainManager {
    private const val TAG = "KeyChainManager"
    private const val ROOT_KEY_INFO = "SecureLegion-RootKey-v1"

    /**
     * Derive outgoing direction chain key from root key using HMAC-SHA256
     * This is one of two directional keys - both parties derive the same key for ONE direction
     */
    private fun deriveOutgoingChainKey(rootKey: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(rootKey, "HmacSHA256"))
        return mac.doFinal(byteArrayOf(0x03)) // HMAC(root_key, 0x03)
    }

    /**
     * Derive incoming direction chain key from root key using HMAC-SHA256
     * This is the other directional key - both parties derive the same key for the OTHER direction
     */
    private fun deriveIncomingChainKey(rootKey: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(rootKey, "HmacSHA256"))
        return mac.doFinal(byteArrayOf(0x04)) // HMAC(root_key, 0x04)
    }

    /**
     * Compare two byte arrays lexicographically
     * Returns negative if a < b, zero if equal, positive if a > b
     */
    private fun compareByteArrays(a: ByteArray, b: ByteArray): Int {
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val cmp = a[i].toInt().and(0xFF) - b[i].toInt().and(0xFF)
            if (cmp != 0) return cmp
        }
        return a.size - b.size
    }

    /** Called inside the contact transaction. Only an exact replay may reuse an existing row. */
    internal suspend fun initializeKeyChain(
        database: SecureLegionDatabase,
        keys: KeyManager,
        contactId: Long,
        card: com.securelegion.models.ContactCard,
        ourOnion: String,
        exchange: String,
        ciphertext: ByteArray? = null,
        cached: ByteArray? = null
    ): SessionDecision {
        check(database.inTransaction())
        require(ourOnion.isNotBlank() && card.messagingOnion.isNotBlank() && ourOnion != card.messagingOnion)
        val dao = database.contactKeyChainDao()
        val existing = dao.getKeyChainByContactId(contactId)
        if (existing != null && existing.exchangeFingerprint != exchange) {
            return SessionDecision.Missing(SessionDecision.Reason.PIN_CONFLICT)
        }
        return HybridSession.initialize(
            existing?.hybridState, card.x25519PublicKey, card.kyberPublicKey, ciphertext, cached,
            RustBridge::validateHybridPeer, keys::decapsulateForSetup
        ) { secret ->
            val root = RustBridge.deriveRootKey(secret, ROOT_KEY_INFO)
            try {
                check(HybridSession.nonzero(root, 32))
                val outgoing = deriveOutgoingChainKey(root)
                val incoming = deriveIncomingChainKey(root)
                try {
                    val first = ourOnion < card.messagingOnion
                    val row = ContactKeyChain(
                        contactId = contactId,
                        rootKeyBase64 = Base64.encodeToString(root, Base64.NO_WRAP),
                        sendChainKeyBase64 = Base64.encodeToString(if (first) outgoing else incoming, Base64.NO_WRAP),
                        receiveChainKeyBase64 = Base64.encodeToString(if (first) incoming else outgoing, Base64.NO_WRAP),
                        hybridState = HybridSession.PENDING,
                        exchangeFingerprint = exchange
                    )
                    dao.insertKeyChain(row) > 0L
                } finally {
                    outgoing.fill(0)
                    incoming.fill(0)
                }
            } finally {
                root.fill(0)
            }
        }
    }

    /**
     * Get key chain for a contact
     * Returns null if key chain doesn't exist yet
     */
    suspend fun getKeyChain(context: Context, contactId: Long): ContactKeyChain? {
        return withContext(Dispatchers.IO) {
            try {
                val keyManager = KeyManager.getInstance(context)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
                database.contactKeyChainDao().getKeyChainByContactId(contactId)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to get key chain for contact $contactId", e)
                null
            }
        }
    }

    /**
     * Update send chain key after sending a message
     * Atomically evolves the key and increments the counter
     */
    suspend fun evolveSendChainKey(
        context: Context,
        contactId: Long,
        currentSendChainKey: ByteArray,
        currentSendCounter: Long
    ): Pair<ByteArray, Long> {
        return withContext(Dispatchers.IO) {
            try {
                // Evolve chain key forward (one-way function)
                val newSendChainKey = RustBridge.evolveChainKey(currentSendChainKey)
                val newSendCounter = currentSendCounter + 1

                // Update database
                val keyManager = KeyManager.getInstance(context)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = Base64.encodeToString(currentSendChainKey, Base64.NO_WRAP),
                    contactId = contactId,
                    newSendChainKeyBase64 = Base64.encodeToString(newSendChainKey, Base64.NO_WRAP),
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )

                Log.d(TAG, "Send chain key evolved for contact $contactId (seq: $newSendCounter)")
                Pair(newSendChainKey, newSendCounter)

            } catch (e: Exception) {
                Log.e(TAG, "Failed to evolve send chain key for contact $contactId", e)
                throw e
            }
        }
    }

    /**
     * Update receive chain key after receiving a message
     * Atomically evolves the key and increments the counter
     */
    suspend fun evolveReceiveChainKey(
        context: Context,
        contactId: Long,
        currentReceiveChainKey: ByteArray,
        currentReceiveCounter: Long
    ): Pair<ByteArray, Long> {
        return withContext(Dispatchers.IO) {
            try {
                // Evolve chain key forward (one-way function)
                val newReceiveChainKey = RustBridge.evolveChainKey(currentReceiveChainKey)
                val newReceiveCounter = currentReceiveCounter + 1

                // Update database
                val keyManager = KeyManager.getInstance(context)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

                val dao = database.contactKeyChainDao()
                val previous = checkNotNull(dao.getKeyChainByContactId(contactId))
                check(previous.receiveCounter == currentReceiveCounter &&
                    previous.receiveChainKeyBase64 == Base64.encodeToString(currentReceiveChainKey, Base64.NO_WRAP))
                dao.updateReceiveChainKey(
                    previous = previous,
                    newReceiveChainKeyBase64 = Base64.encodeToString(newReceiveChainKey, Base64.NO_WRAP),
                    newReceiveCounter = newReceiveCounter,
                    timestamp = System.currentTimeMillis()
                )

                Log.d(TAG, "Receive chain key evolved for contact $contactId (seq: $newReceiveCounter)")
                Pair(newReceiveChainKey, newReceiveCounter)

            } catch (e: Exception) {
                Log.e(TAG, "Failed to evolve receive chain key for contact $contactId", e)
                throw e
            }
        }
    }

    /**
     * Reset key chain counters back to 0 for BOTH send and receive
     * This is used to fix key chain desynchronization issues
     * WARNING: Both parties must reset at the same time!
     */
    suspend fun resetKeyChainCounters(context: Context, contactId: Long) {
        withContext(Dispatchers.IO) {
            try {
                Log.w(TAG, "DEBUG: RESETTING key chain counters to 0 for contact $contactId")

                // Get current key chain state BEFORE reset
                val keyManager = KeyManager.getInstance(context)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

                val keyChainBefore = database.contactKeyChainDao().getKeyChainByContactId(contactId)
                Log.d(TAG, "DEBUG: Key chain BEFORE reset: sendCounter=${keyChainBefore?.sendCounter}, receiveCounter=${keyChainBefore?.receiveCounter}")

                // Reset both counters to 0
                val timestamp = System.currentTimeMillis()
                Log.d(TAG, "DEBUG: Calling database.contactKeyChainDao().resetCounters(contactId=$contactId, timestamp=$timestamp)")
                database.contactKeyChainDao().resetCounters(contactId, timestamp)
                Log.d(TAG, "DEBUG: Database update call completed")

                // Verify counters were actually reset
                val keyChainAfter = database.contactKeyChainDao().getKeyChainByContactId(contactId)
                Log.d(TAG, "DEBUG: Key chain AFTER reset: sendCounter=${keyChainAfter?.sendCounter}, receiveCounter=${keyChainAfter?.receiveCounter}")

                if (keyChainAfter?.sendCounter == 0L && keyChainAfter?.receiveCounter == 0L) {
                    Log.i(TAG, "DEBUG: VERIFIED: Key chain counters successfully reset to 0 for contact $contactId")
                } else {
                    Log.e(TAG, "DEBUG: VERIFICATION FAILED: Counters NOT at 0 after reset!")
                }

            } catch (e: Exception) {
                Log.e(TAG, "DEBUG: Failed to reset key chain counters for contact $contactId", e)
                throw e
            }
        }
    }
}
