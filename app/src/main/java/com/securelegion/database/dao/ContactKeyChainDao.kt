package com.securelegion.database.dao

import androidx.room.*
import com.securelegion.database.entities.ContactKeyChain

private const val DIRECT_SESSION_FROM = """
    FROM contacts AS c LEFT JOIN contact_key_chains AS k ON k.contactId = c.id
    WHERE c.id > 0 AND (:contactId IS NULL OR c.id = :contactId)
      AND c.friendshipStatus = :confirmed
      AND c.solanaAddress != :support
      AND c.torOnionAddress IS NOT :support AND c.messagingOnion IS NOT :support
"""

data class DirectSessionSource(@Embedded val row: DirectSessionRow, val peer: String, val blocked: Boolean)

/**
 * Data Access Object for ContactKeyChain operations
 * Manages progressive ephemeral key evolution state for each contact
 */
@Dao
interface ContactKeyChainDao {

    /**
     * Insert a new key chain for a contact (IGNORE if one already exists).
     * CRITICAL: REPLACE was causing aead::Error decryption failures in dual friend
     * request scenarios where Phase 2 and Phase 3 initialized with different KEM secrets.
     * KeyChainManager also guards against re-init, but IGNORE is defense-in-depth.
     * To truly re-initialize, delete the contact first (CASCADE deletes key chain).
     *
     * @param keyChain Key chain to insert
     * @return ID of inserted key chain, or -1 if already exists
     */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertKeyChain(keyChain: ContactKeyChain): Long

    /**
     * Update existing key chain
     * Used after evolving keys for each message
     */
    @Update
    suspend fun updateKeyChain(keyChain: ContactKeyChain)

    /**
     * Delete key chain for a contact
     * Called when contact is deleted (also handled by CASCADE)
     */
    @Delete
    suspend fun deleteKeyChain(keyChain: ContactKeyChain)

    /**
     * Get key chain by contact ID
     * Returns null if key chain doesn't exist (not initialized yet)
     *
     * @param contactId Contact ID
     * @return Key chain or null
     */
    @Query("SELECT * FROM contact_key_chains WHERE contactId = :contactId LIMIT 1")
    suspend fun getKeyChainByContactId(contactId: Long): ContactKeyChain?

    @Query("""
        SELECT c.id AS contactId, c.nickname, c.displayName,
               k.id IS NOT NULL AS hasSession, k.hybridState AS evidence
    """ + DIRECT_SESSION_FROM)
    fun observeDirectSessions(
        contactId: Long?,
        confirmed: String = com.securelegion.database.entities.Contact.FRIENDSHIP_CONFIRMED,
        support: String = com.securelegion.utils.SupportChatRepository.SUPPORT_CONTACT_ID
    ): kotlinx.coroutines.flow.Flow<List<DirectSessionRow>>

    // Synchronous so that both routes are evaluated on the same transaction thread.
    @Query("""
        SELECT c.id AS contactId, c.nickname, c.displayName,
               k.id IS NOT NULL AS hasSession, k.hybridState AS evidence,
               c.publicKeyBase64 AS peer, c.isBlocked AS blocked
    """ + DIRECT_SESSION_FROM)
    fun directSessionSources(
        contactId: Long?,
        confirmed: String = com.securelegion.database.entities.Contact.FRIENDSHIP_CONFIRMED,
        support: String = com.securelegion.utils.SupportChatRepository.SUPPORT_CONTACT_ID
    ): List<DirectSessionSource>

    /**
     * Update send chain key after sending a message
     * Atomically updates send chain key, send counter, and evolution timestamp
     *
     * @param contactId Contact ID
     * @param newSendChainKeyBase64 Evolved send chain key (Base64)
     * @param newSendCounter Incremented send counter
     * @param timestamp Evolution timestamp
     */
    @Query("""
        UPDATE contact_key_chains
        SET sendChainKeyBase64 = :newSendChainKeyBase64,
            sendCounter = :newSendCounter,
            lastEvolutionTimestamp = :timestamp
        WHERE contactId = :contactId AND sendCounter = :newSendCounter - 1
          AND sendChainKeyBase64 = :expectedKey
    """)
    suspend fun advanceSend(contactId: Long, expectedKey: String, newSendChainKeyBase64: String,
                            newSendCounter: Long, timestamp: Long): Int

    suspend fun updateSendChainKey(
        contactId: Long,
        expectedKey: String,
        newSendChainKeyBase64: String,
        newSendCounter: Long,
        timestamp: Long
    ) {
        check(advanceSend(contactId, expectedKey, newSendChainKeyBase64, newSendCounter, timestamp) == 1) {
            "Send chain changed during encryption"
        }
    }

    /**
     * Update receive chain key after receiving a message
     * Atomically updates receive chain key, receive counter, and evolution timestamp
     *
     * @param contactId Contact ID
     * @param newReceiveChainKeyBase64 Evolved receive chain key (Base64)
     * @param newReceiveCounter Counter after decryption. A skipped key does not advance it.
     * @param timestamp Evolution timestamp
     */
    @Query("""
        UPDATE contact_key_chains
        SET receiveChainKeyBase64 = :newReceiveChainKeyBase64,
            receiveCounter = :newReceiveCounter,
            lastEvolutionTimestamp = :timestamp,
            hybridState = CASE WHEN :verifiedDirect AND hybridState = 1
                AND length(exchangeFingerprint) > 0 THEN 2 ELSE hybridState END
        WHERE contactId = :contactId AND receiveCounter = :expectedCounter
          AND id = :chainId AND exchangeFingerprint IS :exchange
          AND receiveChainKeyBase64 = :expectedKey
          AND ((NOT :consumedSkipped AND :newReceiveCounter > receiveCounter) OR
               (:consumedSkipped AND :newReceiveCounter = receiveCounter AND :newReceiveChainKeyBase64 = :expectedKey))
    """)
    suspend fun advanceReceive(contactId: Long, expectedKey: String, expectedCounter: Long,
        newReceiveChainKeyBase64: String, newReceiveCounter: Long, timestamp: Long,
        chainId: Long, exchange: String?, verifiedDirect: Boolean, consumedSkipped: Boolean): Int

    suspend fun updateReceiveChainKey(
        previous: ContactKeyChain,
        newReceiveChainKeyBase64: String,
        newReceiveCounter: Long,
        timestamp: Long,
        verifiedDirect: Boolean = false,
        consumedSkipped: Boolean = false
    ) {
        check(advanceReceive(previous.contactId, previous.receiveChainKeyBase64, previous.receiveCounter,
            newReceiveChainKeyBase64, newReceiveCounter, timestamp, previous.id,
            previous.exchangeFingerprint, verifiedDirect, consumedSkipped) == 1) { "Receive chain changed during decryption" }
    }

    /**
     * Get all key chains (for debugging/diagnostics)
     */
    @Query("SELECT * FROM contact_key_chains")
    suspend fun getAllKeyChains(): List<ContactKeyChain>

    /**
     * Check if key chain exists for contact
     *
     * @param contactId Contact ID
     * @return True if key chain exists
     */
    @Query("SELECT EXISTS(SELECT 1 FROM contact_key_chains WHERE contactId = :contactId)")
    suspend fun keyChainExists(contactId: Long): Boolean

    /**
     * Delete all key chains (for testing or account wipe)
     */
    @Query("DELETE FROM contact_key_chains")
    suspend fun deleteAllKeyChains()

    /**
     * Get key chain count (for diagnostics)
     */
    @Query("SELECT COUNT(*) FROM contact_key_chains")
    suspend fun getKeyChainCount(): Int

    /**
     * Reset both send and receive counters to 0 for a contact
     * Used to fix key chain desynchronization issues
     * WARNING: Both parties must reset at the same time!
     */
    @Query("""
        UPDATE contact_key_chains
        SET sendCounter = 0,
            receiveCounter = 0,
            lastEvolutionTimestamp = :timestamp
        WHERE contactId = :contactId
    """)
    suspend fun resetCounters(contactId: Long, timestamp: Long)
}
