package com.securelegion.database

import android.util.Base64
import androidx.room.withTransaction
import com.securelegion.crypto.HybridSession
import com.securelegion.database.entities.ContactKeyChain
import com.securelegion.database.entities.SkippedMessageKey

/** Called only after successful account-chain decryption. The caller may include message insertion
 * in an enclosing transaction. A delayed frame must consume exactly its own single-use key.
 * Old skipped keys have no generation binding, so retain delivery without asserting provenance. */
internal suspend fun SecureLegionDatabase.commitDirectReceive(
    chain: ContactKeyChain,
    nextKey: ByteArray,
    nextCounter: Long,
    skipped: List<SkippedMessageKey>,
    consumed: SkippedMessageKey?,
    signed: Boolean,
    plaintext: String
) = withTransaction {
    val keys = skippedMessageKeyDao()
    if (consumed != null) {
        check(skipped.isEmpty() && consumed.contactId == chain.contactId && consumed.sequence < chain.receiveCounter)
        check(consumed.id == SkippedMessageKey.idFor(chain, consumed.sequence) ||
            consumed.id == "${chain.contactId}_${consumed.sequence}")
        check(keys.consume(consumed.id, consumed.messageKey) == 1) { "Skipped message already consumed" }
    }
    val bound = consumed == null || consumed.id == SkippedMessageKey.idFor(chain, consumed.sequence)
    contactKeyChainDao().updateReceiveChainKey(
        previous = chain,
        newReceiveChainKeyBase64 = Base64.encodeToString(nextKey, Base64.NO_WRAP),
        newReceiveCounter = nextCounter,
        timestamp = System.currentTimeMillis(),
        verifiedDirect = signed && bound && HybridSession.isDirectMessage(plaintext),
        consumedSkipped = consumed != null
    )
    if (skipped.isNotEmpty()) keys.insertAll(skipped)
}
