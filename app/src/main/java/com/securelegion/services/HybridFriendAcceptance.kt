package com.securelegion.services

import android.content.Context
import android.content.Intent
import android.util.Base64
import androidx.room.withTransaction
import com.securelegion.crypto.HybridSession
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.RustBridge
import com.securelegion.crypto.SessionDecision.Reason
import com.securelegion.crypto.SetupFailure
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.PendingFriendRequest as Retry
import com.securelegion.models.ContactCard
import com.securelegion.models.PendingFriendRequest as Request
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** Both acceptance screens use the original request UUID. Room owns the one wire response. */
internal object HybridFriendAcceptance {
    private val mutex = Mutex()
    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun reject(reason: Reason = Reason.LOST_EXCHANGE): Nothing = throw SetupFailure(reason)

    suspend fun checkPins(db: SecureLegionDatabase, peer: ContactCard, accepting: Boolean = false) {
        val x = b64(peer.x25519PublicKey)
        val ed = b64(peer.solanaPublicKey)
        val kem = b64(peer.kyberPublicKey)
        val matches = db.contactDao().setupPins(x, ed, peer.solanaAddress,
            peer.friendRequestOnion, peer.messagingOnion)
        if (matches.isEmpty()) return
        val saved = matches.singleOrNull() ?: reject(Reason.PIN_CONFLICT)
        if (saved.isBlocked || saved.x25519PublicKeyBase64 != x || saved.publicKeyBase64 != ed ||
            saved.solanaAddress != peer.solanaAddress || saved.friendRequestOnion != peer.friendRequestOnion ||
            saved.messagingOnion != peer.messagingOnion || saved.kyberPublicKeyBase64 != kem ||
            (accepting && db.contactKeyChainDao().keyChainExists(saved.id))) reject(Reason.PIN_CONFLICT)
    }

    suspend fun accept(context: Context, incoming: Request, peer: ContactCard) = withContext(Dispatchers.IO) {
        mutex.withLock {
            val app = context.applicationContext
            val keys = KeyManager.getInstance(app)
            val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
            val dao = db.pendingFriendRequestDao()
            val id = incoming.id
            val onion = peer.friendRequestOnion.trim()
            if (id.isBlank() || incoming.direction != Request.DIRECTION_INCOMING ||
                incoming.status != Request.STATUS_PENDING || onion.isBlank() ||
                normalizeFriendRequestOnion(incoming.ipfsCid) != normalizeFriendRequestOnion(onion) ||
                peer.messagingOnion.isBlank() || !RustBridge.validateHybridPeer(peer.x25519PublicKey, peer.kyberPublicKey))
                reject(Reason.PEER_KEY)
            val prefs = app.getSharedPreferences("friend_requests", Context.MODE_PRIVATE)
            fun snapshots() = prefs.getStringSet("pending_requests_v2", emptySet()).orEmpty().toSet()
            fun exact(set: Set<String>) = set.singleOrNull { raw ->
                runCatching { Request.fromJson(raw) == incoming }.getOrDefault(false)
            }
            synchronized(TorService.pendingRequestPrefsLock) {
                if (exact(snapshots()) == null) return@withContext
            }
            val now = System.currentTimeMillis()
            val incomingHash = friendRequestPayloadFingerprint(incoming.toJson().toByteArray())
            dao.expireAcceptances(now - HybridSession.MAX_AGE_MS)
            val saved = db.withTransaction {
                checkPins(db, peer, accepting = true)
                val prior = dao.acceptance(id)
                if (prior != null) {
                    if (prior.phase1PayloadJson != incomingHash || prior.acceptancePeer != b64(peer.x25519PublicKey) ||
                        prior.isFailed || prior.isCompleted || prior.hybridSharedSecretBase64 == null) reject()
                    prior
                } else {
                    val row = build(keys, incoming, peer, onion, incomingHash)
                    row.copy(id = dao.insertAcceptance(row))
                }
            }
            val wire = decodeStoredFriendRequestCiphertext(saved.phase2PayloadBase64) ?: reject()
            val outgoing = Request(peer.displayName, onion, Request.DIRECTION_OUTGOING, Request.STATUS_SENDING,
                timestamp = saved.createdAt, contactCardJson = saved.contactCardJson, id = id)
            // A crash before this commit leaves an inert row. A repeated tap reuses it verbatim.
            synchronized(TorService.pendingRequestPrefsLock) {
                val set = snapshots()
                val original = exact(set) ?: reject()
                check(app.getSharedPreferences("friend_request_retry_map", Context.MODE_PRIVATE)
                    .edit().putLong(id, saved.id).commit())
                check(prefs.edit().putStringSet("pending_requests_v2", set - original + outgoing.toJson()).commit())
            }
            check(dao.makeDueForManualRetry(saved.id, now) == 1)
            app.sendBroadcast(Intent("com.securelegion.FRIEND_REQUEST_STATUS_CHANGED").setPackage(app.packageName))
            TorService.acceptFriendRequestInBackground(id, onion, wire, app)
        }
    }

    internal fun build(keys: KeyManager, incoming: Request, peer: ContactCard, onion: String, hash: String): Retry {
        keys.verifySetupKeys()
        val own = ContactCard(
            displayName = checkNotNull(keys.getUsername()),
            solanaPublicKey = keys.getSolanaPublicKey(),
            x25519PublicKey = keys.getEncryptionPublicKey(),
            kyberPublicKey = keys.getKyberPublicKey(),
            solanaAddress = keys.getSolanaAddress(),
            friendRequestOnion = checkNotNull(keys.getFriendRequestOnion()),
            messagingOnion = checkNotNull(keys.getMessagingOnion()),
            voiceOnion = keys.getVoiceOnion().orEmpty(),
            contactPin = checkNotNull(keys.getContactPin()),
            inviteToken = keys.getInviteToken() ?: keys.generateAndStoreInviteToken(),
            ipfsCid = keys.deriveContactListCID(),
            timestamp = System.currentTimeMillis() / 1000
        )
        val result = RustBridge.hybridEncapsulate(peer.x25519PublicKey, peer.kyberPublicKey)
        try {
            if (result.size != 1664 || (0 until 64).none { result[it] != 0.toByte() }) reject(Reason.INVALID_SECRET)
            val ciphertext = result.copyOfRange(64, 1664)
            if (!HybridSession.validResponse(ciphertext)) reject(Reason.RESPONSE)
            val card = JSONObject(own.toJson())
            val message = JSONObject()
            incoming.encryptedReplyContext?.let {
                val binding = JSONObject(keys.decryptMessageContent(it))
                message.put("recipient_invite_token", binding.getString("recipient_invite_token"))
                message.put("request_nonce", binding.getString("request_nonce"))
                card.put("schema_version", 5)
            }
            val signed = message.put("contact_card", card).put("kyber_ciphertext", b64(ciphertext))
                .put("phase", 2).toString().toByteArray(Charsets.UTF_8)
            val signing = keys.getSigningKeyBytes()
            val signature = try { RustBridge.signData(signed, signing) } finally { signing.fill(0) }
            message.put("ed25519_public_key", b64(keys.getSigningPublicKey()))
                .put("signature", b64(signature)).put("signed_payload", b64(signed))
            val wire = RustBridge.encryptMessage(message.toString(), peer.x25519PublicKey)
            check(wire.isNotEmpty())
            val metadata = JSONObject().put("username", peer.displayName)
                .put("friend_request_onion", onion).put("messaging_onion", peer.messagingOnion)
                .put("x25519_public_key", b64(peer.x25519PublicKey))
                .put("kyber_public_key", b64(peer.kyberPublicKey))
                .put("signing_key", b64(peer.solanaPublicKey)).put("address", peer.solanaAddress)
                .put("response_hash", friendRequestPayloadFingerprint(wire))
            return Retry(recipientOnion = onion, phase = Retry.PHASE_2_SENT, direction = Retry.DIRECTION_OUTGOING,
                nextRetryAt = Long.MAX_VALUE, phase1PayloadJson = hash, phase2PayloadBase64 = b64(wire),
                contactCardJson = metadata.toString(), acceptanceId = incoming.id, acceptancePeer = b64(peer.x25519PublicKey),
                hybridSharedSecretBase64 = Base64.encodeToString(result, 0, 64, Base64.NO_WRAP))
        } finally { result.fill(0) }
    }

    fun recover(row: Retry, request: Request, peer: ContactCard): Pair<String, ByteArray> {
        val onion = normalizeFriendRequestOnion(peer.friendRequestOnion) ?: reject()
        if (row.phase != Retry.PHASE_2_SENT || row.direction != Retry.DIRECTION_OUTGOING ||
            row.isFailed || row.isCompleted || row.contactCardJson != request.contactCardJson ||
            normalizeFriendRequestOnion(row.recipientOnion) != onion ||
            System.currentTimeMillis() - row.createdAt !in 0 until HybridSession.MAX_AGE_MS) reject()
        val saved = JSONObject(row.contactCardJson ?: reject())
        if (normalizeFriendRequestOnion(saved.getString("friend_request_onion")) != onion ||
            saved.optString("x25519_public_key") != b64(peer.x25519PublicKey) ||
            saved.optString("kyber_public_key") != b64(peer.kyberPublicKey)) reject(Reason.PIN_CONFLICT)
        val wire = decodeStoredFriendRequestCiphertext(row.phase2PayloadBase64) ?: reject()
        val hash = friendRequestPayloadFingerprint(wire)
        val encoded = if (row.acceptanceId != null) {
            if (row.acceptanceId != request.id || row.acceptancePeer != b64(peer.x25519PublicKey) ||
                saved.optString("response_hash") != hash || saved.optString("messaging_onion") != peer.messagingOnion ||
                saved.optString("signing_key") != b64(peer.solanaPublicKey) ||
                saved.optString("address") != peer.solanaAddress) reject(Reason.PIN_CONFLICT)
            row.hybridSharedSecretBase64 ?: reject()
        } else {
            // Read-only compatibility with pre-71 outbox records. Never create another JSON secret.
            saved.optString("hybrid_shared_secret").takeIf { it.isNotEmpty() } ?: reject()
        }
        return hash to Base64.decode(encoded, Base64.NO_WRAP)
    }
}
