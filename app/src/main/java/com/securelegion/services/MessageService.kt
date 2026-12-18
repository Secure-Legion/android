package com.securelegion.services

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import com.securelegion.crypto.KeyChainManager
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.NLx402Manager
import com.securelegion.crypto.RustBridge
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.commitDirectReceive
import com.securelegion.database.entities.SkippedMessageKey
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceChatOutboundStore
import com.securelegion.database.DeviceLegacyTextRelay
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.database.entities.Contact
import com.securelegion.database.entities.Message
import com.securelegion.models.AckState
import com.securelegion.models.AckStateTracker
import com.securelegion.models.OutOfOrderBuffer
import com.securelegion.database.entities.ed25519PublicKeyBytes
import com.securelegion.database.entities.x25519PublicKeyBytes
import com.securelegion.database.entities.sendChainKeyBytes
import com.securelegion.database.entities.receiveChainKeyBytes
import com.securelegion.voice.CallSignaling
import com.securelegion.voice.VoiceCallManager
import com.securelegion.IncomingCallActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import androidx.room.withTransaction
import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Message Service - Handles encrypted P2P messaging over Tor
 *
 * Features:
 * - XChaCha20-Poly1305 encryption using libsodium
 * - Ed25519 digital signatures for authentication
 * - Tor hidden service communication
 * - Message persistence in encrypted SQLCipher database
 * - Delivery status tracking
 * - Message retry logic
 */
class MessageService(private val context: Context) {

    companion object {
        private const val TAG = "MessageService"

        // Throttle for TTL-expired -> TorService SOCKS failure reports (signal, not noise)
        @Volatile private var lastTtlReportMs: Long = 0L
        private const val TTL_REPORT_COOLDOWN_MS = 2_000L
        private const val PING_HANDSHAKE_PORT = 9150

        /** Fast Mode: skip PING/PONG for small payload types (2 hops instead of 4) */
        fun isFastModeEligible(messageType: String): Boolean {
            return messageType in listOf(
                com.securelegion.database.entities.Message.MESSAGE_TYPE_TEXT,
                com.securelegion.database.entities.Message.MESSAGE_TYPE_STICKER,
                com.securelegion.database.entities.Message.MESSAGE_TYPE_REACTION
            )
        }
        private const val PRECHECK_TIMEOUT_MS = 3500
        private const val RETRYABLE_BACKOFF_BASE_MS = 5_000L
        private const val RETRYABLE_BACKOFF_MAX_MS = 300_000L
        private const val HOST_UNREACHABLE_BACKOFF_BASE_MS = 10_000L
        private const val HOST_UNREACHABLE_BACKOFF_MAX_MS = 300_000L
        private const val RETRYABLE_JITTER_MAX_MS = 2_000L
        private const val STATUS4_DIAG_COOLDOWN_MS = 30_000L
        private const val FAST_RETRY_REARM_MS = 10_000L
        private const val NORMAL_RETRY_REARM_MS = 20_000L
        private const val NORMAL_FAST_ACK_RETRY_CUTOFF_MS = 60_000L
        private const val FAST_FLUSH_COALESCE_MS = 1_500L
        private const val FAST_FLUSH_NORMAL_LIMIT = 10
        private const val FAST_FLUSH_AGGRESSIVE_LIMIT = 20
        private const val MAX_STORED_PAYLOAD_FAST_RETRIES = 3

        private data class RetryablePeerState(
            var streak: Int = 0,
            var suppressUntilMs: Long = 0L,
            var lastStatus4DiagMs: Long = 0L
        )

        private val retryablePeerState = ConcurrentHashMap<String, RetryablePeerState>()
        private val pingSendInFlight = ConcurrentHashMap.newKeySet<Long>()
        private val blobSendInFlight = ConcurrentHashMap.newKeySet<Long>()
        private val contactBlobSendMutexes = ConcurrentHashMap<Long, Mutex>()
        private val contactSendChainMutexes = ConcurrentHashMap<Long, Mutex>()
        private val contactImmediateDeliveryMutexes = ConcurrentHashMap<Long, Mutex>()
        private val forceFreshFastAckRetryOnNextCycle = AtomicBoolean(false)
        private val lastFastFlushAtByContact = ConcurrentHashMap<Long, Long>()

        private fun peerKey(onion: String): String = onion.trim().lowercase()

        private fun getRetryableCooldownMs(onion: String, nowMs: Long = SystemClock.elapsedRealtime()): Long {
            val state = retryablePeerState[peerKey(onion)] ?: return 0L
            return synchronized(state) {
                (state.suppressUntilMs - nowMs).coerceAtLeast(0L)
            }
        }

        private fun hasRecentRetryableFailures(onion: String): Boolean {
            val state = retryablePeerState[peerKey(onion)] ?: return false
            return synchronized(state) { state.streak > 0 }
        }

        private fun registerRetryableFailure(onion: String, isHostUnreachable: Boolean, nowMs: Long = SystemClock.elapsedRealtime()): Long {
            val key = peerKey(onion)
            val state = retryablePeerState.computeIfAbsent(key) { RetryablePeerState() }
            return synchronized(state) {
                state.streak = (state.streak + 1).coerceAtMost(6)
                val baseMs = if (isHostUnreachable) HOST_UNREACHABLE_BACKOFF_BASE_MS else RETRYABLE_BACKOFF_BASE_MS
                val capMs = if (isHostUnreachable) HOST_UNREACHABLE_BACKOFF_MAX_MS else RETRYABLE_BACKOFF_MAX_MS
                val exponential = (baseMs * (1L shl (state.streak - 1))).coerceAtMost(capMs)
                val jitter = ThreadLocalRandom.current().nextLong(RETRYABLE_JITTER_MAX_MS + 1L)
                val delayMs = (exponential + jitter).coerceAtMost(capMs + RETRYABLE_JITTER_MAX_MS)
                state.suppressUntilMs = maxOf(state.suppressUntilMs, nowMs + delayMs)
                (state.suppressUntilMs - nowMs).coerceAtLeast(0L)
            }
        }

        internal fun clearRetryableFailureState(onion: String) {
            retryablePeerState.remove(peerKey(onion))
        }

        internal fun clearAllRetryableFailureState() {
            retryablePeerState.clear()
        }

        private fun shouldRunStatus4Diagnostics(onion: String, nowMs: Long = SystemClock.elapsedRealtime()): Boolean {
            val state = retryablePeerState.computeIfAbsent(peerKey(onion)) { RetryablePeerState() }
            return synchronized(state) {
                if (nowMs - state.lastStatus4DiagMs < STATUS4_DIAG_COOLDOWN_MS) {
                    false
                } else {
                    state.lastStatus4DiagMs = nowMs
                    true
                }
            }
        }

        private fun computeBlobMessageIdFromEncryptedPayload(encryptedPayloadBase64: String): String? {
            return try {
                val encryptedBytes = Base64.decode(encryptedPayloadBase64, Base64.NO_WRAP)
                val hash = MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                "blob_" + Base64.encodeToString(hash, Base64.NO_WRAP).take(28)
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Resolve reaction target to a local messageId.
         * Handles cross-device mismatch where sender targets blob_* while receiver stores deterministic IDs.
         */
        suspend fun resolveReactionTargetIdForContact(
            database: SecureLegionDatabase,
            contactId: Long,
            targetMessageId: String?,
            targetBlobId: String?
        ): String? {
            val directTarget = targetMessageId?.takeIf { it.isNotBlank() }
            val blobTarget = targetBlobId?.takeIf { it.isNotBlank() }

            if (directTarget != null && database.messageDao().messageExists(directTarget)) {
                return directTarget
            }
            if (blobTarget != null && database.messageDao().messageExists(blobTarget)) {
                return blobTarget
            }
            if (blobTarget != null) {
                val dao = database.messageDao()
                dao.getMessageByCorrelationId(blobTarget)?.let { if (it.contactId == contactId) return it.messageId }
                val rows = dao.getBlobLookupRows(contactId)
                val mapped = rows.firstOrNull { row ->
                    val computedBlob = dao.getEncryptedPayload(row.id)?.let { computeBlobMessageIdFromEncryptedPayload(it) }
                    computedBlob == blobTarget
                }?.messageId
                if (!mapped.isNullOrBlank()) return mapped
            }
            return directTarget
        }

        /**
         * ACK State Tracker - Enforces strict ACK ordering per message
         * CRITICAL: Prevents out-of-order ACKs from causing permanent crypto desync
         *
         * State machine: NONE -> PING_ACKED -> PONG_ACKED -> MESSAGE_ACKED
         * Only valid transitions are allowed; all others are silently dropped
         *
         * THREAD SAFETY: Internally uses ConcurrentHashMap and CopyOnWriteArraySet
         * Safely accessed from TorService background thread, MessageRetryWorker, and UI threads
         */
        private val ackTracker = AckStateTracker()

        /**
         * Buffered out-of-order message waiting for gap to fill
         */
        data class BufferedMessage(
            val sequence: Long,
            val encryptedData: String,
            val senderPublicKey: ByteArray,
            val senderOnionAddress: String,
            val messageType: String,
            val voiceDuration: Int?,
            val selfDestructAt: Long?,
            val requiresReadReceipt: Boolean,
            val pingId: String?,
            val timestamp: Long
        )

        /**
         * Buffer for out-of-order messages per contact (legacy, deprecated)
         * Key: contactId, Value: Map of sequence -> BufferedMessage
         *
         * THREAD SAFETY: Uses ConcurrentHashMap for thread-safe concurrent access
         */
        private val messageBuffer = java.util.concurrent.ConcurrentHashMap<Long, java.util.concurrent.ConcurrentHashMap<Long, BufferedMessage>>()

        /**
         * Gap timeout buffers per contact
         * Detects and handles permanent message loss (gaps exceeding MAX_SKIP)
         * Key: contactId, Value: OutOfOrderBuffer instance
         *
         * CRITICAL: Prevents unbounded memory growth and conversation hangs
         * when messages are permanently lost (don't arrive within gap timeout)
         *
         * THREAD SAFETY: Uses ConcurrentHashMap with OutOfOrderBuffer instances
         * that internally use CopyOnWriteArrayList and @Volatile fields
         * Safely accessed from message receive path and gap timeout checks
         */
        private val gapTimeoutBuffers = java.util.concurrent.ConcurrentHashMap<Long, OutOfOrderBuffer>()

        /**
         * Get the shared ACK State Tracker instance
         * Used by TorService to check ACK validity before processing
         * Ensures all ACKs go through the state machine (prevents duplicates and out-of-order)
         */
        fun getAckTracker(): AckStateTracker = ackTracker

        /**
         * Generate a cryptographically random 24-byte nonce for ping ID
         * Returns hex-encoded string (48 characters)
         * This matches the format Rust PingToken expects
         */
        fun generatePingId(): String {
            val nonce = ByteArray(24)
            java.security.SecureRandom().nextBytes(nonce)
            return nonce.joinToString("") { "%02x".format(it) }
        }

        /**
         * Generate a cryptographically random 64-bit nonce for message ID determinism
         *
         * CRITICAL: This is generated ONCE at message creation and NEVER regenerated.
         * It is stored in the Message entity and reused for every retry, ensuring:
         * - Same plaintext + same contacts = same messageId (stable identity)
         * - Retries resend the EXACT SAME message (no ghost duplicates)
         * - Crash recovery reconstructs the same ID (deterministic)
         *
         * Why: If messageNonce is regenerated on retry, the messageId changes,
         * creating ghost duplicates. The receiver thinks each retry is a new message.
         *
         * @return Random 64-bit long (8 bytes of entropy)
         */
        fun generateMessageNonce(): Long {
            return java.security.SecureRandom().nextLong()
        }

        /**
         * Generate a stable, deterministic message ID from message metadata
         *
         * ==================== PHASE 1.2: SORTED PUBKEYS ====================
         * For 1-to-1 chats, both Alice and Bob MUST derive the same conversationId.
         * This requires sorted pubkeys in the hash input.
         *
         * SCENARIO (why this matters):
         * Alice sends to Bob:
         * Alice computes: conversationId = sort([AlicePubKey, BobPubKey])
         * -> "AlicePubKey|BobPubKey" (alphabetically sorted)
         *
         * Bob receives from Alice:
         * Bob computes: conversationId = sort([AlicePubKey, BobPubKey])
         * -> "AlicePubKey|BobPubKey" (SAME order, because it's sorted)
         *
         * WITHOUT SORTING (broken):
         * Alice: conversationId = "AlicePubKey|BobPubKey"
         * Bob: conversationId = "BobPubKey|AlicePubKey" <- DIFFERENT!
         * -> Two separate threads, broken dedup, "why do I see two chats?" bug
         *
         * Hash inputs (in this exact order for consistent ordering):
         * v1 || conversationId || senderEd25519 || recipientEd25519 || plaintextHash || messageNonce
         *
         * Where:
         * - v1: Version string ("v1")
         * - conversationId: SORTED pair of Ed25519 public keys (this is PHASE 1.2)
         * - senderEd25519: Base64-encoded Ed25519 public key of sender
         * - recipientEd25519: Base64-encoded Ed25519 public key of recipient
         * - plaintextHash: SHA-256 hash of plaintext content (hex-encoded)
         * - messageNonce: The 64-bit random nonce (stored in Message entity)
         *
         * Why no timestamp:
         * Timestamp breaks crash recovery. After app crash/recreate, we load the
         * Message from DB using the stored messageNonce and recompute the ID.
         * If timestamp was in the hash, the ID would be different (broken determinism).
         *
         * Why messageNonce:
         * Ensures this message (even if retried 100 times with same plaintext)
         * has a unique ID that's ALWAYS the same across retries.
         *
         * MANDATORY INVARIANT (DO NOT BREAK):
         * - conversationId MUST be computed from SORTED public keys
         * - sort() must use lexicographic (string) ordering
         * - Both sender and receiver independently compute same conversationId
         * - This ensures dedup works across both devices
         *
         * @param plaintext The message content
         * @param senderEd25519Base64 The sender's Ed25519 public key (Base64)
         * @param recipientEd25519Base64 The recipient's Ed25519 public key (Base64)
         * @param messageNonce The per-message random nonce (generated once at creation)
         * @return Deterministic messageId (Base64-encoded, 32 chars)
         */
        fun generateDeterministicMessageId(
            plaintext: String,
            senderEd25519Base64: String,
            recipientEd25519Base64: String,
            messageNonce: Long
        ): String {
            // Compute SHA-256(plaintext)
            val plaintextHash = MessageDigest.getInstance("SHA-256")
                .digest(plaintext.toByteArray())
                .joinToString("") { "%02x".format(it) }

            // PHASE 1.2: SORTED PUBKEYS (MANDATORY)
            // Sort keys lexicographically to ensure Alice and Bob derive the same conversationId
            // Alice: sort([AlicePubKey, BobPubKey]) -> "AlicePubKey|BobPubKey"
            // Bob: sort([AlicePubKey, BobPubKey]) -> "AlicePubKey|BobPubKey" (SAME!)
            // Without sorting: Alice gets "A|B", Bob gets "B|A" -> TWO SEPARATE THREADS
            // DO NOT REMOVE SORTING or 1-to-1 chats will break
            val sortedKeys = listOf(senderEd25519Base64, recipientEd25519Base64).sorted()
            val conversationId = sortedKeys.joinToString("|")

            // Hash input: v1 || conversationId || senderEd25519 || recipientEd25519 || plaintextHash || messageNonce
            val hashInput = "v1||$conversationId||$senderEd25519Base64||$recipientEd25519Base64||$plaintextHash||$messageNonce"

            // Compute SHA-256(hashInput)
            val messageIdHash = MessageDigest.getInstance("SHA-256")
                .digest(hashInput.toByteArray())

            // Base64-encode and take first 32 characters (256 bits / 8 * 4 = 128 chars, so 32 is reasonable)
            return android.util.Base64.encodeToString(messageIdHash, android.util.Base64.NO_WRAP).take(32)
        }

        /**
         * Schedule retry for a message
         * Used by MessageRetryWorker to track retry attempts
         * Increments retry count and updates last retry timestamp with exponential backoff
         * Persists the updated message to the database (suspend operation)
         *
         * @param database The SecureLegion database for persistence
         * @param message The message to retry
         */
        suspend fun scheduleRetry(database: SecureLegionDatabase, message: Message) {
            try {
                // Calculate exponential backoff (clamped — see Message.computeRetryDelay)
                val retryCount = message.retryCount + 1
                val nextRetryDelay = Message.computeRetryDelay(retryCount)
                val now = System.currentTimeMillis()

                // CRITICAL: Use partial update to avoid overwriting delivery status
                // (fixes race where MESSAGE_ACK sets delivered=true between read and write)
                database.messageDao().updateRetrySchedule(
                    message.id,
                    retryCount,
                    now,
                    now + nextRetryDelay
                )
                Log.d(TAG, "Scheduled retry #$retryCount for message ${message.messageId}, next retry in ${nextRetryDelay}ms")
            } catch (e: Exception) {
                Log.e(TAG, "Failed to schedule retry for message ${message.messageId}", e)
            }
        }

        /**
         * Get or create the gap timeout buffer for a contact
         * Used to detect and handle permanent message loss
         */
        fun getGapTimeoutBuffer(contactId: Long): OutOfOrderBuffer {
            return gapTimeoutBuffers.getOrPut(contactId) {
                OutOfOrderBuffer(gapTimeoutSeconds = 30L)
            }
        }

        /**
         * Clear gap timeout buffer when contact/thread is deleted
         * Prevents memory leaks from deleted contacts
         */
        fun clearGapTimeoutBuffer(contactId: Long) {
            gapTimeoutBuffers.remove(contactId)?.apply {
                clear()
                Log.d(TAG, "Cleared gap timeout buffer for contact $contactId")
            }
        }

        /**
         * Check for gap timeouts on all contacts
         * Called periodically to detect and handle permanent message loss
         */
        fun checkAllGapTimeouts(): Map<Long, List<LongRange>> {
            val lostGaps = mutableMapOf<Long, List<LongRange>>()

            gapTimeoutBuffers.forEach { (contactId, buffer) ->
                val lostRanges = buffer.checkForGapTimeout()
                if (lostRanges.isNotEmpty()) {
                    lostGaps[contactId] = lostRanges
                    Log.w(TAG, "Gap timeout detected for contact $contactId: ${lostRanges.size} gaps")
                }
            }

            return lostGaps
        }
    }

    private val keyManager = KeyManager.getInstance(context)

    private suspend fun <T> withContactSendChainLock(contactId: Long, block: suspend () -> T): T {
        val mutex = contactSendChainMutexes.computeIfAbsent(contactId) { Mutex() }
        return mutex.withLock { block() }
    }

    private suspend fun <T> withContactImmediateDeliveryLock(contactId: Long, block: suspend () -> T): T {
        val mutex = contactImmediateDeliveryMutexes.computeIfAbsent(contactId) { Mutex() }
        return mutex.withLock { block() }
    }

    private suspend fun awaitFastSendGate(
        label: String,
        timeoutMs: Long = com.securelegion.network.TransportGate.TIMEOUT_SEND_MS
    ): Boolean {
        val gateOpen = TorService.getTransportGate()?.awaitOpen(timeoutMs) ?: true
        if (!gateOpen) {
            Log.w(TAG, "[$label] Transport gate closed; deferring fast send until Tor + messaging HS are ready")
        }
        return gateOpen
    }

    private fun broadcastMessageStatusChanged(contactId: Long) {
        context.sendBroadcast(Intent("com.securelegion.MESSAGE_RECEIVED").apply {
            setPackage(context.packageName)
            putExtra("CONTACT_ID", contactId)
        })
    }

    private suspend fun markPingTransportSent(
        database: SecureLegionDatabase,
        messageId: Long,
        contactId: Long
    ) {
        val fresh = database.messageDao().getMessageById(messageId) ?: return
        val nextStatus = when (fresh.status) {
            Message.STATUS_DELIVERED,
            Message.STATUS_READ,
            Message.STATUS_SENT,
            Message.STATUS_PONG_RECEIVED,
            Message.STATUS_EXPIRED -> fresh.status
            else -> Message.STATUS_PING_SENT
        }

        if (!fresh.pingDelivered || fresh.status != nextStatus) {
            database.messageDao().updatePingDeliveredStatus(
                messageId = fresh.id,
                pingDelivered = true,
                status = nextStatus
            )
            broadcastMessageStatusChanged(contactId)
            Log.d(TAG, "Marked ${fresh.messageId} as sent for UI (status=$nextStatus)")
        }
    }

    private fun messageTypeByteFor(messageType: String): Byte {
        return when (messageType) {
            Message.MESSAGE_TYPE_VOICE -> 0x04.toByte()
            Message.MESSAGE_TYPE_IMAGE -> 0x09.toByte()
            Message.MESSAGE_TYPE_PAYMENT_REQUEST -> 0x0A.toByte()
            Message.MESSAGE_TYPE_PAYMENT_SENT -> 0x0B.toByte()
            Message.MESSAGE_TYPE_PAYMENT_ACCEPTED -> 0x0C.toByte()
            Message.MESSAGE_TYPE_STICKER -> 0x0E.toByte()
            Message.MESSAGE_TYPE_PROFILE_UPDATE -> 0x0F.toByte()
            Message.MESSAGE_TYPE_REACTION -> 0x10.toByte()
            else -> 0x03.toByte()
        }
    }

    private suspend fun applyFastSendResult(
        database: SecureLegionDatabase,
        savedMessage: Message,
        contact: Contact,
        encryptedBytes: ByteArray,
        wireType: Byte,
        label: String
    ): Boolean {
        val onion = contact.messagingOnion.orEmpty()
        val pingId = savedMessage.pingId
        if (onion.isBlank()) {
            Log.w(TAG, "[$label] Missing messaging onion for ${savedMessage.messageId}; falling back")
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            return false
        }
        if (pingId.isNullOrBlank()) {
            Log.w(TAG, "[$label] Missing pingId for ${savedMessage.messageId}; falling back")
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            return false
        }
        if (!awaitFastSendGate(label)) {
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            return false
        }

        val resultJson = try {
            RustBridge.sendMessageDirect(
                onion,
                encryptedBytes,
                wireType,
                savedMessage.messageId,
                pingId
            )
        } catch (e: Exception) {
            Log.w(TAG, "[$label] Direct send threw for ${savedMessage.messageId}; falling back: ${e.message}")
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            return false
        }

        val json = resultJson?.let { runCatching { JSONObject(it) }.getOrNull() }
        if (json?.optBoolean("success", false) != true) {
            val error = json?.optString("error")?.takeIf { it.isNotBlank() } ?: "success=false/null"
            Log.w(TAG, "[$label] Direct send failed for ${savedMessage.messageId}; falling back: $error")
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            return false
        }

        if (json.optBoolean("ackReceived", false)) {
            database.messageDao().updateMessageDeliveredStatus(
                savedMessage.id,
                true,
                Message.STATUS_DELIVERED
            )
            broadcastMessageStatusChanged(savedMessage.contactId)
            Log.i(TAG, "[$label] Sent + MESSAGE_ACK verified: ${savedMessage.messageId}")
        } else {
            database.messageDao().updatePingDeliveredStatus(
                savedMessage.id,
                pingDelivered = true,
                status = Message.STATUS_SENT
            )
            val now = System.currentTimeMillis()
            database.messageDao().stampRetryCooldown(
                savedMessage.id,
                now,
                now + retryRearmMsFor(savedMessage)
            )
            broadcastMessageStatusChanged(savedMessage.contactId)
            Log.i(TAG, "[$label] Sent, waiting for async MESSAGE_ACK: ${savedMessage.messageId}")
        }

        clearRetryableFailureState(onion)
        com.securelegion.network.ArtiPeerHealthGate.recordSuccess(onion)
        return true
    }

    private fun scheduleWarmupPingRetry(message: Message, delayMs: Long, label: String) {
        CoroutineScope(Dispatchers.IO).launch {
            delay(delayMs + 500)
            try {
                val retryResult = sendPingForMessage(message)
                if (retryResult.isSuccess) {
                    Log.i(TAG, "[$label] Fallback PING retry succeeded after warm-up for ${message.messageId}")
                } else {
                    Log.w(TAG, "[$label] Fallback PING retry failed for ${message.messageId}: ${retryResult.exceptionOrNull()?.message}")
                }
            } catch (e: Exception) {
                Log.w(TAG, "[$label] Fallback PING retry threw for ${message.messageId}: ${e.message}")
            }
        }
    }

    private suspend fun sendFallbackPingAfterFastFailure(message: Message, label: String) {
        try {
            val sendResult = sendPingForMessage(message)
            if (sendResult.isSuccess) {
                Log.i(TAG, "[$label] Fallback PING sent/stored for ${message.messageId}")
                return
            }

            val errorMsg = sendResult.exceptionOrNull()?.message ?: "Unknown error"
            Log.w(TAG, "[$label] Fallback PING failed for ${message.messageId}: $errorMsg")
            if (errorMsg.contains("warming up")) {
                val delayMs = Regex("retry in (\\d+)ms").find(errorMsg)?.groupValues?.get(1)?.toLongOrNull() ?: 2000L
                scheduleWarmupPingRetry(message, delayMs, label)
            }
        } catch (e: Exception) {
            Log.w(TAG, "[$label] Fallback PING threw for ${message.messageId}: ${e.message}")
        }
    }

    private fun scheduleInitialMessageDelivery(
        database: SecureLegionDatabase,
        savedMessage: Message,
        contact: Contact,
        encryptedBytes: ByteArray,
        isFastMode: Boolean
    ) {
        CoroutineScope(Dispatchers.IO).launch {
            withContactImmediateDeliveryLock(savedMessage.contactId) {
                if (isFastMode) {
                    Log.i(TAG, "[FAST_MODE] Sending directly: ${savedMessage.messageId}")
                    if (!blobSendInFlight.add(savedMessage.id))
                        return@withContactImmediateDeliveryLock
                    val fastSucceeded = try {
                        applyFastSendResult(
                            database = database,
                            savedMessage = savedMessage,
                            contact = contact,
                            encryptedBytes = encryptedBytes,
                            wireType = 0x03.toByte(),
                            label = "FAST_MODE text"
                        )
                    } finally { blobSendInFlight.remove(savedMessage.id) }
                    if (!fastSucceeded) {
                        sendFallbackPingAfterFastFailure(savedMessage, "FAST_MODE text")
                    }
                    return@withContactImmediateDeliveryLock
                }

                Log.i(TAG, "Message queued successfully: ${savedMessage.messageId} (Ping ID: ${savedMessage.pingId})")
                Log.d(TAG, "Attempting immediate Ping send...")
                try {
                    val sendResult = sendPingForMessage(savedMessage)
                    if (sendResult.isSuccess) {
                        Log.i(TAG, "Ping sent successfully, will poll for Pong later")
                    } else {
                        val errorMsg = sendResult.exceptionOrNull()?.message ?: "Unknown error"
                        Log.w(TAG, "Ping send failed: $errorMsg")
                        if (errorMsg.contains("warming up")) {
                            val delayMs = Regex("retry in (\\d+)ms").find(errorMsg)?.groupValues?.get(1)?.toLongOrNull() ?: 2000L
                            scheduleWarmupPingRetry(savedMessage, delayMs, "initial text")
                        }
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "Immediate Ping send failed, retry worker will retry: ${e.message}")
                }
            }
        }
    }

    private fun isHostUnreachableError(error: String): Boolean {
        return error.contains("status 4", ignoreCase = true) ||
            error.contains("Host unreachable", ignoreCase = true)
    }

    private suspend fun handleStoredPayloadFastFailure(
        database: SecureLegionDatabase,
        message: Message,
        onion: String,
        error: String,
        reason: String
    ) {
        val latest = database.messageDao().getMessageById(message.id)
        if (latest == null || latest.messageDelivered) {
            return
        }

        registerRetryableFailure(onion, isHostUnreachableError(error))
        com.securelegion.network.ArtiPeerHealthGate.recordFailure(onion)

        val now = System.currentTimeMillis()
        val newRetryCount = latest.retryCount + 1
        val nextDelay = Message.computeRetryDelay(newRetryCount)
        database.messageDao().updateRetryStateWithError(
            latest.id,
            newRetryCount,
            now,
            now + nextDelay,
            "Stored fast resend failed ($reason): ${error.take(220)}"
        )

        if (newRetryCount >= MAX_STORED_PAYLOAD_FAST_RETRIES && latest.status != Message.STATUS_PING_SENT) {
            database.messageDao().updatePingDeliveredStatus(
                latest.id,
                pingDelivered = false,
                status = Message.STATUS_PING_SENT
            )
            Log.w(TAG, "[STORED_FAST:$reason] ${latest.messageId}: downgraded to PING_SENT after $newRetryCount direct failures")
        }
    }

    private suspend fun cleanupPongSessionIfNeeded(message: Message) {
        if (message.status != Message.STATUS_PONG_RECEIVED && message.status != Message.STATUS_FAILED) {
            return
        }
        val pingId = message.pingId ?: return
        try {
            RustBridge.removePongSession(pingId)
            Log.d(TAG, "Cleaned up Pong session after stored fast resend for pingId=${pingId.take(8)}")
        } catch (e: Exception) {
            Log.w(TAG, "Stored fast resend Pong cleanup failed for pingId=${pingId.take(8)}: ${e.message}")
        }
    }

    private suspend fun sendStoredPayloadFast(
        database: SecureLegionDatabase,
        message: Message,
        contact: Contact,
        reason: String,
        ignoreRetryTimers: Boolean = false,
        ignorePeerCooldown: Boolean = false,
        allowPreflight: Boolean = true
    ): Boolean {
        if (!blobSendInFlight.add(message.id)) {
            Log.d(TAG, "[STORED_FAST:$reason] Skipping duplicate in-flight resend for ${message.messageId}")
            return false
        }

        try {
            val now = System.currentTimeMillis()
            val fresh = database.messageDao().getMessageById(message.id) ?: return false
            if (fresh.messageDelivered || fresh.status == Message.STATUS_DELIVERED || fresh.status == Message.STATUS_READ) {
                Log.d(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: already delivered")
                return false
            }
            if (fresh.status == Message.STATUS_EXPIRED || now - fresh.timestamp > Message.MESSAGE_EXPIRY_MS) {
                database.messageDao().updateMessageStatus(fresh.id, Message.STATUS_EXPIRED)
                Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: expired, stopping retry")
                return false
            }

            val pingId = fresh.pingId
            if (pingId.isNullOrBlank()) {
                Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: missing pingId")
                return false
            }

            val onion = contact.messagingOnion?.trim().orEmpty()
            if (onion.isBlank()) {
                Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: contact has no messaging onion")
                return false
            }

            val ourMessagingOnion = keyManager.getMessagingOnion()
            if (ourMessagingOnion != null && onion == ourMessagingOnion) {
                Log.e(TAG, "SELF_SEND_BLOCKED: contact ${contact.displayName} has OUR .onion in stored fast resend")
                return false
            }

            if (!ignoreRetryTimers && fresh.nextRetryAtMs != null && fresh.nextRetryAtMs > now) {
                Log.d(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: message backoff active")
                return false
            }

            if (!ignorePeerCooldown) {
                val peerCooldownMs = getRetryableCooldownMs(onion)
                if (peerCooldownMs > 0L) {
                    Log.d(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: peer cooldown active (${peerCooldownMs}ms)")
                    return false
                }
            }

            if (allowPreflight && com.securelegion.network.ArtiPeerHealthGate.shouldPreflight(onion)) {
                val ok = com.securelegion.network.ArtiPeerHealthGate.runPreflight(onion, PING_HANDSHAKE_PORT)
                if (!ok) {
                    Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: preflight failed")
                    return false
                }
            }

            val encryptedBase64 = fresh.encryptedPayload
                ?: database.messageDao().getEncryptedPayload(fresh.id)
            if (encryptedBase64.isNullOrBlank()) {
                Log.e(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: missing encrypted payload")
                return false
            }

            val encryptedBytes = Base64.decode(encryptedBase64, Base64.NO_WRAP)
            val typeByte = messageTypeByteFor(fresh.messageType)
            Log.i(TAG, "[STORED_FAST:$reason] Re-sending ${fresh.messageId} status=${fresh.status} age=${(now - fresh.timestamp) / 1000}s")

            val resultJson = try {
                RustBridge.sendMessageDirect(onion, encryptedBytes, typeByte, fresh.messageId, pingId)
            } catch (e: Exception) {
                val error = e.message ?: "sendMessageDirect threw"
                handleStoredPayloadFastFailure(database, fresh, onion, error, reason)
                Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: send threw: $error")
                return false
            }

            val result = resultJson?.let { JSONObject(it) }
            if (result?.optBoolean("success", false) == true) {
                val ackReceived = result.optBoolean("ackReceived", false)
                if (ackReceived) {
                    database.messageDao().updateMessageDeliveredStatus(
                        fresh.id,
                        true,
                        Message.STATUS_DELIVERED
                    )
                    broadcastMessageStatusChanged(fresh.contactId)
                    Log.i(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: sent and verified by MESSAGE_ACK")
                } else {
                    database.messageDao().updatePingDeliveredStatus(
                        fresh.id,
                        pingDelivered = true,
                        status = Message.STATUS_SENT
                    )
                    database.messageDao().stampRetryCooldown(
                        fresh.id,
                        now,
                        now + retryRearmMsFor(fresh)
                    )
                    broadcastMessageStatusChanged(fresh.contactId)
                    Log.i(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: sent, waiting for async MESSAGE_ACK")
                }
                clearRetryableFailureState(onion)
                com.securelegion.network.ArtiPeerHealthGate.recordSuccess(onion)
                cleanupPongSessionIfNeeded(fresh)
                return true
            }

            val error = result?.optString("error")?.takeIf { it.isNotBlank() }
                ?: "sendMessageDirect returned success=false"
            handleStoredPayloadFastFailure(database, fresh, onion, error, reason)
            Log.w(TAG, "[STORED_FAST:$reason] ${fresh.messageId}: failed: $error")
            return false
        } catch (e: Exception) {
            Log.e(TAG, "[STORED_FAST:$reason] Error re-sending ${message.messageId}", e)
            return false
        } finally {
            blobSendInFlight.remove(message.id)
        }
    }

    private suspend fun drainStoredPayloadFastQueue(
        database: SecureLegionDatabase,
        now: Long,
        aggressive: Boolean,
        reason: String
    ): Int {
        val cutoffMs = if (aggressive) now else now - NORMAL_FAST_ACK_RETRY_CUTOFF_MS
        val limit = if (aggressive) FAST_FLUSH_AGGRESSIVE_LIMIT else FAST_FLUSH_NORMAL_LIMIT
        val candidates = database.messageDao().getStoredPayloadFastRetryCandidates(cutoffMs, limit)
        if (candidates.isEmpty()) {
            return 0
        }

        Log.i(TAG, "[STORED_FAST:$reason] Phase 0: ${candidates.size} stored payload candidate(s), aggressive=$aggressive")
        val gateOpen = awaitFastSendGate(
            "STORED_FAST_$reason",
            com.securelegion.network.TransportGate.TIMEOUT_QUICK_MS
        )
        if (!gateOpen) {
            return 0
        }

        var sentCount = 0
        for (candidate in candidates) {
            val contact = database.contactDao().getContactById(candidate.contactId) ?: continue
            if (sendStoredPayloadFast(
                    database = database,
                    message = candidate,
                    contact = contact,
                    reason = reason,
                    ignoreRetryTimers = aggressive,
                    ignorePeerCooldown = aggressive,
                    allowPreflight = !aggressive
                )
            ) {
                sentCount++
            }
        }
        return sentCount
    }

    suspend fun flushNow(
        aggressive: Boolean = false,
        reason: String = "manual"
    ): Result<Int> = withContext(Dispatchers.IO) {
        try {
            if (TorService.isTransportQuarantined()) {
                val remainingMs = TorService.getTransportQuarantineRemainingMs()
                Log.w(TAG, "flushNow($reason): transport quarantine active (${remainingMs}ms remaining)")
                return@withContext Result.success(0)
            }

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val cleared = database.messageDao().clearAllRetryBackoff()
            if (cleared > 0) {
                Log.i(TAG, "flushNow($reason): cleared retry backoff on $cleared outbound message(s)")
            }

            if (aggressive) {
                clearAllRetryableFailureState()
                com.securelegion.network.ArtiPeerHealthGate.resetAll()
                forceFreshFastAckRetryOnNextCycle.set(true)
                Log.i(TAG, "flushNow($reason): aggressive transport recovery flush enabled")
            }

            retryAllPendingMessages(aggressive = aggressive, reason = reason)
        } catch (e: Exception) {
            Log.e(TAG, "flushNow($reason) failed", e)
            Result.failure(e)
        }
    }

    suspend fun fastFlushForContact(
        contactId: Long,
        reason: String = "tap-fast"
    ): Result<Int> = withContext(Dispatchers.IO) {
        try {
            if (TorService.isTransportQuarantined()) {
                val remainingMs = TorService.getTransportQuarantineRemainingMs()
                Log.w(TAG, "fastFlushForContact($contactId,$reason): transport quarantine active (${remainingMs}ms remaining)")
                return@withContext Result.success(0)
            }

            val elapsedNow = SystemClock.elapsedRealtime()
            val lastFlush = lastFastFlushAtByContact[contactId] ?: 0L
            if (elapsedNow - lastFlush < FAST_FLUSH_COALESCE_MS) {
                Log.d(TAG, "fastFlushForContact($contactId,$reason): coalesced")
                return@withContext Result.success(0)
            }
            lastFastFlushAtByContact[contactId] = elapsedNow

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact $contactId not found"))

            contact.messagingOnion?.takeIf { it.isNotBlank() }?.let { onion ->
                clearRetryableFailureState(onion)
                com.securelegion.network.ArtiPeerHealthGate.recordSuccess(onion)
            }

            val cleared = database.messageDao().resetRetryBackoffsForContact(contactId)
            if (cleared > 0) {
                Log.i(TAG, "fastFlushForContact($contactId,$reason): cleared retry backoff on $cleared message(s)")
            }

            val now = System.currentTimeMillis()
            val candidates = database.messageDao().getStoredPayloadFastRetryCandidatesForContact(
                contactId = contactId,
                cutoffMs = now,
                limit = FAST_FLUSH_AGGRESSIVE_LIMIT
            )
            if (candidates.isEmpty()) {
                return@withContext Result.success(0)
            }

            val gateOpen = awaitFastSendGate(
                "FAST_FLUSH_CONTACT_$reason",
                com.securelegion.network.TransportGate.TIMEOUT_QUICK_MS
            )
            if (!gateOpen) {
                return@withContext Result.success(0)
            }

            var sentCount = 0
            for (candidate in candidates) {
                if (sendStoredPayloadFast(
                        database = database,
                        message = candidate,
                        contact = contact,
                        reason = reason,
                        ignoreRetryTimers = true,
                        ignorePeerCooldown = true,
                        allowPreflight = false
                    )
                ) {
                    sentCount++
                }
            }
            Result.success(sentCount)
        } catch (e: Exception) {
            Log.e(TAG, "fastFlushForContact($contactId,$reason) failed", e)
            Result.failure(e)
        }
    }

    /**
     * Send a voice message to a contact via Tor
     * @param contactId Database ID of the recipient contact
     * @param audioBytes The recorded audio as ByteArray
     * @param durationSeconds Duration of the voice clip in seconds
     * @param enableSelfDestruct Whether to enable self-destruct (24h)
     * @param onMessageSaved Callback when message is saved to DB (before sending)
     * @return Result with Message entity if successful
     */
    suspend fun sendVoiceMessage(
        contactId: Long,
        audioBytes: ByteArray,
        durationSeconds: Int,
        selfDestructDurationMs: Long? = null,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending voice message to contact ID: $contactId (${audioBytes.size} bytes, ${durationSeconds}s)")

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get contact details
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending voice to: ${contact.displayName} (${contact.messagingOnion})")

            val voiceAccount = Base64.decode(contact.publicKeyBase64, Base64.NO_WRAP)
            require(voiceAccount.size == 32) { "Invalid pinned account" }
            val voiceRoster = DeviceRosterStore(database)
            if (voiceRoster.fetchSignedRoster(voiceAccount) != null || voiceRoster.expectsIndependentChat(voiceAccount)) {
                require(durationSeconds in 1..600 && audioBytes.isNotEmpty() &&
                    audioBytes.size <= 5 * 1024 * 1024)
                val body = ByteArray(4 + audioBytes.size)
                for (i in 0..3) body[i] =
                    (durationSeconds ushr ((3 - i) * 8)).toByte()
                audioBytes.copyInto(body, 4)
                try {
                    val logical = DeviceSyncMediaFiles(context, keyManager)
                        .queueOutgoing("VOICE", audioBytes.copyOf()) { path ->
                            DeviceChatOutboundStore(context, database, voiceRoster, keyManager)
                                .queueApplication(contact, "", body, 0x01, selfDestructDurationMs,
                                    false, mediaPath = path, voiceDuration = durationSeconds)
                        }
                    val saved = database.messageDao().getMessageByMessageId(logical)
                        ?: throw IllegalStateException("Committed C0 voice unavailable")
                    runCatching { onMessageSaved?.invoke(saved) }
                    return@withContext Result.success(saved)
                } finally { body.fill(0) }
            }

            // Get our keypair for signing (needed for messageId determinism)
            val ourPublicKey = keyManager.getSigningPublicKey()
            val ourPrivateKey = keyManager.getSigningKeyBytes()
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(ourPublicKey, android.util.Base64.NO_WRAP)

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            val messageNonce = generateMessageNonce()

            // Generate STABLE messageId for voice message
            // Convert audio bytes to string for hashing (same as encryption input)
            val audioAsString = String(audioBytes, Charsets.ISO_8859_1)
            val messageId = generateDeterministicMessageId(
                plaintext = audioAsString,
                senderEd25519Base64 = ourPublicKeyBase64,
                recipientEd25519Base64 = contact.publicKeyBase64,
                messageNonce = messageNonce
            )
            Log.d(TAG, "Generated deterministic messageId for voice: $messageId (from nonce: $messageNonce)")

            // Get key chain for this contact (for progressive ephemeral key evolution)
            Log.d(TAG, "SEND KEY CHAIN LOAD (VOICE): Loading key chain from database...")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            Log.d(TAG, "Audio bytes: ${audioBytes.size} bytes")
            Log.d(TAG, "Duration: ${durationSeconds}s")

            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName} (ID: $contactId)")
            Log.d(TAG, "SEND KEY CHAIN LOAD (VOICE): Loaded from database successfully")
            Log.d(TAG, "sendCounter=${keyChain.sendCounter} <- will use this for encryption")

            // NEW: Prepend message type and duration INSIDE plaintext BEFORE encryption
            // VOICE format: [0x01][duration:4 BE][audioBytes...]
            val durationBytes = byteArrayOf(
                (durationSeconds shr 24).toByte(),
                (durationSeconds shr 16).toByte(),
                (durationSeconds shr 8).toByte(),
                durationSeconds.toByte()
            )
            val plaintextWithType = byteArrayOf(0x01) + durationBytes + audioBytes
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            Log.d(TAG, "SEND KEY EVOLUTION (VOICE): Plaintext with type: ${plaintextWithType.size} bytes (type=0x01 VOICE, duration=${durationSeconds}s)")

            // Encrypt using current send chain key and counter (ATOMIC key evolution)
            // Wire format: [version:1][sequence:8][nonce:24][ciphertext][tag:16]
            Log.d(TAG, "SEND KEY EVOLUTION (VOICE): Encrypting with sequence ${keyChain.sendCounter}")
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "SEND KEY EVOLUTION (VOICE): Encryption complete, encrypted ${encryptedBytes.size} bytes")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Voice encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted payload: ${encryptedBytes.size} bytes (${encryptedBase64.length} Base64 chars)")

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // Sign the message
            Log.d(TAG, "Signing voice message...")
            val messageData = (messageId + durationSeconds.toString() + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            // Save audio to local storage
            val voiceRecorder = com.securelegion.utils.VoiceRecorder(context)
            val voiceFilePath = voiceRecorder.saveVoiceMessage(audioBytes, durationSeconds)

            // Self-destruct: store as PENDING TTL (start-on-read), not absolute timestamp.
            // iOS parity — timer starts when user opens chat (activatePendingTtls), not when sent.
            // This ensures the sender also sees the timer and their copy disappears in sync.
            val currentTime = System.currentTimeMillis()
            val selfDestructTtlSeconds: Double? = selfDestructDurationMs?.let { it / 1000.0 }
            val selfDestructAt: Long? = null // will be set by activatePendingTtls on next chat load

            // Generate Ping ID and timestamp ONCE (never changes, prevents ghost pings)
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime
            Log.d(TAG, "Generated Ping ID: ${pingId.take(16)}... (timestamp: $pingTimestamp)")

            // Compute blob_id for delivery-ACK matching from iOS receivers (parity with
            // text/sticker sends). iOS ACKs with item_id = blob_<base64(SHA256(encrypted)).take(28)>;
            // without correlationId set, handleIncomingAck cannot match and the row sticks
            // at STATUS_SENT forever. See android-image-ack-fix handoff (2026-04-27).
            val blobMessageId = run {
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                "blob_" + Base64.encodeToString(hash, Base64.NO_WRAP).take(28)
            }

            // Create message entity with VOICE type
            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = "", // Empty for voice messages
                messageType = Message.MESSAGE_TYPE_VOICE,
                voiceDuration = durationSeconds,
                voiceFilePath = voiceFilePath,
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PING_SENT, // Start as PING_SENT so pollForPongsAndSendMessages() can find it
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                selfDestructAt = selfDestructAt,
                selfDestructTtl = selfDestructTtlSeconds, // Pending TTL (start-on-read)
                requiresReadReceipt = false, // Voice messages don't need read receipts
                pingId = pingId,
                pingTimestamp = pingTimestamp,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                correlationId = blobMessageId
            )

            Log.d(TAG, "Voice message queued for persistent delivery (PING_SENT)")

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2)
            Log.d(TAG, "Saving voice message to database (atomic with key update)...")
            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            // Notify that message is saved (allows UI to update immediately)
            onMessageSaved?.invoke(savedMessage)

            // Broadcast to MainActivity to refresh chat list preview
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)
            Log.d(TAG, "Sent explicit NEW_PING broadcast to refresh MainActivity chat list")

            Log.i(TAG, "Voice message queued successfully: $messageId (Ping ID: $pingId)")

            // FAST-FIRST: try direct send (no PING/PONG) on a single Arti circuit.
            // On any failure, fall back to the queued PING/PONG worker path.
            val fastSucceeded = applyFastSendResult(
                database = database,
                savedMessage = savedMessage,
                contact = contact,
                encryptedBytes = encryptedBytes,
                wireType = 0x04.toByte(),
                label = "FAST_MODE voice"
            )

            if (!fastSucceeded) {
                sendFallbackPingAfterFastFailure(savedMessage, "FAST_MODE voice")
            }

            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send voice message", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send an image message to a contact via Tor
     * @param contactId Database ID of the recipient contact
     * @param imageBase64 The compressed image as Base64 string
     * @param selfDestructDurationMs Custom self-destruct duration in milliseconds (null = disabled)
     * @param onMessageSaved Callback when message is saved to DB (before sending)
     * @return Result with Message entity if successful
     */
    suspend fun sendImageMessage(
        contactId: Long,
        imageBase64: String,
        selfDestructDurationMs: Long? = null,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending image message to contact ID: $contactId (${imageBase64.length} Base64 chars)")

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get contact details
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending image to: ${contact.displayName} (${contact.messagingOnion})")

            val imageAccount = Base64.decode(contact.publicKeyBase64, Base64.NO_WRAP)
            require(imageAccount.size == 32) { "Invalid pinned account" }
            val imageRoster = DeviceRosterStore(database)
            if (imageRoster.fetchSignedRoster(imageAccount) != null || imageRoster.expectsIndependentChat(imageAccount)) {
                val body = Base64.decode(imageBase64, Base64.NO_WRAP)
                try {
                    require(body.size in 1..4 * 1024 * 1024)
                    val logical = DeviceSyncMediaFiles(context, keyManager)
                        .queueOutgoing("IMAGE", body.copyOf()) { path ->
                            DeviceChatOutboundStore(context, database, imageRoster, keyManager)
                                .queueApplication(contact, "", body, 0x02, selfDestructDurationMs,
                                    false, mediaPath = path)
                        }
                    val saved = database.messageDao().getMessageByMessageId(logical)
                        ?: throw IllegalStateException("Committed C0 image unavailable")
                    runCatching { onMessageSaved?.invoke(saved) }
                    return@withContext Result.success(saved)
                } finally { body.fill(0) }
            }

            // Get our keypair for signing (needed for messageId determinism)
            val ourPublicKey = keyManager.getSigningPublicKey()
            val ourPrivateKey = keyManager.getSigningKeyBytes()
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(ourPublicKey, android.util.Base64.NO_WRAP)

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            val messageNonce = generateMessageNonce()

            // Generate STABLE messageId for image message
            // Use the original image Base64 for hashing (before encryption)
            val messageId = generateDeterministicMessageId(
                plaintext = imageBase64,
                senderEd25519Base64 = ourPublicKeyBase64,
                recipientEd25519Base64 = contact.publicKeyBase64,
                messageNonce = messageNonce
            )
            Log.d(TAG, "Generated deterministic messageId for image: $messageId (from nonce: $messageNonce)")

            // Get key chain for this contact (for progressive ephemeral key evolution)
            Log.d(TAG, "Encrypting image message with key evolution...")
            val imageBytes = Base64.decode(imageBase64, Base64.NO_WRAP)
            Log.d(TAG, "Image bytes: ${imageBytes.size} bytes")

            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName} (ID: $contactId)")

            // NEW: Prepend message type INSIDE plaintext BEFORE encryption
            // IMAGE format: [0x02][imageBytes...]
            val plaintextWithType = byteArrayOf(0x02) + imageBytes
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            Log.d(TAG, "Plaintext with type: ${plaintextWithType.size} bytes (type=0x02 IMAGE)")

            // Encrypt using current send chain key and counter (ATOMIC key evolution)
            // Wire format: [version:1][sequence:8][nonce:24][ciphertext][tag:16]
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "Encrypted: ${encryptedBytes.size} bytes (sequence ${keyChain.sendCounter})")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Image encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted payload: ${encryptedBytes.size} bytes (${encryptedBase64.length} Base64 chars)")

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // Sign the message
            Log.d(TAG, "Signing image message...")
            val messageData = (messageId + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            // Self-destruct: store as PENDING TTL (start-on-read), not absolute timestamp.
            // iOS parity — timer starts when user opens chat (activatePendingTtls), not when sent.
            // This ensures the sender also sees the timer and their copy disappears in sync.
            val currentTime = System.currentTimeMillis()
            val selfDestructTtlSeconds: Double? = selfDestructDurationMs?.let { it / 1000.0 }
            val selfDestructAt: Long? = null // will be set by activatePendingTtls on next chat load

            // Generate Ping ID for persistent messaging
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime
            Log.d(TAG, "Generated Ping ID: $pingId")

            // Compute blob_id for delivery-ACK matching. iOS sends MESSAGE_ACK with
            // item_id = blob_<base64(SHA256(encrypted_payload)).take(28)>; without
            // correlationId set, handleIncomingAck cannot match the ACK and the row
            // stays at STATUS_SENT forever. Same formula as text/sticker sends.
            val blobMessageId = run {
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                "blob_" + Base64.encodeToString(hash, Base64.NO_WRAP).take(28)
            }

            // Save image to file encrypted at rest (AES-256-GCM, prevents CursorWindow overflow)
            val imageDir = java.io.File(context.filesDir, "image_messages")
            imageDir.mkdirs()
            val imageFile = java.io.File(imageDir, "${safeAttachmentFileName(messageId)}.enc")
            val encryptedImageBytes = keyManager.encryptImageFile(imageBytes)
            imageFile.writeBytes(encryptedImageBytes)
            val imageFilePath = imageFile.absolutePath
            Log.d(TAG, "Saved encrypted image to file: $imageFilePath (${imageBytes.size} -> ${encryptedImageBytes.size} bytes)")

            // Create message entity with IMAGE type
            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = "", // Empty for image messages
                messageType = Message.MESSAGE_TYPE_IMAGE,
                attachmentType = "image",
                attachmentData = imageFilePath, // File path (not inline base64) for CursorWindow safety
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PING_SENT, // Start as PING_SENT so pollForPongsAndSendMessages() can find it
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                selfDestructAt = selfDestructAt,
                selfDestructTtl = selfDestructTtlSeconds, // Pending TTL (start-on-read)
                requiresReadReceipt = false, // Image messages don't need read receipts
                pingId = pingId,
                pingTimestamp = pingTimestamp,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                correlationId = blobMessageId
            )

            Log.d(TAG, "Image message queued for persistent delivery (PING_SENT)")

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2)
            Log.d(TAG, "Saving image message to database (atomic with key update)...")
            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            // Notify that message is saved (allows UI to update immediately)
            onMessageSaved?.invoke(savedMessage)

            // Broadcast to MainActivity to refresh chat list preview
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)
            Log.d(TAG, "Sent explicit NEW_PING broadcast to refresh MainActivity chat list")

            Log.i(TAG, "Image message queued successfully: $messageId (Ping ID: $pingId)")

            // FAST-FIRST: try direct send (no PING/PONG) on a single Arti circuit.
            // On any failure, fall back to the queued PING/PONG worker path.
            val fastSucceeded = applyFastSendResult(
                database = database,
                savedMessage = savedMessage,
                contact = contact,
                encryptedBytes = encryptedBytes,
                wireType = 0x09.toByte(),
                label = "FAST_MODE image"
            )

            if (!fastSucceeded) {
                sendFallbackPingAfterFastFailure(savedMessage, "FAST_MODE image")
            }

            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send image message", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a sticker message - asset path is sent as the payload so receiver
     * can look up the same bundled Lottie animation. Wire type 0x0E.
     */
    suspend fun sendStickerMessage(
        contactId: Long,
        assetPath: String,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending sticker message: $assetPath to contact ID: $contactId")

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            val ourPublicKey = keyManager.getSigningPublicKey()
            val ourPrivateKey = keyManager.getSigningKeyBytes()
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(ourPublicKey, android.util.Base64.NO_WRAP)
            val messageNonce = generateMessageNonce()

            val messageId = generateDeterministicMessageId(
                plaintext = assetPath,
                senderEd25519Base64 = ourPublicKeyBase64,
                recipientEd25519Base64 = contact.publicKeyBase64,
                messageNonce = messageNonce
            )

            val stickerBytes = assetPath.toByteArray(Charsets.UTF_8)

            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")

            // STICKER format: [0x0E][assetPathUtf8...]
            val plaintextWithType = byteArrayOf(0x0E) + stickerBytes
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext

            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)

            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            val messageData = (messageId + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            val currentTime = System.currentTimeMillis()
            val pingId = generatePingId()

            val blobMessageId = run {
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                "blob_" + Base64.encodeToString(hash, Base64.NO_WRAP).take(28)
            }

            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = "",
                messageType = Message.MESSAGE_TYPE_STICKER,
                attachmentType = "sticker",
                attachmentData = assetPath,
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PENDING,
                pingDelivered = false,
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce,
                pingId = pingId,
                pingTimestamp = currentTime,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                correlationId = blobMessageId
            )

            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            onMessageSaved?.invoke(savedMessage)

            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)

            // FAST MODE: Send sticker directly (no PING/PONG)
            val fastSucceeded = try {
                applyFastSendResult(
                    database = database,
                    savedMessage = savedMessage,
                    contact = contact,
                    encryptedBytes = encryptedBytes,
                    wireType = 0x0E.toByte(),
                    label = "FAST_MODE sticker"
                )
            } catch (e: kotlinx.coroutines.CancellationException) {
                Log.d(TAG, "Sticker fast mode coroutine cancelled; retry worker will handle delivery")
                throw e
            }
            if (!fastSucceeded) {
                sendFallbackPingAfterFastFailure(savedMessage, "FAST_MODE sticker")
            }

            Result.success(savedMessage)
        } catch (e: kotlinx.coroutines.CancellationException) {
            Log.d(TAG, "Sticker send coroutine cancelled after local queueing")
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send sticker message", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a reaction event for an existing message.
     * Reuses the standard ping/pong reliability pipeline.
     */
    suspend fun sendReactionMessage(
        contactId: Long,
        targetMessageId: String,
        targetBlobMessageId: String? = null,
        emoji: String,
        present: Boolean
    ): Result<Unit> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            val ourPublicKey = keyManager.getSigningPublicKey()
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(ourPublicKey, android.util.Base64.NO_WRAP)

            val payloadJson = JSONObject().apply {
                put("target_message_id", targetMessageId)
                if (!targetBlobMessageId.isNullOrBlank()) {
                    put("target_blob_id", targetBlobMessageId)
                }
                put("emoji", emoji)
                put("present", present)
                put("updated_at", System.currentTimeMillis())
            }.toString()

            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")

            // REACTION format: [0x10][jsonUtf8...]
            val reactionBytes = payloadJson.toByteArray(Charsets.UTF_8)
            val plaintextWithType = byteArrayOf(0x10) + reactionBytes
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            // Encrypt with key chain evolution (CRITICAL: must evolve key for future messages)
            val encryptResult = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = encryptResult.ciphertext

            // Persist evolved send chain key
            database.contactKeyChainDao().updateSendChainKey(
                expectedKey = keyChain.sendChainKeyBase64,
                contactId = contactId,
                newSendChainKeyBase64 = android.util.Base64.encodeToString(encryptResult.evolvedChainKey, android.util.Base64.NO_WRAP),
                newSendCounter = keyChain.sendCounter + 1,
                timestamp = System.currentTimeMillis()
            )

            // Update local reaction aggregate immediately (sender-side UI)
            database.messageReactionDao().upsert(
                com.securelegion.database.entities.MessageReaction(
                    contactId = contactId,
                    targetMessageId = targetMessageId,
                    reactorPubKey = ourPublicKeyBase64,
                    emoji = emoji,
                    isRemoved = !present,
                    updatedAt = System.currentTimeMillis()
                )
            )

            // Send directly via Tor (fire-and-forget, no ping/pong, no ACK tracking)
            val onionAddress = contact.messagingOnion ?: ""
            if (onionAddress.isBlank()) {
                return@withContext Result.failure(Exception("Contact has no messaging onion"))
            }

            val success = RustBridge.sendMessageBlob(
                onionAddress,
                encryptedBytes,
                0x10.toByte()
            )

            if (!success) {
                return@withContext Result.failure(Exception("Reaction delivery failed"))
            }

            val intent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)

            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send reaction message", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send an edit for an existing message.
     * 1. Updates local message in place + marks "(edited)"
     * 2. Sends new text as a regular message through ping-pong pipeline (retry, ACK, the works)
     * 3. Receiver sees 0x12 inner prefix → replaces old message, marks "(edited)"
     * 4. Edit message stored locally as MESSAGE_TYPE_EDIT (hidden from chat UI)
     */
    suspend fun sendEditMessage(
        contactId: Long,
        targetMessageId: String,
        newText: String,
        targetBlobId: String? = null
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // 1. Update local message in place — user sees the edit immediately
            val newEncrypted = keyManager.encryptMessageContent(newText)
            database.messageDao().applyEdit(targetMessageId, newEncrypted)

            // 2. Build edit JSON payload
            val editPayload = org.json.JSONObject().apply {
                put("target_message_id", targetMessageId)
                if (!targetBlobId.isNullOrBlank()) put("target_blob_id", targetBlobId)
                put("new_text", newText)
            }.toString()

            // 3. Send through normal message pipeline — ping-pong, retry workers, ACKs
            //    The 0x12 prefix is set via isEditMessage flag in sendMessage
            val result = sendMessage(
                contactId = contactId,
                plaintext = editPayload,
                isEditMessage = true
            )

            if (result.isFailure) {
                Log.w(TAG, "Edit send queued/failed: ${result.exceptionOrNull()?.message}")
            }

            // 4. Broadcast UI refresh for local edit
            val refreshIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED").apply {
                setPackage(context.packageName)
                putExtra("CONTACT_ID", contactId)
            }
            context.sendBroadcast(refreshIntent)

            Result.success(Unit)
        } catch (e: Exception) {
            Log.e(TAG, "sendEditMessage failed", e)
            Result.failure(e)
        }
    }

    /**
     * Send a 0x13 SELF_DESTRUCT control message telling the receiver to start a
     * disappearing-message TTL on the target message (start-on-read behavior).
     *
     * Fire-and-forget — no DB row, no retry. Uses same pattern as reactions (0x10 outer wire).
     *
     * @param targetMessageId The deterministic messageId of the message to apply TTL to
     * @param targetBlobId The blob_<hash> ID (for fast-mode resolution). REQUIRED when available.
     * @param ttlSeconds Time-to-live in seconds (300 = 5min, 3600 = 1hr, 86400 = 24hr, 604800 = 7d)
     */
    suspend fun sendSelfDestructControl(
        contactId: Long,
        targetMessageId: String,
        targetBlobId: String?,
        ttlSeconds: Double
    ): Result<Unit> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            val onionAddress = contact.messagingOnion
                ?: return@withContext Result.failure(Exception("No messaging onion"))

            // Build JSON payload — same bytes across retries, but each retry is
            // encrypted under a NEW chain-key counter so it arrives at the peer
            // as a distinct in-order message.
            val payload = org.json.JSONObject().apply {
                put("target_message_id", targetMessageId)
                if (!targetBlobId.isNullOrBlank()) put("target_blob_id", targetBlobId)
                put("ttl", ttlSeconds)
            }.toString()

            // Prepend 0x13 inner-type byte once — the plaintext is identical
            // across retries, so the peer's handler sees the same control every
            // time; only the ciphertext/sequence differ per retry.
            val plaintextWithType = byteArrayOf(0x13) + payload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            // Retry strategy — RE-ENCRYPT per attempt, not send-same-ciphertext.
            //
            // WHY re-encrypt: iOS's decrypt path evolves its recv chain on the
            // first successful arrival (PATH 4 in `MessageReceiver.swift`) and
            // does NOT store the used key in the skipped-key table. A duplicate
            // arrival of the same ciphertext at the same sequence lands in
            // PATH 1 (past message) with no skipped key available, so the
            // decrypt silently fails and `handleSelfDestructPayload` is never
            // re-invoked. That defeated the point of retrying, particularly for
            // the race case where the self-destruct arrives before the main
            // TEXT and the first resolution attempt fails.
            //
            // With a fresh encryption (new counter) per retry, every attempt is
            // a distinct in-order message on iOS; each one re-runs the resolve
            // + apply, so whichever attempt arrives AFTER the main TEXT wins.
            // iOS's `updateSelfDestructTtl` is idempotent, so double-apply is
            // harmless.
            val maxAttempts = 5
            val backoffMs = longArrayOf(0L, 1_000L, 3_000L, 8_000L, 20_000L)
            var lastError: String? = null

            for (attempt in 0 until maxAttempts) {
                if (backoffMs[attempt] > 0) {
                    kotlinx.coroutines.delay(backoffMs[attempt])
                }
                // Give Tor a short window to come up if it's currently closed.
                TorService.getTransportGate()?.awaitOpen(
                    com.securelegion.network.TransportGate.TIMEOUT_QUICK_MS
                )

                // Re-load the key chain and encrypt fresh each attempt so we
                // advance the counter even if the send below fails. A failed
                // send leaves a sequence gap that the receiver's skipped-keys
                // table tolerates; a successful later retry will be recognized
                // as a new in-order delivery.
                val keyChain = KeyChainManager.getKeyChain(context, contactId)
                    ?: throw Exception("Key chain not found for contact ${contact.displayName}")

                val encrypted = RustBridge.encryptMessageWithEvolution(
                    plaintextForEncryption,
                    keyChain.sendChainKeyBytes,
                    keyChain.sendCounter
                )

                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = android.util.Base64.encodeToString(encrypted.evolvedChainKey, android.util.Base64.NO_WRAP),
                    newSendCounter = keyChain.sendCounter + 1,
                    timestamp = System.currentTimeMillis()
                )

                val success = try {
                    RustBridge.sendMessageBlob(
                        onionAddress,
                        encrypted.ciphertext,
                        0x10.toByte() // Same outer wire type as reactions
                    )
                } catch (e: Exception) {
                    lastError = e.message
                    Log.w(TAG, "SELF_DESTRUCT attempt ${attempt + 1}/$maxAttempts threw: ${e.message}")
                    false
                }

                if (success) {
                    Log.i(TAG, "SELF_DESTRUCT control delivered on attempt ${attempt + 1}: target=${targetMessageId.take(16)}, ttl=${ttlSeconds}s, seq=${keyChain.sendCounter}")
                    return@withContext Result.success(Unit)
                }

                Log.w(TAG, "SELF_DESTRUCT attempt ${attempt + 1}/$maxAttempts failed for ${targetMessageId.take(16)} (seq=${keyChain.sendCounter})")
            }

            Log.e(TAG, "SELF_DESTRUCT control gave up after $maxAttempts attempts: target=${targetMessageId.take(16)}, lastError=$lastError")
            Result.failure(Exception("Self-destruct control delivery failed after $maxAttempts attempts"))
        } catch (e: Exception) {
            Log.e(TAG, "sendSelfDestructControl failed", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a 0x14 DELETE control message telling the receiver to delete a message
     * (delete-for-everyone). Fire-and-forget, idempotent — no ACK, no retry.
     *
     * Spec: only the original sender of a message can delete it for everyone.
     * The sender's local copy is deleted first, then the wire message is fired.
     *
     * @param contactId Recipient contact
     * @param targetMessageId The deterministic messageId of the message to delete
     * @param targetBlobId Optional blob_<hash> ID for fast-mode resolution
     */
    suspend fun sendDeleteMessage(
        contactId: Long,
        targetMessageId: String,
        targetBlobId: String?
    ): Result<Unit> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            // Build JSON payload
            val payload = org.json.JSONObject().apply {
                put("target_message_id", targetMessageId)
                if (!targetBlobId.isNullOrBlank()) put("target_blob_id", targetBlobId)
            }.toString()

            // Prepend 0x14 prefix
            val plaintextWithType = byteArrayOf(0x14) + payload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            // Encrypt with key chain evolution
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")

            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )

            // Persist evolved send chain key
            database.contactKeyChainDao().updateSendChainKey(
                expectedKey = keyChain.sendChainKeyBase64,
                contactId = contactId,
                newSendChainKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP),
                newSendCounter = keyChain.sendCounter + 1,
                timestamp = System.currentTimeMillis()
            )

            // Send via Tor (fire-and-forget). Outer wire 0x03 (TEXT) to match iOS parity.
            val onionAddress = contact.messagingOnion ?: return@withContext Result.failure(Exception("No messaging onion"))
            val success = RustBridge.sendMessageBlob(
                onionAddress,
                result.ciphertext,
                0x03.toByte()
            )
            Log.i(TAG, "DELETE control sent: target=${targetMessageId.take(16)}, success=$success")

            if (success) Result.success(Unit)
            else Result.failure(Exception("Delete control delivery failed"))
        } catch (e: Exception) {
            Log.e(TAG, "sendDeleteMessage failed", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a 0x15 PIN control message telling the receiver to pin/unpin a message
     * (pin-for-everyone). Fire-and-forget, idempotent — no ACK, no retry.
     *
     * Unlike delete, pin does NOT require isSentByMe — either side can pin.
     *
     * @param contactId Recipient contact
     * @param targetMessageId The deterministic messageId of the target
     * @param targetBlobId Optional blob_<hash> ID for fast-mode resolution
     * @param pinned true to pin, false to unpin
     */
    suspend fun sendPinMessage(
        contactId: Long,
        targetMessageId: String,
        targetBlobId: String?,
        pinned: Boolean
    ): Result<Unit> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            // Build JSON payload
            val payload = org.json.JSONObject().apply {
                put("target_message_id", targetMessageId)
                if (!targetBlobId.isNullOrBlank()) put("target_blob_id", targetBlobId)
                put("pinned", pinned)
            }.toString()

            // Prepend 0x15 prefix
            val plaintextWithType = byteArrayOf(0x15) + payload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            // Encrypt with key chain evolution
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")

            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )

            // Persist evolved send chain key
            database.contactKeyChainDao().updateSendChainKey(
                expectedKey = keyChain.sendChainKeyBase64,
                contactId = contactId,
                newSendChainKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP),
                newSendCounter = keyChain.sendCounter + 1,
                timestamp = System.currentTimeMillis()
            )

            // Send via Tor (fire-and-forget). Use outer wire 0x03 (TEXT) to match iOS parity.
            val onionAddress = contact.messagingOnion ?: return@withContext Result.failure(Exception("No messaging onion"))
            val success = RustBridge.sendMessageBlob(
                onionAddress,
                result.ciphertext,
                0x03.toByte() // TEXT outer wire (matches iOS), inner 0x15 routes the pin
            )
            Log.i(TAG, "PIN control sent: target=${targetMessageId.take(16)}, pinned=$pinned, success=$success")

            if (success) Result.success(Unit)
            else Result.failure(Exception("Pin control delivery failed"))
        } catch (e: Exception) {
            Log.e(TAG, "sendPinMessage failed", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a profile photo update to a single contact via Tor
     * Sends directly via RustBridge without saving to messages table (zero trace).
     * @param contactId Database ID of the recipient contact
     * @param photoBase64 Base64-encoded profile photo (empty string = removal)
     * @return Result with Unit if successful
     */
    suspend fun sendProfileUpdate(
        contactId: Long,
        photoBase64: String,
        autoQueue: Boolean = true
    ): Result<Unit> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending profile update to contact ID: $contactId (${photoBase64.length} Base64 chars)")

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending profile update to: ${contact.displayName}")

            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")

            // PROFILE_UPDATE format: [0x0F][photoBytes...] (empty body = removal)
            val photoBytes = if (photoBase64.isNotBlank()) {
                Base64.decode(photoBase64, Base64.NO_WRAP)
            } else {
                ByteArray(0) // Empty = photo removal
            }
            val plaintextWithType = byteArrayOf(0x0F) + photoBytes
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)

            // Encrypt with key chain evolution (CRITICAL: must evolve key for future messages)
            val encryptResult = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = encryptResult.ciphertext

            // Persist evolved send chain key
            database.contactKeyChainDao().updateSendChainKey(
                expectedKey = keyChain.sendChainKeyBase64,
                contactId = contactId,
                newSendChainKeyBase64 = android.util.Base64.encodeToString(encryptResult.evolvedChainKey, android.util.Base64.NO_WRAP),
                newSendCounter = keyChain.sendCounter + 1,
                timestamp = System.currentTimeMillis()
            )
            Log.d(TAG, "Send chain key evolved: counter ${keyChain.sendCounter} -> ${keyChain.sendCounter + 1}")

            // Send directly via message blob (like reactions) — no Ping-Pong-ACK,
            // no DMS, no "downloading" notification, no typing indicator.
            val onionAddress = contact.messagingOnion ?: ""
            if (onionAddress.isBlank()) {
                return@withContext Result.failure(Exception("Contact has no messaging onion"))
            }

            val success = RustBridge.sendMessageBlob(
                onionAddress,
                encryptedBytes,
                0x0F.toByte() // PROFILE_UPDATE wire byte
            )

            if (success) {
                Log.i(TAG, "Profile update sent to ${contact.displayName} via message blob")
                // Remove any pending retry entry (best-effort)
                if (!autoQueue) {
                    try { database.pendingProfilePhotoDao().delete(contactId) } catch (_: Exception) {}
                }
                Result.success(Unit)
            } else {
                Log.w(TAG, "Profile update delivery failed for ${contact.displayName}")
                if (autoQueue) queueProfilePhotoDelivery(contactId)
                Result.failure(Exception("Profile update delivery failed"))
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e // Don't swallow cancellation - rethrow for structured concurrency
        } catch (e: Exception) {
            Log.e(TAG, "Failed to send profile update to contact $contactId", e)
            if (autoQueue) queueProfilePhotoDelivery(contactId)
            Result.failure(e)
        }
    }
    }

    /**
     * Queue a profile photo delivery retry. Called automatically when
     * sendProfileUpdate() fails (unless called from the queue processor itself).
     * INSERT OR IGNORE ensures at most one pending entry per contact.
     */
    suspend fun queueProfilePhotoDelivery(contactId: Long) = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val now = System.currentTimeMillis()
            database.pendingProfilePhotoDao().insertIfAbsent(
                com.securelegion.database.entities.PendingProfilePhoto(
                    contactId = contactId,
                    retryCount = 0,
                    nextRetryAtMs = now + 30_000L, // First retry in 30s
                    createdAtMs = now
                )
            )
            Log.d(TAG, "Queued profile photo retry for contact $contactId")
        } catch (e: Exception) {
            Log.w(TAG, "Failed to queue profile photo retry: ${e.message}")
        }
    }

    /**
     * Process the profile photo retry queue. Loads the CURRENT profile photo
     * at retry time (no blob stored) so contacts get the latest version.
     * - On success: entry deleted
     * - On failure with retryCount+1 >= 10: entry deleted (give up)
     * - Otherwise: retryCount incremented, next retry scheduled via exponential backoff
     *   Schedule: 30s, 60s, 120s, 240s, 300s cap
     */
    suspend fun processProfilePhotoQueue() = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val now = System.currentTimeMillis()
            val due = database.pendingProfilePhotoDao().getDue(now)
            if (due.isEmpty()) return@withContext

            // Load current profile photo from SharedPreferences (single source of truth)
            val currentPhoto = try {
                context.getSharedPreferences("secure_legion_settings", Context.MODE_PRIVATE)
                    .getString("profile_photo_base64", null) ?: ""
            } catch (_: Exception) { "" }

            if (currentPhoto.isBlank()) {
                // User has no photo — drop all pending entries, nothing to send
                Log.d(TAG, "No profile photo set — clearing ${due.size} pending entries")
                database.pendingProfilePhotoDao().deleteAll()
                return@withContext
            }

            Log.i(TAG, "Processing ${due.size} pending profile photo deliveries")
            for (entry in due) {
                val result = sendProfileUpdate(entry.contactId, currentPhoto, autoQueue = false)
                if (result.isSuccess) {
                    database.pendingProfilePhotoDao().delete(entry.contactId)
                    Log.d(TAG, "Profile photo retry succeeded for contact ${entry.contactId}")
                } else {
                    val newRetryCount = entry.retryCount + 1
                    if (newRetryCount >= 10) {
                        database.pendingProfilePhotoDao().delete(entry.contactId)
                        Log.w(TAG, "Profile photo retry giving up for contact ${entry.contactId} after 10 attempts")
                    } else {
                        // Exponential backoff: min(300, 30 * 2^newRetryCount) seconds
                        val delaySec = minOf(300L, 30L * (1L shl newRetryCount))
                        val nextRetryAt = System.currentTimeMillis() + (delaySec * 1000L)
                        database.pendingProfilePhotoDao().updateRetryState(
                            entry.contactId, newRetryCount, nextRetryAt
                        )
                        Log.d(TAG, "Profile photo retry rescheduled for contact ${entry.contactId} in ${delaySec}s (attempt $newRetryCount)")
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to process profile photo queue", e)
        }
    }

    /**
     * Flush the profile photo queue — resets all retry timers to immediate
     * and processes the queue. Called when the Tor circuit comes up.
     */
    suspend fun flushProfilePhotoQueue() = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            database.pendingProfilePhotoDao().resetAllRetryTimers()
            processProfilePhotoQueue()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to flush profile photo queue", e)
        }
    }

    /**
     * Broadcast a profile photo update to ALL contacts
     * Sends the photo through the encrypted Tor pipeline to each contact.
     * @param photoBase64 Base64-encoded profile photo (empty string = removal)
     */
    suspend fun broadcastProfileUpdate(photoBase64: String) = withContext(Dispatchers.IO) {
        val dbPassphrase = keyManager.getDatabasePassphrase()
        val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
        val contacts = database.contactDao().getAllContacts()

        Log.i(TAG, "Broadcasting profile update to ${contacts.size} contacts")

        var successCount = 0
        var failCount = 0

        // Send sequentially but with a per-contact timeout so one slow SOCKS
        // connection doesn't block the entire broadcast for 36+ seconds
        contacts.forEachIndexed { index, contact ->
            try {
                val result = kotlinx.coroutines.withTimeoutOrNull(20_000L) {
                    sendProfileUpdate(contact.id, photoBase64)
                }
                if (result != null && result.isSuccess) {
                    successCount++
                } else {
                    failCount++
                    if (result == null) {
                        Log.w(TAG, "Profile update timed out for ${contact.displayName}")
                    } else {
                        Log.w(TAG, "Profile update failed for ${contact.displayName}: ${result.exceptionOrNull()?.message}")
                    }
                }
            } catch (e: Exception) {
                failCount++
                Log.e(TAG, "Profile update error for ${contact.displayName}", e)
            }

            // Stagger sends to avoid Tor circuit churn
            if (index < contacts.size - 1) {
                kotlinx.coroutines.delay(1_500L)
            }
        }

        Log.i(TAG, "Profile update broadcast complete: $successCount succeeded, $failCount failed")
    }

    /**
     * Send an encrypted message to a contact via Tor
     * @param contactId Database ID of the recipient contact
     * @param plaintext The message content
     * @param selfDestructDurationMs Custom self-destruct duration in milliseconds (null = disabled)
     * @param enableReadReceipt Whether to enable read receipts
     * @param onMessageSaved Callback when message is saved to DB (before sending)
     * @return Result with Message entity if successful
     */
    suspend fun sendMessage(
        contactId: Long,
        plaintext: String,
        replyToMessageId: String? = null,
        isEditMessage: Boolean = false,
        selfDestructDurationMs: Long? = null,
        enableReadReceipt: Boolean = true,
        correlationId: String? = null, // For stress test tracing
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = sendTextInternal(contactId, plaintext, replyToMessageId, isEditMessage,
        selfDestructDurationMs, enableReadReceipt, correlationId, null, onMessageSaved)

    internal suspend fun sendRelayedText(contactId: Long, text: String, intent: DeviceLegacyTextRelay.Intent) =
        sendTextInternal(contactId, text, null, false, null, true, null, intent, null)

    private suspend fun sendTextInternal(contactId: Long, plaintext: String, replyToMessageId: String?,
        isEditMessage: Boolean, selfDestructDurationMs: Long?, enableReadReceipt: Boolean, correlationId: String?,
        relay: DeviceLegacyTextRelay.Intent?, onMessageSaved: ((Message) -> Unit)?): Result<Message> =
        withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending message to contact ID: $contactId")

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get contact details
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending to: ${contact.displayName} (${contact.messagingOnion})")

            val contactAccount = Base64.decode(contact.publicKeyBase64, Base64.NO_WRAP)
            require(contactAccount.size == 32) { "Invalid pinned account" }
            val roster = DeviceRosterStore(database)
            if (roster.fetchSignedRoster(contactAccount) != null || roster.expectsIndependentChat(contactAccount)) {
                require(relay == null) { "Contact now uses independently authorized devices" }
                require(!isEditMessage) { "C0 edit control is not available" }
                val original = replyToMessageId?.let {
                    database.messageDao().getMessageByMessageId(it)
                }
                val body = if (replyToMessageId == null) plaintext.toByteArray(Charsets.UTF_8)
                    else JSONObject().put("text", plaintext)
                        .put("reply_to_message_id", replyToMessageId)
                        .put("reply_to_text", original?.let {
                            runCatching { keyManager.decryptMessageContent(it.encryptedContent) }
                                .getOrNull()?.take(1_024)
                        } ?: "")
                        .put("reply_to_self", original?.isSentByMe == true)
                        .toString().toByteArray(Charsets.UTF_8)
                val logical = DeviceChatOutboundStore(context, database, roster, keyManager)
                    .queueApplication(contact, plaintext, body,
                        if (replyToMessageId == null) 0x00 else 0x11,
                        selfDestructDurationMs, enableReadReceipt, replyToMessageId)
                val saved = database.messageDao().getMessageByMessageId(logical)
                    ?: throw IllegalStateException("Committed C0 message unavailable")
                runCatching { onMessageSaved?.invoke(saved) }
                return@withContext Result.success(saved)
            }

            // Get our keypair for signing (needed for messageId determinism)
            val ourPublicKey = keyManager.getSigningPublicKey()
            val ourPrivateKey = keyManager.getSigningKeyBytes()
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(ourPublicKey, android.util.Base64.NO_WRAP)

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            // This nonce is stored in DB and reused for all retries/resends
            val messageNonce = relay?.nonce ?: generateMessageNonce()

            // Generate STABLE messageId using deterministic hash
            // Formula: SHA-256(v1 || conversationId || senderEd25519 || recipientEd25519 || plaintextHash || messageNonce)
            // Returns same ID if plaintext + contacts + nonce are same (guarantees dedup on retry)
            val messageId = generateDeterministicMessageId(
                plaintext = plaintext,
                senderEd25519Base64 = ourPublicKeyBase64,
                recipientEd25519Base64 = contact.publicKeyBase64,
                messageNonce = messageNonce
            )
            if (relay != null) require(relay.owner == ourPublicKeyBase64 && relay.target == contact.publicKeyBase64 &&
                relay.id == messageId && !contact.isBlocked && contact.friendshipStatus == "CONFIRMED")
            Log.d(TAG, "Generated deterministic messageId: $messageId (from nonce: $messageNonce)")

            // Get key chain for this contact (for progressive ephemeral key evolution)
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loading key chain from database...")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName} (ID: $contactId)")
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loaded from database successfully")
            Log.d(TAG, "sendCounter=${keyChain.sendCounter} <- will use this for encryption")
            Log.d(TAG, "receiveCounter=${keyChain.receiveCounter}")

            // ATOMIC ENCRYPTION + KEY EVOLUTION
            // Encrypts and evolves key in one indivisible operation to prevent desync
            // Wire format: [version:1][sequence:8][nonce:24][ciphertext][tag:16]
            // Prepend message type byte INSIDE plaintext before encryption
            // TEXT format: [0x00][utf8 text bytes...]
            // REPLY format: [0x11][json with text + reply_to_message_id]
            val plaintextWithType = if (replyToMessageId != null) {
                // Look up original message text to include in payload (receiver may not have same ID)
                val originalMsg = database.messageDao().getMessageByMessageId(replyToMessageId)
                val originalText = originalMsg?.let {
                    try { keyManager.decryptMessageContent(it.encryptedContent) } catch (_: Exception) { null }
                }
                val isSelfReply = originalMsg?.isSentByMe == true

                // Compute a cross-device-resolvable identifier for the original message.
                // Android's local "msg_xxx" IDs are NOT peer-resolvable — if we only send
                // reply_to_message_id, iOS (and any other client) cannot find the original
                // message and falls back to a "Message expired" placeholder in the quote.
                // The blob_id is deterministic: SHA-256 of the encrypted bytes the sender
                // wrote to the wire. Every receiver (Android or iOS) computes the same id,
                // so it is safe to reference the original across platforms.
                //
                //   - Replying to our own sent message: hash the stored encryptedPayload.
                //   - Replying to a received message: the local messageId is already a
                //     "blob_*" id (that's how inbound messages are stored), so reuse it.
                val replyToBlobId: String? = when {
                    isSelfReply && !originalMsg?.encryptedPayload.isNullOrEmpty() -> try {
                        val encryptedBytes = Base64.decode(originalMsg!!.encryptedPayload, Base64.NO_WRAP)
                        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                        "blob_" + Base64.encodeToString(hash, Base64.NO_WRAP).take(28)
                    } catch (e: Exception) {
                        Log.w(TAG, "Failed to compute blob id for self-reply quote", e)
                        null
                    }
                    replyToMessageId.startsWith("blob_") -> replyToMessageId
                    else -> null
                }

                val replyPayload = org.json.JSONObject().apply {
                    put("text", plaintext)
                    put("reply_to_message_id", replyToMessageId)
                    if (!originalText.isNullOrBlank()) put("reply_to_text", originalText.take(100))
                    if (!replyToBlobId.isNullOrBlank()) put("reply_to_blob_id", replyToBlobId)
                    // "self" means sender is quoting their own message; receiver should show their own name
                    put("reply_to_self", isSelfReply)
                }.toString()
                byteArrayOf(0x11) + replyPayload.toByteArray(Charsets.UTF_8)
            } else if (isEditMessage) {
                // EDIT format: [0x12][json payload] — sent through normal pipeline
                byteArrayOf(0x12) + plaintext.toByteArray(Charsets.UTF_8)
            } else {
                byteArrayOf(0x00) + plaintext.toByteArray(Charsets.UTF_8)
            }
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            val typeLabel = when {
                replyToMessageId != null -> "0x11 REPLY"
                isEditMessage -> "0x12 EDIT"
                else -> "0x00 TEXT"
            }
            Log.d(TAG, "SEND KEY EVOLUTION: About to encrypt and evolve send chain key")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            Log.d(TAG, "Current sendCounter=${keyChain.sendCounter}")
            Log.d(TAG, "Will encrypt with sequence ${keyChain.sendCounter}")
            Log.d(TAG, "Plaintext with type prefix: ${plaintextWithType.size} bytes (type=$typeLabel)")
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "SEND KEY EVOLUTION: Encryption complete, encrypted ${encryptedBytes.size} bytes")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Message encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // Sign the message
            Log.d(TAG, "Signing message...")
            val messageData = (messageId + plaintext + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            // Self-destruct: store as PENDING TTL (start-on-read), not absolute timestamp.
            // iOS parity — timer starts when user opens chat (activatePendingTtls), not when sent.
            // This ensures the sender also sees the timer and their copy disappears in sync.
            val currentTime = relay?.created ?: System.currentTimeMillis()
            val selfDestructTtlSeconds: Double? = selfDestructDurationMs?.let { it / 1000.0 }
            val selfDestructAt: Long? = null // will be set by activatePendingTtls on next chat load

            // Determine if this message is eligible for Fast Mode (2-hop, no PING/PONG)
            val isFastMode = isFastModeEligible(Message.MESSAGE_TYPE_TEXT)

            // Compute blob-style messageId that the receiver will generate from encrypted payload.
            // Used to match the receiver's outbound MESSAGE_ACK (which uses blob_ prefix).
            val blobMessageId = if (isFastMode) {
                val hash = java.security.MessageDigest.getInstance("SHA-256").digest(encryptedBytes)
                "blob_" + android.util.Base64.encodeToString(hash, android.util.Base64.NO_WRAP).take(28)
            } else null

            // Generate Ping ID and timestamp ONCE (never changes, prevents ghost pings)
            // Fast mode still generates pingId for DB compatibility, but doesn't use it on wire
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime
            Log.d(TAG, "Generated Ping ID: ${pingId.take(16)}... (timestamp: $pingTimestamp, fastMode: $isFastMode)")

            // A local row starts pending until bytes actually leave this device.
            // Fast mode transitions to SENT only after sendMessageDirect succeeds.
            val initialStatus = if (isFastMode) Message.STATUS_PENDING else Message.STATUS_PING_SENT
            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = keyManager.encryptMessageContent(plaintext),
                messageType = if (isEditMessage) Message.MESSAGE_TYPE_EDIT else Message.MESSAGE_TYPE_TEXT,
                isSentByMe = true,
                timestamp = currentTime,
                status = initialStatus,
                pingDelivered = false,
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                selfDestructAt = selfDestructAt,
                selfDestructTtl = selfDestructTtlSeconds, // Pending TTL (start-on-read)
                requiresReadReceipt = enableReadReceipt,
                pingId = pingId, // Generated ONCE, used for all retries
                pingTimestamp = pingTimestamp, // Generated ONCE with pingId
                encryptedPayload = encryptedBase64, // Store encrypted payload to send after Pong
                retryCount = 0, // Initialize retry counter
                lastRetryTimestamp = currentTime, // Track when we last attempted
                correlationId = blobMessageId ?: correlationId, // Fast mode: blob hash for ACK matching; else stress test tracing
                replyToMessageId = replyToMessageId
            )

            val durationText = selfDestructDurationMs?.let { duration ->
                when {
                    duration < 60000 -> "${duration / 1000}s"
                    duration < 3600000 -> "${duration / 60000}min"
                    else -> "${duration / 3600000}h"
                }
            } ?: "disabled"
            Log.d(TAG, "Self-destruct: $durationText")
            Log.d(TAG, "Read receipt: ${if (enableReadReceipt) "enabled" else "disabled"}")
            Log.d(TAG, "Message queued for delivery (${if (isFastMode) "FAST_MODE" else "PING_SENT"})")

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2 crash window)
            Log.d(TAG, "Saving message to database (atomic with key update)...")
            val savedMessageId = database.withTransaction {
                if (relay != null) DeviceLegacyTextRelay.recordPrimary(database.openHelper.writableDatabase,
                    relay, roster, System.currentTimeMillis())
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message).also {
                    check(it > 0) { "Message identity already exists; send state rolled back" }
                }
            }
            val savedMessage = message.copy(id = savedMessageId)

            // Notify that message is saved (allows UI to update immediately)
            onMessageSaved?.invoke(savedMessage)

            // Broadcast to MainActivity to refresh chat list preview (explicit broadcast)
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName) // Make it explicit
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)
            Log.d(TAG, "Sent explicit NEW_PING broadcast to refresh MainActivity chat list")

            scheduleInitialMessageDelivery(
                database = database,
                savedMessage = savedMessage,
                contact = contact,
                encryptedBytes = encryptedBytes,
                isFastMode = isFastMode
            )

            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send message", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a payment request message (NLx402 quote) to a contact via Tor
     * @param contactId Database ID of the recipient contact
     * @param quote The NLx402 payment quote
     * @param onMessageSaved Callback when message is saved to DB (before sending)
     * @return Result with Message entity if successful
     */
    suspend fun sendPaymentRequest(
        contactId: Long,
        quote: NLx402Manager.PaymentQuote,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.i(TAG, "")
            Log.i(TAG, "MessageService.sendPaymentRequest()")
            Log.i(TAG, "Contact ID: $contactId")
            Log.i(TAG, "Quote ID: ${quote.quoteId}")
            Log.i(TAG, "Amount: ${quote.formattedAmount}")
            Log.i(TAG, "")

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get contact details
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending payment request to: ${contact.displayName} (${contact.messagingOnion})")

            // Generate unique message ID using quote ID
            val messageId = "pay_req_${quote.quoteId}"

            // Get our keypair for signing
            val ourPrivateKey = keyManager.getSigningKeyBytes()

            // Create the payment request payload (JSON with quote)
            val paymentRequestPayload = """{"type":"PAYMENT_REQUEST","quote":${quote.rawJson}}"""

            // Get key chain for this contact (for progressive ephemeral key evolution)
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loading key chain from database...")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName} (ID: $contactId)")
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loaded from database successfully")
            Log.d(TAG, "sendCounter=${keyChain.sendCounter} <- will use this for encryption")

            // NEW: Prepend message type INSIDE plaintext BEFORE encryption
            // PAYMENT_REQUEST format: [0x0A][jsonBytes...]
            val plaintextWithType = byteArrayOf(0x0A) + paymentRequestPayload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            Log.d(TAG, "Plaintext with type: ${plaintextWithType.size} bytes (type=0x0A PAYMENT_REQUEST)")

            // ATOMIC ENCRYPTION + KEY EVOLUTION
            // Encrypts and evolves key in one indivisible operation to prevent desync
            // Wire format: [version:1][sequence:8][nonce:24][ciphertext][tag:16]
            Log.d(TAG, "SEND KEY EVOLUTION: About to encrypt and evolve send chain key")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            Log.d(TAG, "Current sendCounter=${keyChain.sendCounter}")
            Log.d(TAG, "Will encrypt with sequence ${keyChain.sendCounter}")
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "SEND KEY EVOLUTION: Encryption complete, encrypted ${encryptedBytes.size} bytes")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Payment request encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted payload: ${encryptedBytes.size} bytes (${encryptedBase64.length} Base64 chars)")

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // Sign the message
            Log.d(TAG, "Signing payment request...")
            val messageData = (messageId + quote.rawJson + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            val currentTime = System.currentTimeMillis()

            // Generate Ping ID for persistent messaging
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime
            Log.d(TAG, "Generated Ping ID for payment request: $pingId")

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            // For payment messages, messageId is stable (pay_req_${quoteId}), but we still need nonce for retries
            val messageNonce = generateMessageNonce()

            // Create message entity with PAYMENT_REQUEST type
            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = keyManager.encryptMessageContent("Payment Request: ${quote.formattedAmount}"),
                messageType = Message.MESSAGE_TYPE_PAYMENT_REQUEST,
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PING_SENT, // Start as PING_SENT so pollForPongsAndSendMessages() can find it
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                pingId = pingId,
                pingTimestamp = pingTimestamp,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                // Payment-specific fields
                paymentQuoteJson = quote.rawJson,
                paymentStatus = Message.PAYMENT_STATUS_PENDING,
                paymentToken = quote.token,
                paymentAmount = quote.amount
            )

            Log.d(TAG, "Payment request queued for persistent delivery (PING_SENT)")

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2)
            Log.d(TAG, "Saving payment request to database (atomic with key update)...")
            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            // Notify that message is saved (allows UI to update immediately)
            onMessageSaved?.invoke(savedMessage)

            // Broadcast to ChatActivity to refresh messages (so payment request shows immediately)
            val chatIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED")
            chatIntent.setPackage(context.packageName)
            chatIntent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(chatIntent)
            Log.d(TAG, "Sent explicit MESSAGE_RECEIVED broadcast to refresh ChatActivity")

            // Broadcast to MainActivity to refresh chat list preview
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)
            Log.d(TAG, "Sent explicit NEW_PING broadcast to refresh MainActivity chat list")

            // Immediately attempt to send Ping
            Log.i(TAG, "Payment request queued successfully: $messageId (Ping ID: $pingId)")
            Log.d(TAG, "Attempting immediate Ping send...")

            try {
                val sendResult = sendPingForMessage(savedMessage)
                if (sendResult.isSuccess) {
                    Log.i(TAG, "Ping sent successfully, will poll for Pong later")
                } else {
                    val errorMsg = sendResult.exceptionOrNull()?.message ?: "Unknown error"
                    Log.w(TAG, "Ping send failed: $errorMsg")

                    // Immediate retry with delay if Tor is warming up
                    if (errorMsg.contains("warming up")) {
                        val delayMs = Regex("retry in (\\d+)ms").find(errorMsg)?.groupValues?.get(1)?.toLongOrNull() ?: 2000L
                        Log.i(TAG, "Scheduling immediate retry in ${delayMs}ms...")
                        kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                            kotlinx.coroutines.delay(delayMs + 500)
                            try {
                                val retryResult = sendPingForMessage(savedMessage)
                                if (retryResult.isSuccess) {
                                    Log.i(TAG, "Retry Ping sent successfully after warm-up delay")
                                } else {
                                    Log.w(TAG, "Retry after warm-up still failed: ${retryResult.exceptionOrNull()?.message}")
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Retry after warm-up threw exception: ${e.message}")
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Immediate Ping send failed, retry worker will retry: ${e.message}")
            }

            // Schedule fast retry worker for this message (5s intervals)
            Log.d(TAG, "Scheduled immediate retry worker for payment request $messageId")

            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send payment request", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a payment confirmation message (after paying someone's request)
     * @param contactId Database ID of the recipient contact
     * @param originalQuote The original payment quote that was paid
     * @param txSignature The transaction signature
     * @param onMessageSaved Callback when message is saved to DB (before sending)
     * @return Result with Message entity if successful
     */
    suspend fun sendPaymentConfirmation(
        contactId: Long,
        originalQuote: NLx402Manager.PaymentQuote,
        txSignature: String,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending payment confirmation to contact ID: $contactId")
            Log.d(TAG, "Paid quote: ${originalQuote.quoteId} (${originalQuote.formattedAmount})")
            Log.d(TAG, "TX: $txSignature")

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get contact details
            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending payment confirmation to: ${contact.displayName}")

            // Generate unique message ID using quote ID and tx signature
            val messageId = "pay_sent_${originalQuote.quoteId}_${txSignature.take(8)}"

            // Get our keypair for signing
            val ourPrivateKey = keyManager.getSigningKeyBytes()

            // Create the payment confirmation payload
            val paymentConfirmPayload = """{"type":"PAYMENT_SENT","quote_id":"${originalQuote.quoteId}","tx_signature":"$txSignature","amount":${originalQuote.amount},"token":"${originalQuote.token}"}"""

            // Get key chain for this contact
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loading key chain from database for payment confirmation...")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")
            Log.d(TAG, "sendCounter=${keyChain.sendCounter}")

            // NEW: Prepend message type INSIDE plaintext BEFORE encryption
            // PAYMENT_SENT format: [0x0B][jsonBytes...]
            val plaintextWithType = byteArrayOf(0x0B) + paymentConfirmPayload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            Log.d(TAG, "Plaintext with type: ${plaintextWithType.size} bytes (type=0x0B PAYMENT_SENT)")

            // ATOMIC ENCRYPTION + KEY EVOLUTION
            Log.d(TAG, "SEND KEY EVOLUTION: Encrypting payment confirmation with sequence ${keyChain.sendCounter}")
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "SEND KEY EVOLUTION: Payment confirmation encrypted: ${encryptedBytes.size} bytes")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Payment confirmation encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted payload: ${encryptedBytes.size} bytes (${encryptedBase64.length} Base64 chars)")

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // Sign the message
            val messageData = (messageId + txSignature + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            val currentTime = System.currentTimeMillis()
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            val messageNonce = generateMessageNonce()

            // Create message entity with PAYMENT_SENT type
            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = keyManager.encryptMessageContent("Paid: ${originalQuote.formattedAmount}"),
                messageType = Message.MESSAGE_TYPE_PAYMENT_SENT,
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PING_SENT, // Start as PING_SENT so pollForPongsAndSendMessages() can find it
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                pingId = pingId,
                pingTimestamp = pingTimestamp,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                // Payment-specific fields
                paymentQuoteJson = originalQuote.rawJson,
                paymentStatus = Message.PAYMENT_STATUS_PAID,
                paymentToken = originalQuote.token,
                paymentAmount = originalQuote.amount,
                txSignature = txSignature
            )

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2)
            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            // Notify that message is saved
            onMessageSaved?.invoke(savedMessage)

            // Broadcast to ChatActivity to refresh messages
            val chatIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED")
            chatIntent.setPackage(context.packageName)
            chatIntent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(chatIntent)
            Log.d(TAG, "Sent MESSAGE_RECEIVED broadcast for payment confirmation")

            // Broadcast to MainActivity
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)

            // Attempt to send Ping
            try {
                sendPingForMessage(savedMessage)
            } catch (e: Exception) {
                Log.w(TAG, "Immediate Ping send failed for payment confirmation: ${e.message}")
            }

            // Schedule retry worker

            Log.i(TAG, "Payment confirmation sent: $messageId")
            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send payment confirmation", e)
            Result.failure(e)
        }
    }
    }

    /**
     * Send a payment acceptance message
     * When someone sends you money, you accept by providing your receive address
     * This triggers the sender's app to execute the blockchain transfer
     */
    suspend fun sendPaymentAcceptance(
        contactId: Long,
        originalQuote: NLx402Manager.PaymentQuote,
        receiveAddress: String,
        onMessageSaved: ((Message) -> Unit)? = null
    ): Result<Message> = withContactSendChainLock(contactId) { withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Sending payment acceptance to contact ID: $contactId")
            Log.d(TAG, "Quote: ${originalQuote.quoteId}, receive to: $receiveAddress")

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            val contact = database.contactDao().getContactById(contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            Log.d(TAG, "Sending payment acceptance to: ${contact.displayName}")

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE (never regenerated on retry)
            val messageNonce = generateMessageNonce()

            // Fixed: Remove timestamp from messageId for determinism
            // Use only quote.quoteId + nonce to ensure same message ID across retries
            val messageId = "pay_accept_${originalQuote.quoteId}"

            val ourPrivateKey = keyManager.getSigningKeyBytes()

            // Create the payment acceptance payload with receive address
            val paymentAcceptPayload = """{"type":"PAYMENT_ACCEPTED","quote_id":"${originalQuote.quoteId}","receive_address":"$receiveAddress","amount":${originalQuote.amount},"token":"${originalQuote.token}"}"""

            // Get key chain for this contact
            Log.d(TAG, "SEND KEY CHAIN LOAD: Loading key chain from database for payment acceptance...")
            Log.d(TAG, "contactId=$contactId (${contact.displayName})")
            val keyChain = KeyChainManager.getKeyChain(context, contactId)
                ?: throw Exception("Key chain not found for contact ${contact.displayName}")
            Log.d(TAG, "sendCounter=${keyChain.sendCounter}")

            // NEW: Prepend message type INSIDE plaintext BEFORE encryption
            // PAYMENT_ACCEPTED format: [0x0C][jsonBytes...]
            val plaintextWithType = byteArrayOf(0x0C) + paymentAcceptPayload.toByteArray(Charsets.UTF_8)
            val plaintextForEncryption = String(plaintextWithType, Charsets.ISO_8859_1)
            Log.d(TAG, "Plaintext with type: ${plaintextWithType.size} bytes (type=0x0C PAYMENT_ACCEPTED)")

            // ATOMIC ENCRYPTION + KEY EVOLUTION
            Log.d(TAG, "SEND KEY EVOLUTION: Encrypting payment acceptance with sequence ${keyChain.sendCounter}")
            val result = RustBridge.encryptMessageWithEvolution(
                plaintextForEncryption,
                keyChain.sendChainKeyBytes,
                keyChain.sendCounter
            )
            val encryptedBytes = result.ciphertext
            Log.d(TAG, "SEND KEY EVOLUTION: Payment acceptance encrypted: ${encryptedBytes.size} bytes")

            // DEFERRED: Chain key update written atomically with insertMessage below (prevents CW2)
            val evolvedKeyBase64 = android.util.Base64.encodeToString(result.evolvedChainKey, android.util.Base64.NO_WRAP)
            val newSendCounter = keyChain.sendCounter + 1
            Log.d(TAG, "Payment acceptance encrypted with sequence ${keyChain.sendCounter}, key update deferred")

            val encryptedBase64 = Base64.encodeToString(encryptedBytes, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted payload: ${encryptedBytes.size} bytes (${encryptedBase64.length} Base64 chars)")

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            val messageData = (messageId + receiveAddress + System.currentTimeMillis()).toByteArray()
            val signature = RustBridge.signData(messageData, ourPrivateKey)
            val signatureBase64 = Base64.encodeToString(signature, Base64.NO_WRAP)

            val currentTime = System.currentTimeMillis()
            val pingId = generatePingId() // 24-byte nonce as hex string
            val pingTimestamp = currentTime

            val message = Message(
                contactId = contactId,
                messageId = messageId,
                encryptedContent = keyManager.encryptMessageContent("Payment accepted: ${originalQuote.formattedAmount}"),
                messageType = Message.MESSAGE_TYPE_PAYMENT_ACCEPTED,
                isSentByMe = true,
                timestamp = currentTime,
                status = Message.STATUS_PING_SENT, // Start as PING_SENT so pollForPongsAndSendMessages() can find it
                signatureBase64 = signatureBase64,
                nonceBase64 = nonceBase64,
                messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                pingId = pingId,
                pingTimestamp = pingTimestamp,
                encryptedPayload = encryptedBase64,
                retryCount = 0,
                lastRetryTimestamp = currentTime,
                paymentQuoteJson = originalQuote.rawJson,
                paymentToken = originalQuote.token,
                paymentAmount = originalQuote.amount,
                paymentStatus = Message.PAYMENT_STATUS_PENDING
            )

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW2)
            val savedMessageId = database.withTransaction {
                database.contactKeyChainDao().updateSendChainKey(
                    expectedKey = keyChain.sendChainKeyBase64,
                    contactId = contactId,
                    newSendChainKeyBase64 = evolvedKeyBase64,
                    newSendCounter = newSendCounter,
                    timestamp = System.currentTimeMillis()
                )
                database.messageDao().insertMessage(message)
            }
            val savedMessage = message.copy(id = savedMessageId)

            onMessageSaved?.invoke(savedMessage)

            // Broadcast to ChatActivity to refresh messages
            val chatIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED")
            chatIntent.setPackage(context.packageName)
            chatIntent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(chatIntent)
            Log.d(TAG, "Sent MESSAGE_RECEIVED broadcast for payment acceptance")

            // Broadcast to MainActivity
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName)
            intent.putExtra("CONTACT_ID", contactId)
            context.sendBroadcast(intent)

            // Try immediate send via Ping
            try {
                sendPingForMessage(savedMessage)
                Log.d(TAG, "Sent Ping for payment acceptance")
            } catch (e: Exception) {
                Log.w(TAG, "Immediate Ping send failed for payment acceptance: ${e.message}")
            }


            Log.i(TAG, "Payment acceptance sent: $messageId")
            Result.success(savedMessage)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send payment acceptance", e)
            Result.failure(e)
        }
    }
    }

    // ==================== PAYLOAD DECODER ====================

    /**
     * Decoded inner plaintext after reversing the ISO-8859-1 JNI encoding trick.
     * The source of truth for message type is the inner prefix byte, not the caller.
     */
    private data class DecodedPayload(
        val appType: Int,          // 0..255 if known prefix, -1 if legacy/unknown
        val bodyBytes: ByteArray,  // payload without the 1-byte prefix
        val bodyUtf8: String       // best-effort UTF-8 decode of bodyBytes
    )

    /** Known inner plaintext prefix bytes - only these are treated as type prefixes. */
    private val KNOWN_APP_PREFIXES = setOf(
        0x00, // TEXT
        0x01, // VOICE
        0x02, // IMAGE
        0x0A, // PAYMENT_REQUEST
        0x0B, // PAYMENT_SENT
        0x0C, // PAYMENT_ACCEPTED
        0x0E, // STICKER
        0x0F, // PROFILE_UPDATE
        0x10, // REACTION
        0x11, // REPLY
        0x12, // EDIT
        0x13, // SELF_DESTRUCT (disappearing messages control)
        0x14, // DELETE (delete-for-everyone control)
        0x15  // PIN (pin-for-everyone control)
    )

    /**
     * Reverse the ISO-8859-1 "binary-through-string" JNI trick, extract the inner
     * type prefix, and decode the body as UTF-8. Mirrors the working TorService path.
     */
    private fun decodeDecryptedPayload(decryptedData: String): DecodedPayload {
        val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)

        if (rawBytes.isEmpty()) {
            return DecodedPayload(appType = -1, bodyBytes = ByteArray(0), bodyUtf8 = "")
        }

        val prefix = rawBytes[0].toInt() and 0xFF
        val isKnownPrefix = prefix in KNOWN_APP_PREFIXES

        val body = if (isKnownPrefix && rawBytes.size > 1)
            rawBytes.copyOfRange(1, rawBytes.size)
        else if (!isKnownPrefix)
            rawBytes // Legacy: no prefix, entire payload is content
        else
            ByteArray(0)

        val appType = if (isKnownPrefix) prefix else -1

        val bodyUtf8 = try {
            String(body, Charsets.UTF_8)
        } catch (_: Throwable) {
            String(body, Charsets.ISO_8859_1)
        }

        return DecodedPayload(appType = appType, bodyBytes = body, bodyUtf8 = bodyUtf8)
    }

    /**
     * Receive and decrypt an incoming message
     * @param encryptedData The encrypted message data
     * @param senderPublicKey The sender's public key
     * @param senderOnionAddress The sender's .onion address
     * @param messageType Message type ("TEXT" or "VOICE")
     * @param voiceDuration Duration in seconds (for voice messages)
     * @param selfDestructAt Self-destruct timestamp (or null)
     * @param requiresReadReceipt Whether sender wants read receipt
     * @return Result with Message entity if successful
     */
    suspend fun receiveMessage(
        encryptedData: String,
        senderPublicKey: ByteArray,
        senderOnionAddress: String,
        messageType: String = Message.MESSAGE_TYPE_TEXT,
        voiceDuration: Int? = null,
        selfDestructAt: Long? = null,
        requiresReadReceipt: Boolean = true,
        pingId: String? = null,
        senderSignature: ByteArray? = null
    ): Result<Message> = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Receiving $messageType message from: $senderOnionAddress")

            // PHASE 1.2: Get our public key for deterministic messageId calculation
            // Both sender and receiver must compute same ID using SORTED pubkeys
            val ourPublicKeyBase64 = android.util.Base64.encodeToString(keyManager.getSigningPublicKey(), android.util.Base64.NO_WRAP)
            val senderPublicKeyBase64 = android.util.Base64.encodeToString(senderPublicKey, android.util.Base64.NO_WRAP)

            // Get database instance
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Find contact by Tor address
            val contact = database.contactDao().getContactByOnionAddress(senderOnionAddress)
                ?: return@withContext Result.failure(Exception("Unknown sender: $senderOnionAddress"))

            Log.d(TAG, "Message from: ${contact.displayName}")

            // Get key chain for this contact (for progressive ephemeral key evolution)
            Log.d(TAG, "Decrypting message with skipped key support...")
            val keyChain = database.contactKeyChainDao().getKeyChainByContactId(contact.id)
            if (keyChain == null) {
                Log.e(TAG, "DECRYPTION FAILED: Key chain not found for contact ${contact.id} (${contact.displayName})")
                Log.e(TAG, "This contact was probably added before key chain support was implemented.")
                Log.e(TAG, "Fix: Remove and re-add this contact to initialize a new key chain.")
                throw Exception("Key chain not found for contact ${contact.id}")
            }

            // Log current key chain state for debugging
            Log.d(TAG, "Key chain state: sendCounter=${keyChain.sendCounter}, receiveCounter=${keyChain.receiveCounter}")

            // Wire format: [version:1][sequence:8][nonce:24][ciphertext][tag:16]
            val encryptedBytes = Base64.decode(encryptedData, Base64.NO_WRAP)
            // Only a signature over this exact account ciphertext and successful chain
            // decryption can promote this exchange. Relays, receipts and old rows cannot.
            val proof = keyChain.exchangeFingerprint?.takeIf {
                keyChain.hybridState == com.securelegion.crypto.HybridSession.PENDING &&
                    senderSignature != null && senderSignature.size == 64 &&
                    senderPublicKeyBase64 == contact.publicKeyBase64 &&
                    RustBridge.verifySignature(encryptedBytes, senderSignature, senderPublicKey)
            }

            // Extract sequence from wire format
            val messageSequence = if (encryptedBytes.size >= 9) {
                java.nio.ByteBuffer.wrap(encryptedBytes.sliceArray(1..8)).long
            } else {
                Log.e(TAG, "DECRYPTION FAILED: Ciphertext too short (${encryptedBytes.size} bytes)")
                return@withContext Result.failure(Exception("Ciphertext too short"))
            }

            val receiveCounter = keyChain.receiveCounter
            Log.d(TAG, "Message sequence: $messageSequence (expecting: $receiveCounter)")

            // MAX_SKIP security limit to prevent memory exhaustion attacks
            val MAX_SKIP = 100L

            // Skipped message key algorithm: Four distinct paths
            val decryptedData: String
            val newReceiveCounter: Long
            val newReceiveChainKey: ByteArray
            val skippedKeys = mutableListOf<SkippedMessageKey>()
            var consumed: SkippedMessageKey? = null

            when {
                // PATH 1: Past message (n < Nr) - check skipped keys table
                messageSequence < receiveCounter -> {
                    Log.d(TAG, "PAST MESSAGE: seq=$messageSequence < receiveCounter=$receiveCounter")
                    Log.d(TAG, "Checking skipped_message_keys table...")

                    val skippedKey = database.skippedMessageKeyDao().getForChain(keyChain, messageSequence)
                    if (skippedKey == null) {
                        Log.e(TAG, "SKIPPED KEY NOT FOUND: seq=$messageSequence (too old or never skipped)")
                        return@withContext Result.failure(Exception("Message key not found - message too old"))
                    }

                    Log.d(TAG, "Found skipped key for seq=$messageSequence, attempting decryption...")

                    // Decrypt using stored message key (no chain key evolution)
                    val plaintext = RustBridge.decryptWithMessageKey(encryptedBytes, skippedKey.messageKey)
                    if (plaintext == null) {
                        Log.e(TAG, "DECRYPTION FAILED: Invalid message key for seq=$messageSequence")
                        return@withContext Result.failure(Exception("Decryption failed with skipped key"))
                    }

                    decryptedData = plaintext

                    consumed = skippedKey

                    // Chain key state unchanged (past message doesn't affect current state)
                    newReceiveCounter = receiveCounter
                    newReceiveChainKey = keyChain.receiveChainKeyBytes
                }

                // PATH 2: Gap too large (n - Nr > MAX_SKIP) - reject
                messageSequence - receiveCounter > MAX_SKIP -> {
                    Log.e(TAG, "SEQUENCE TOO FAR: seq=$messageSequence, receiveCounter=$receiveCounter, gap=${messageSequence - receiveCounter} > MAX_SKIP=$MAX_SKIP")
                    return@withContext Result.failure(Exception("Sequence too far ahead - possible desync or attack"))
                }

                // PATH 3: Future message (n > Nr) - derive and store skipped keys
                messageSequence > receiveCounter -> {
                    Log.d(TAG, "FUTURE MESSAGE: seq=$messageSequence > receiveCounter=$receiveCounter")
                    Log.d(TAG, "Deriving ${messageSequence - receiveCounter} skipped message keys for gap [${receiveCounter}..${messageSequence - 1}]")

                    var currentChainKey = keyChain.receiveChainKeyBytes

                    // Derive and store message keys for skipped sequences [Nr..n-1]
                    for (seq in receiveCounter until messageSequence) {
                        // Derive message key from current chain key
                        val messageKey = RustBridge.deriveMessageKey(currentChainKey)
                            ?: throw Exception("Failed to derive message key for sequence $seq")

                        // Store skipped key for this sequence
                        skippedKeys.add(
                            SkippedMessageKey(
                                id = SkippedMessageKey.idFor(keyChain, seq),
                                contactId = contact.id,
                                sequence = seq,
                                messageKey = messageKey,
                                timestamp = System.currentTimeMillis()
                            )
                        )

                        // Evolve chain key to next state
                        currentChainKey = RustBridge.evolveChainKey(currentChainKey)
                            ?: throw Exception("Failed to evolve chain key at sequence $seq")
                    }


                    // currentChainKey is now at sequence n (current message)
                    // Derive message key for current message
                    val currentMessageKey = RustBridge.deriveMessageKey(currentChainKey)
                        ?: throw Exception("Failed to derive message key for sequence $messageSequence")

                    // Decrypt current message using derived key
                    val plaintext = RustBridge.decryptWithMessageKey(encryptedBytes, currentMessageKey)
                    if (plaintext == null) {
                        Log.e(TAG, "DECRYPTION FAILED: Message key invalid for seq=$messageSequence")
                        return@withContext Result.failure(Exception("Decryption failed after skipping"))
                    }

                    decryptedData = plaintext

                    // Evolve chain key once more for next expected message
                    val evolvedChainKey = RustBridge.evolveChainKey(currentChainKey)
                        ?: throw Exception("Failed to evolve chain key after decrypting sequence $messageSequence")

                    // Update state: receiveCounter = n + 1
                    newReceiveCounter = messageSequence + 1
                    newReceiveChainKey = evolvedChainKey
                    Log.d(TAG, "Decrypted message seq=$messageSequence, updated receiveCounter=$newReceiveCounter")
                }

                // PATH 4: In-order message (n == Nr) - normal flow
                else -> {
                    Log.d(TAG, "IN-ORDER MESSAGE: seq=$messageSequence == receiveCounter=$receiveCounter")

                    // Normal decryption with atomic key evolution
                    val result = RustBridge.decryptMessageWithEvolution(
                        encryptedBytes,
                        keyChain.receiveChainKeyBytes,
                        receiveCounter
                    )

                    if (result == null) {
                        Log.e(TAG, "DECRYPTION FAILED: RustBridge returned null")
                        return@withContext Result.failure(Exception("Failed to decrypt message"))
                    }

                    decryptedData = result.plaintext

                    // Update state: receiveCounter = n + 1
                    newReceiveCounter = receiveCounter + 1
                    newReceiveChainKey = result.evolvedChainKey
                    Log.d(TAG, "Decrypted in-order message, updated receiveCounter=$newReceiveCounter")
                }
            }

            // Extract nonce from wire format (bytes 9-32, after version and sequence)
            val nonce = encryptedBytes.sliceArray(9 until 33)
            val nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP)

            // PHASE 1.1: STABLE IDENTITY
            // Generate message nonce ONCE for received messages (used for dedup + retry stability)
            val messageNonce = generateMessageNonce()

            // Handle based on message type
            val message = when (messageType) {
                Message.MESSAGE_TYPE_VOICE -> {
                    // Voice message: decryptedData = [0x01][duration:4 BE][audioBytes...]
                    val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)

                    // Extract duration and strip prefix (0x01 + 4-byte duration)
                    val actualDuration: Int
                    val audioBytes: ByteArray
                    if (rawBytes.size >= 5 && rawBytes[0] == 0x01.toByte()) {
                        actualDuration = (
                            ((rawBytes[1].toInt() and 0xFF) shl 24) or
                            ((rawBytes[2].toInt() and 0xFF) shl 16) or
                            ((rawBytes[3].toInt() and 0xFF) shl 8) or
                            (rawBytes[4].toInt() and 0xFF)
                        ).coerceIn(0, 3600)
                        audioBytes = rawBytes.copyOfRange(5, rawBytes.size)
                        Log.d(TAG, "Extracted voice duration=${actualDuration}s from decrypted prefix, audio=${audioBytes.size} bytes")
                    } else {
                        // Missing 0x01 prefix = corrupted payload or wrong decrypt key
                        Log.e(TAG, "Voice payload missing 0x01 prefix: first byte=0x${if (rawBytes.isNotEmpty()) "%02x".format(rawBytes[0]) else "??"}, size=${rawBytes.size}")
                        return@withContext Result.failure(Exception("Corrupted voice payload: missing 0x01 prefix"))
                    }

                    // Save audio to local storage
                    val voiceRecorder = com.securelegion.utils.VoiceRecorder(context)
                    val voiceFilePath = voiceRecorder.saveVoiceMessage(audioBytes, actualDuration)

                    // PHASE 1.2: Generate deterministic messageId using SORTED pubkeys
                    // Sender computed: generateDeterministicMessageId(audio, senderKey, recipientKey, nonce)
                    // Receiver computes: generateDeterministicMessageId(audio, senderKey, ourKey, nonce) with SORTED keys
                    // sort([senderKey, ourKey]) == sort([ourKey, senderKey]) <- ensures same ID on both sides
                    val audioAsString = String(audioBytes, Charsets.ISO_8859_1)
                    val messageId = generateDeterministicMessageId(
                        plaintext = audioAsString,
                        senderEd25519Base64 = senderPublicKeyBase64,
                        recipientEd25519Base64 = ourPublicKeyBase64,
                        messageNonce = messageNonce // Use the nonce we generated for this received message
                    )

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate voice message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = "", // Empty for voice messages
                        messageType = Message.MESSAGE_TYPE_VOICE,
                        voiceDuration = actualDuration,
                        voiceFilePath = voiceFilePath,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData // Store ciphertext for blob ID computation (reaction mapping)
                    )
                }
                Message.MESSAGE_TYPE_IMAGE -> {
                    // Image message: decrypted payload is [0x02][imageBytes...]
                    // Strip the 0x02 internal type prefix
                    val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)
                    val imageBytes: ByteArray
                    if (rawBytes.size >= 2 && rawBytes[0] == 0x02.toByte()) {
                        imageBytes = rawBytes.copyOfRange(1, rawBytes.size)
                        Log.d(TAG, "Stripped 0x02 IMAGE prefix, image=${imageBytes.size} bytes")
                    } else {
                        Log.e(TAG, "Image payload missing 0x02 prefix: first byte=0x${if (rawBytes.isNotEmpty()) "%02x".format(rawBytes[0]) else "??"}, size=${rawBytes.size}")
                        return@withContext Result.failure(Exception("Corrupted image payload: missing 0x02 prefix"))
                    }
                    val imageBase64 = Base64.encodeToString(imageBytes, Base64.NO_WRAP)

                    // PHASE 1.2: Generate deterministic messageId using SORTED pubkeys
                    val messageId = generateDeterministicMessageId(
                        plaintext = imageBase64,
                        senderEd25519Base64 = senderPublicKeyBase64,
                        recipientEd25519Base64 = ourPublicKeyBase64,
                        messageNonce = messageNonce
                    )

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate image message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    // Save received image to file encrypted at rest (AES-256-GCM)
                    val imageDir = java.io.File(context.filesDir, "image_messages")
                    imageDir.mkdirs()
                    val imageFile = java.io.File(imageDir, "${safeAttachmentFileName(messageId)}.enc")
                    val encryptedImageBytes = keyManager.encryptImageFile(imageBytes)
                    imageFile.writeBytes(encryptedImageBytes)
                    val imageFilePath = imageFile.absolutePath
                    Log.d(TAG, "Saved encrypted received image to file: $imageFilePath (${imageBytes.size} -> ${encryptedImageBytes.size} bytes)")

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = "", // Empty for image messages
                        messageType = Message.MESSAGE_TYPE_IMAGE,
                        attachmentType = "image",
                        attachmentData = imageFilePath, // File path (not inline base64) for CursorWindow safety
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData // Store ciphertext for blob ID computation (reaction mapping)
                    )
                }
                Message.MESSAGE_TYPE_PAYMENT_REQUEST -> {
                    // Payment request: decryptedData is JSON {"type":"PAYMENT_REQUEST","quote":{...}}
                    val payloadJson = org.json.JSONObject(decryptedData)
                    val quoteJson = payloadJson.getJSONObject("quote").toString()

                    // Parse quote to extract payment details
                    val quote = NLx402Manager.PaymentQuote.fromJson(quoteJson)
                        ?: return@withContext Result.failure(Exception("Failed to parse payment quote"))

                    // Generate message ID from quote ID + sender
                    val messageId = "pay_req_${quote.quoteId}"

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate payment request ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = "", // Empty for payment messages
                        messageType = Message.MESSAGE_TYPE_PAYMENT_REQUEST,
                        paymentQuoteJson = quoteJson, // Store the raw quote JSON
                        paymentStatus = Message.PAYMENT_STATUS_PENDING,
                        paymentToken = quote.token,
                        paymentAmount = quote.amount,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData
                    )
                }
                Message.MESSAGE_TYPE_PAYMENT_SENT -> {
                    // Payment sent confirmation: {"type":"PAYMENT_SENT","quote_id":"...","tx_signature":"...","amount":...,"token":"..."}
                    val payloadJson = org.json.JSONObject(decryptedData)
                    val quoteId = payloadJson.getString("quote_id")
                    val txSignature = payloadJson.getString("tx_signature")
                    val amount = payloadJson.getLong("amount")
                    val token = payloadJson.getString("token")

                    // Generate message ID
                    val messageId = "pay_sent_${quoteId}"

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate payment sent message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    // Update the original payment request status to PAID
                    val originalRequestId = "pay_req_${quoteId}"
                    database.messageDao().updatePaymentStatus(originalRequestId, Message.PAYMENT_STATUS_PAID, txSignature)

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = "",
                        messageType = Message.MESSAGE_TYPE_PAYMENT_SENT,
                        paymentStatus = Message.PAYMENT_STATUS_PAID,
                        txSignature = txSignature,
                        paymentToken = token,
                        paymentAmount = amount,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData
                    )
                }
                Message.MESSAGE_TYPE_PAYMENT_ACCEPTED -> {
                    // Payment acceptance: {"type":"PAYMENT_ACCEPTED","quote_id":"...","receive_address":"...","amount":...,"token":"..."}
                    val payloadJson = org.json.JSONObject(decryptedData)
                    val quoteId = payloadJson.getString("quote_id")
                    val receiveAddress = payloadJson.getString("receive_address")
                    val amount = payloadJson.getLong("amount")
                    val token = payloadJson.getString("token")

                    // Generate message ID
                    val messageId = "pay_accept_${quoteId}"

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate payment acceptance ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = keyManager.encryptMessageContent(receiveAddress),
                        messageType = Message.MESSAGE_TYPE_PAYMENT_ACCEPTED,
                        paymentStatus = Message.PAYMENT_STATUS_PENDING,
                        paymentToken = token,
                        paymentAmount = amount,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData
                    )
                }
                Message.MESSAGE_TYPE_PROFILE_UPDATE -> {
                    // Profile photo update: decryptedData is [0x0F][photoBytes...]
                    // Strip the type prefix byte and extract photo
                    val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)
                    val photoBytes = if (rawBytes.size > 1) rawBytes.copyOfRange(1, rawBytes.size) else ByteArray(0)

                    if (photoBytes.isEmpty()) {
                        // Empty body = photo removal
                        database.contactDao().updateContactPhoto(contact.id, null)
                        Log.i(TAG, "Profile photo removed for ${contact.displayName}")
                    } else {
                        val photoBase64 = Base64.encodeToString(photoBytes, Base64.NO_WRAP)
                        database.contactDao().updateContactPhoto(contact.id, photoBase64)
                        Log.i(TAG, "Profile photo updated for ${contact.displayName} (${photoBytes.size} bytes)")
                    }

                    // Profile updates consume a chain key sequence but are never saved to messages table.
                    // Commit the chain key update before returning.
                    database.commitDirectReceive(keyChain, newReceiveChainKey, newReceiveCounter,
                        skippedKeys, consumed, signed = false, plaintext = decryptedData)
                    return@withContext Result.failure(Exception("Profile update processed"))
                }
                Message.MESSAGE_TYPE_REACTION -> {
                    // Reaction message: [0x10][jsonUtf8...]
                    val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)
                    val reactionJson = if (rawBytes.size >= 2 && rawBytes[0] == 0x10.toByte()) {
                        String(rawBytes.copyOfRange(1, rawBytes.size), Charsets.UTF_8)
                    } else {
                        String(rawBytes, Charsets.UTF_8)
                    }

                    val obj = JSONObject(reactionJson)
                    val targetMessageId = obj.optString("target_message_id")
                    val targetBlobId = obj.optString("target_blob_id")
                    val resolvedTargetId = resolveReactionTargetIdForContact(
                        database = database,
                        contactId = contact.id,
                        targetMessageId = targetMessageId,
                        targetBlobId = targetBlobId
                    )
                    val emoji = obj.optString("emoji")
                    val present = obj.optBoolean("present", true)
                    val updatedAt = obj.optLong("updated_at", System.currentTimeMillis())

                    val messageId = generateDeterministicMessageId(
                        plaintext = reactionJson,
                        senderEd25519Base64 = senderPublicKeyBase64,
                        recipientEd25519Base64 = ourPublicKeyBase64,
                        messageNonce = messageNonce
                    )
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate reaction message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    if (!resolvedTargetId.isNullOrBlank()) {
                        database.messageReactionDao().upsert(
                            com.securelegion.database.entities.MessageReaction(
                                contactId = contact.id,
                                targetMessageId = resolvedTargetId,
                                reactorPubKey = senderPublicKeyBase64,
                                emoji = emoji,
                                isRemoved = !present,
                                updatedAt = updatedAt
                            )
                        )
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = keyManager.encryptMessageContent(reactionJson),
                        messageType = Message.MESSAGE_TYPE_REACTION,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce,
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData
                    )
                }
                Message.MESSAGE_TYPE_STICKER -> {
                    // Sticker message: decryptedData = [0x0E][assetPathUtf8...]
                    val rawBytes = decryptedData.toByteArray(Charsets.ISO_8859_1)
                    val assetPath: String
                    if (rawBytes.size >= 2 && rawBytes[0] == 0x0E.toByte()) {
                        assetPath = String(rawBytes.copyOfRange(1, rawBytes.size), Charsets.UTF_8)
                        Log.d(TAG, "Stripped 0x0E STICKER prefix, assetPath=$assetPath")
                    } else {
                        // No prefix - treat entire payload as asset path (backward compat)
                        assetPath = String(rawBytes, Charsets.UTF_8)
                        Log.w(TAG, "Sticker payload missing 0x0E prefix, using raw: $assetPath")
                    }

                    // PHASE 1.2: Generate deterministic messageId using SORTED pubkeys
                    val messageId = generateDeterministicMessageId(
                        plaintext = assetPath,
                        senderEd25519Base64 = senderPublicKeyBase64,
                        recipientEd25519Base64 = ourPublicKeyBase64,
                        messageNonce = messageNonce
                    )

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate sticker message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = "",
                        messageType = Message.MESSAGE_TYPE_STICKER,
                        attachmentType = "sticker",
                        attachmentData = assetPath,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce,
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData
                    )
                }
                else -> {
                    // Default branch: decode the inner plaintext prefix (source of truth)
                    // to handle both correctly-routed TEXT and misrouted types (e.g. sticker as TEXT)
                    val decoded = decodeDecryptedPayload(decryptedData)
                    Log.d(TAG, "Decoded payload: appType=0x${String.format("%02X", decoded.appType)}, body=${decoded.bodyBytes.size} bytes")

                    // Determine actual content and type from inner prefix
                    var actualContent: String
                    var actualMessageType: String
                    var actualAttachmentType: String?
                    var actualAttachmentData: String?
                    var parsedReplyToMessageId: String? = null

                    when (decoded.appType) {
                        0x00, -1 -> {
                            // TEXT (0x00) or legacy without prefix (-1)
                            actualContent = decoded.bodyUtf8
                            actualMessageType = Message.MESSAGE_TYPE_TEXT
                            actualAttachmentType = null
                            actualAttachmentData = null
                        }
                        0x0E -> {
                            // STICKER misrouted as TEXT - self-heal
                            Log.w(TAG, "Sticker message misrouted as TEXT, self-healing to STICKER")
                            actualContent = ""
                            actualMessageType = Message.MESSAGE_TYPE_STICKER
                            actualAttachmentType = "sticker"
                            actualAttachmentData = decoded.bodyUtf8 // asset path
                        }
                        0x10 -> {
                            // REACTION misrouted as TEXT - keep payload so receive branch can parse.
                            actualContent = decoded.bodyUtf8
                            actualMessageType = Message.MESSAGE_TYPE_REACTION
                            actualAttachmentType = null
                            actualAttachmentData = null

                            // Persist reaction aggregate (since we bypassed REACTION branch)
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                val targetMessageId = obj.optString("target_message_id")
                                val targetBlobId = obj.optString("target_blob_id")
                                val resolvedTargetId = resolveReactionTargetIdForContact(
                                    database = database,
                                    contactId = contact.id,
                                    targetMessageId = targetMessageId,
                                    targetBlobId = targetBlobId
                                )
                                val emoji = obj.optString("emoji")
                                val present = obj.optBoolean("present", true)
                                val updatedAt = obj.optLong("updated_at", System.currentTimeMillis())
                                if (!resolvedTargetId.isNullOrBlank()) {
                                    database.messageReactionDao().upsert(
                                        com.securelegion.database.entities.MessageReaction(
                                            contactId = contact.id,
                                            targetMessageId = resolvedTargetId,
                                            reactorPubKey = senderPublicKeyBase64,
                                            emoji = emoji,
                                            isRemoved = !present,
                                            updatedAt = updatedAt
                                        )
                                    )
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to parse misrouted reaction payload", e)
                            }
                        }
                        0x11 -> {
                            // REPLY: JSON with text + reply_to_message_id + reply_to_text
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                actualContent = obj.getString("text")
                                actualMessageType = Message.MESSAGE_TYPE_TEXT
                                actualAttachmentType = null
                                actualAttachmentData = null
                                val replyId = obj.optString("reply_to_message_id")
                                val replyText = obj.optString("reply_to_text")
                                val replySelf = obj.optBoolean("reply_to_self", false)
                                val resolvedId = resolveReactionTargetIdForContact(
                                    database, contact.id, replyId, obj.optString("reply_to_blob_id")
                                )
                                val baseId = resolvedId ?: replyId
                                val senderFlag = if (replySelf) "S" else "R"
                                parsedReplyToMessageId = if (replyText.isNotBlank()) "$baseId||$senderFlag||$replyText" else baseId
                                Log.d(TAG, "REPLY received: replyTo=$baseId, quotedText=${replyText.take(30)}")
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to parse REPLY payload, falling back to TEXT", e)
                                actualContent = decoded.bodyUtf8
                                actualMessageType = Message.MESSAGE_TYPE_TEXT
                                actualAttachmentType = null
                                actualAttachmentData = null
                            }
                        }
                        0x12 -> {
                            // EDIT: update existing message in place, no new row
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                val targetId = obj.getString("target_message_id")
                                val targetBlobId = obj.optString("target_blob_id")
                                val newText = obj.getString("new_text")
                                val resolvedId = resolveReactionTargetIdForContact(
                                    database, contact.id, targetId, targetBlobId
                                )
                                if (!resolvedId.isNullOrBlank()) {
                                    val newEncrypted = keyManager.encryptMessageContent(newText)
                                    database.messageDao().applyEdit(resolvedId, newEncrypted)
                                    Log.i(TAG, "EDIT applied to message $resolvedId")
                                }
                                // Broadcast UI refresh
                                val refreshIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED").apply {
                                    setPackage(context.packageName)
                                    putExtra("CONTACT_ID", contact.id)
                                }
                                context.sendBroadcast(refreshIntent)
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to apply EDIT", e)
                            }
                            return@withContext Result.failure(Exception("Edit applied"))
                        }
                        0x13 -> {
                            // SELF_DESTRUCT: set pending TTL on target message (start-on-read)
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                val targetId = obj.getString("target_message_id")
                                val targetBlobId = obj.optString("target_blob_id")
                                val ttl = obj.getDouble("ttl")
                                val resolvedId = resolveReactionTargetIdForContact(
                                    database, contact.id, targetId, targetBlobId
                                )
                                if (!resolvedId.isNullOrBlank()) {
                                    database.messageDao().setSelfDestructTtl(resolvedId, ttl)
                                    Log.i(TAG, "SELF_DESTRUCT TTL set on message $resolvedId (ttl=${ttl}s)")
                                } else {
                                    Log.w(TAG, "SELF_DESTRUCT target not found: $targetId (blob=$targetBlobId)")
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to apply SELF_DESTRUCT", e)
                            }
                            return@withContext Result.failure(Exception("Self-destruct control applied"))
                        }
                        0x14 -> {
                            // DELETE: remove target message (delete-for-everyone)
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                val targetId = obj.getString("target_message_id")
                                val targetBlobId = obj.optString("target_blob_id")
                                val resolvedId = resolveReactionTargetIdForContact(
                                    database, contact.id, targetId, targetBlobId
                                )
                                if (!resolvedId.isNullOrBlank()) {
                                    val rows = database.messageDao().deleteByMessageId(resolvedId)
                                    Log.i(TAG, "DELETE applied: messageId=$resolvedId rows=$rows")
                                    val refreshIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED").apply {
                                        setPackage(context.packageName)
                                        putExtra("CONTACT_ID", contact.id)
                                    }
                                    context.sendBroadcast(refreshIntent)
                                } else {
                                    Log.w(TAG, "DELETE target could not be resolved: $targetId (blob=$targetBlobId)")
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to apply DELETE", e)
                            }
                            return@withContext Result.failure(Exception("Delete control applied"))
                        }
                        0x15 -> {
                            // PIN: set isPinned flag on target message (pin-for-everyone)
                            try {
                                val obj = JSONObject(decoded.bodyUtf8)
                                val targetId = obj.getString("target_message_id")
                                val targetBlobId = obj.optString("target_blob_id")
                                val pinned = obj.optBoolean("pinned", true)
                                val resolvedId = resolveReactionTargetIdForContact(
                                    database, contact.id, targetId, targetBlobId
                                )
                                if (!resolvedId.isNullOrBlank()) {
                                    database.messageDao().setPinnedByMessageId(resolvedId, pinned)
                                    Log.i(TAG, "PIN applied: messageId=$resolvedId pinned=$pinned")
                                    // Broadcast UI refresh so chat view picks up new pin state
                                    val refreshIntent = android.content.Intent("com.securelegion.MESSAGE_RECEIVED").apply {
                                        setPackage(context.packageName)
                                        putExtra("CONTACT_ID", contact.id)
                                    }
                                    context.sendBroadcast(refreshIntent)
                                } else {
                                    Log.w(TAG, "PIN target could not be resolved: $targetId (blob=$targetBlobId)")
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Failed to apply PIN", e)
                            }
                            return@withContext Result.failure(Exception("Pin control applied"))
                        }
                        else -> {
                            // Other known type misrouted here - decode body, store as TEXT
                            Log.w(TAG, "Unexpected appType 0x${String.format("%02X", decoded.appType)} in TEXT branch, storing body as TEXT")
                            actualContent = decoded.bodyUtf8
                            actualMessageType = Message.MESSAGE_TYPE_TEXT
                            actualAttachmentType = null
                            actualAttachmentData = null
                        }
                    }

                    // PHASE 1.2: Generate deterministic messageId using SORTED pubkeys
                    // This matches the sender's computation exactly, enabling dedup
                    val messageId = generateDeterministicMessageId(
                        plaintext = actualContent.ifEmpty { decoded.bodyUtf8 },
                        senderEd25519Base64 = senderPublicKeyBase64,
                        recipientEd25519Base64 = ourPublicKeyBase64,
                        messageNonce = messageNonce
                    )

                    // Check for duplicate
                    if (database.messageDao().messageExists(messageId)) {
                        Log.w(TAG, "Duplicate message ignored: $messageId")
                        return@withContext Result.failure(Exception("Duplicate message"))
                    }

                    Message(
                        contactId = contact.id,
                        messageId = messageId,
                        encryptedContent = keyManager.encryptMessageContent(actualContent),
                        messageType = actualMessageType,
                        attachmentType = actualAttachmentType,
                        attachmentData = actualAttachmentData,
                        isSentByMe = false,
                        timestamp = System.currentTimeMillis(),
                        status = Message.STATUS_DELIVERED,
                        signatureBase64 = "",
                        nonceBase64 = nonceBase64,
                        messageNonce = messageNonce, // CRITICAL: Stored once, reused on all retries
                        selfDestructAt = selfDestructAt,
                        requiresReadReceipt = requiresReadReceipt,
                        pingId = pingId,
                        encryptedPayload = encryptedData, // Store ciphertext for blob ID computation (reaction mapping)
                        replyToMessageId = parsedReplyToMessageId
                    )
                }
            }

            if (selfDestructAt != null) {
                Log.d(TAG, "Message has self-destruct enabled, expires at: $selfDestructAt")
            }

            // ATOMIC: Chain key update + message insert in one transaction (prevents CW4 crash window)
            // If process dies mid-transaction, SQLCipher rolls back BOTH writes on next open.
            val savedMessageId = database.withTransaction {
                val inserted = database.messageDao().insertMessage(message)
                database.commitDirectReceive(keyChain, newReceiveChainKey, newReceiveCounter,
                    skippedKeys, consumed, signed = inserted > 0 && proof != null, plaintext = decryptedData)
                inserted
            }

            // Broadcast to MainActivity to refresh chat list preview (explicit broadcast)
            val intent = android.content.Intent("com.securelegion.NEW_PING")
            intent.setPackage(context.packageName) // Make it explicit
            intent.putExtra("CONTACT_ID", contact.id)
            context.sendBroadcast(intent)
            Log.d(TAG, "Sent explicit NEW_PING broadcast to refresh MainActivity chat list")

            Log.i(TAG, "$messageType message received and saved: ${message.messageId}")

            // Note: Out-of-order messages are now handled by skipped message key algorithm
            // No buffering needed - late messages decrypt using stored keys

            Result.success(message.copy(id = savedMessageId))

        } catch (e: Exception) {
            Log.e(TAG, "Failed to receive message", e)
            Result.failure(e)
        }
    }

    /**
     * Handle incoming ACK with strict ordering enforcement
     *
     * CRITICAL: This enforces the ACK state machine to prevent permanent crypto desync:
     * NONE -> PING_ACKED -> PONG_ACKED -> MESSAGE_ACKED
     *
     * Out-of-order ACKs are silently dropped (logged as warnings).
     * Duplicate ACKs are detected and ignored (idempotency guard).
     *
     * @param messageId The message ID this ACK is for
     * @param ackType The type of ACK ("PING_ACK", "PONG_ACK", "MESSAGE_ACK")
     * @param contactId The contact ID (for logging and updates)
     * @return true if ACK was accepted and state advanced, false if rejected
     */
    suspend fun handleIncomingAck(
        messageId: String,
        ackType: String,
        contactId: Long
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "Processing ACK: msg=$messageId type=$ackType contact=$contactId")

            // Let state machine validate ordering
            if (!ackTracker.processAck(messageId, ackType)) {
                Log.w(TAG, "ACK rejected (invalid ordering or duplicate): $messageId/$ackType")
                return@withContext false
            }

            val currentState = ackTracker.getState(messageId)
            Log.d(TAG, "ACK accepted, state now: $currentState")

            // Update database based on new state
            try {
                val keyManager = KeyManager.getInstance(context)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

                // Look up the message to update
                val message = database.messageDao().getMessageByMessageId(messageId)
                if (message != null) {
                    // Use partial-update DAOs so concurrent retry-state writes (retryCount,
                    // nextRetryAtMs) are not clobbered by a full-row write here.
                    val applied = when (currentState) {
                        AckState.PING_ACKED -> {
                            database.messageDao().updatePingDeliveredStatus(message.id, true, message.status)
                            true
                        }
                        AckState.PONG_RECEIVED -> {
                            database.messageDao().updatePingDeliveredStatus(message.id, true, Message.STATUS_PONG_RECEIVED)
                            true
                        }
                        AckState.DELIVERED -> {
                            database.messageDao().updateMessageDeliveredStatus(message.id, true, Message.STATUS_DELIVERED)
                            true
                        }
                        else -> false // NONE state - no update needed
                    }

                    if (applied) {
                        Log.d(TAG, "Updated message status: $currentState for $messageId")

                        // Broadcast UI update for all delivery status changes
                        if (currentState == AckState.PING_ACKED || currentState == AckState.PONG_RECEIVED || currentState == AckState.DELIVERED) {
                            val intent = Intent("com.securelegion.MESSAGE_RECEIVED")
                            intent.setPackage(context.packageName)
                            intent.putExtra("CONTACT_ID", contactId)
                            context.sendBroadcast(intent)
                            val statusDesc = when(currentState) {
                                AckState.PING_ACKED -> "PING_ACK"
                                AckState.PONG_RECEIVED -> "PONG"
                                AckState.DELIVERED -> "MESSAGE_ACK"
                                else -> "UNKNOWN"
                            }
                            Log.d(TAG, "Broadcast MESSAGE_RECEIVED for $statusDesc (contact $contactId)")
                        }
                    }
                } else {
                    Log.w(TAG, "Could not find message for ACK: $messageId")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to update message state for ACK: $ackType on $messageId", e)
                // Don't return failure - ACK was processed by state machine, DB update is secondary
            }

            return@withContext true

        } catch (e: Exception) {
            Log.e(TAG, "Error handling ACK: $ackType for message: $messageId", e)
            return@withContext false
        }
    }

    /**
     * Get the current ACK state for a message (for testing/debugging)
     */
    fun getAckState(messageId: String): AckState {
        return ackTracker.getState(messageId)
    }

    /**
     * Clear ACK state for a message (called when message deleted)
     */
    fun clearAckState(messageId: String) {
        ackTracker.clear(messageId)
    }

    /**
     * Clear ACK state for all messages in a thread (called when thread deleted)
     */
    fun clearAckStateForThread(messageIds: List<String>) {
        ackTracker.clearByThread(messageIds)
    }

    /**
     * Handle incoming call signaling messages (CALL_OFFER, CALL_ANSWER, etc.)
     * This intercepts call-related messages before they go to the database
     *
     * @param encryptedData Base64 encrypted message data
     * @param senderPublicKey Sender's Ed25519 public key
     * @param senderOnionAddress Sender's .onion address
     * @param contactId Optional contact ID (if already looked up)
     * @return true if message was a call signaling message (handled), false otherwise
     */
    suspend fun handleCallSignaling(
        encryptedData: String,
        senderPublicKey: ByteArray,
        senderOnionAddress: String,
        contactId: Long? = null
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            Log.d(TAG, "handleCallSignaling: Checking if message is call signaling...")
            // Decrypt message to check if it's call signaling
            // Call signaling uses X25519 encryption keys (not Ed25519 signing keys)
            val encryptedBytes = Base64.decode(encryptedData, Base64.NO_WRAP)
            Log.d(TAG, "handleCallSignaling: Encrypted bytes size: ${encryptedBytes.size}")

            val ourPrivateKey = keyManager.getEncryptionKeyBytes()
            val decryptedData = RustBridge.decryptMessage(encryptedBytes, senderPublicKey, ourPrivateKey)

            if (decryptedData == null) {
                Log.w(TAG, "handleCallSignaling: Decryption FAILED - not call signaling")
                return@withContext false
            }

            Log.d(TAG, "handleCallSignaling: Decryption successful, data: ${decryptedData.take(100)}...")

            // Try to parse as call signaling message
            val callMessage = CallSignaling.parseCallMessage(decryptedData)

            if (callMessage == null) {
                Log.w(TAG, "handleCallSignaling: Parse FAILED - not call signaling JSON")
                return@withContext false
            }

            Log.i(TAG, "handleCallSignaling: Received call signaling message: ${callMessage.javaClass.simpleName}")

            // Get database instance to lookup contact
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Find contact (use provided contactId if available, otherwise lookup by onion address)
            val contact = if (contactId != null) {
                database.contactDao().getContactById(contactId)
            } else {
                database.contactDao().getContactByOnionAddress(senderOnionAddress)
            } ?: run {
                Log.e(TAG, "Unknown sender for call: $senderOnionAddress")
                return@withContext true // Still handled (don't store in DB)
            }

            // Handle based on message type
            when (callMessage) {
                is CallSignaling.CallSignalingMessage.CallOffer -> {
                    Log.i(TAG, "Incoming call from ${contact.displayName} (voiceOnion: ${callMessage.voiceOnion})")

                    // CRITICAL: Update contact's voiceOnion if we don't have it
                    if (contact.voiceOnion.isNullOrEmpty() && callMessage.voiceOnion.isNotEmpty()) {
                        Log.i(TAG, "Updating contact ${contact.displayName} voiceOnion: ${callMessage.voiceOnion}")
                        val updatedContact = contact.copy(voiceOnion = callMessage.voiceOnion)
                        database.contactDao().updateContact(updatedContact)
                    }

                    // Check if incoming calls are allowed when app is closed
                    val prefs = context.getSharedPreferences("security", android.content.Context.MODE_PRIVATE)
                    val allowIncomingCallsWhenClosed = prefs.getBoolean(
                        com.securelegion.SecurityModeActivity.PREF_ALLOW_INCOMING_CALLS_WHEN_CLOSED,
                        true // default: allow calls
                    )

                    if (!allowIncomingCallsWhenClosed) {
                        // Setting disabled - save as missed call and send rejection
                        Log.i(TAG, "Incoming calls when app closed is disabled - saving as missed call")

                        // Save missed call to database
                        val callHistory = com.securelegion.database.entities.CallHistory(
                            contactId = contact.id,
                            contactName = contact.displayName,
                            callId = callMessage.callId,
                            timestamp = System.currentTimeMillis(),
                            type = com.securelegion.database.entities.CallType.MISSED,
                            duration = 0,
                            missedReason = "Incoming calls disabled when app closed"
                        )
                        database.callHistoryDao().insert(callHistory)
                        Log.i(TAG, "Saved missed call to database: ${contact.displayName}")

                        // Send CALL_REJECT to caller
                        val keyManager = KeyManager.getInstance(context)
                        val ourX25519PublicKey = keyManager.getEncryptionPublicKey()
                        CallSignaling.sendCallReject(
                            contact.x25519PublicKeyBytes,
                            callMessage.voiceOnion,
                            callMessage.callId,
                            "Call privacy settings: incoming calls disabled",
                            ourX25519PublicKey
                        )
                        Log.i(TAG, "Sent CALL_REJECT due to privacy settings")

                        return@withContext true // Message handled
                    }

                    // Get call manager
                    val callManager = VoiceCallManager.getInstance(context)

                    // Register incoming call (returns true if new, false if duplicate)
                    // Use voiceOnion from CALL_OFFER (this is where CALL_ANSWER will be sent)
                    val isNewCall = callManager.handleIncomingCallOffer(
                        callId = callMessage.callId,
                        contactOnion = callMessage.voiceOnion,
                        contactEd25519PublicKey = contact.ed25519PublicKeyBytes,
                        contactName = contact.displayName,
                        ephemeralPublicKey = callMessage.ephemeralPublicKey
                    )

                    // Only launch IncomingCallActivity for NEW calls (not duplicates)
                    if (isNewCall) {
                        Log.i(TAG, "New incoming call - launching IncomingCallActivity")
                        val intent = Intent(context, IncomingCallActivity::class.java)
                        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        intent.putExtra(IncomingCallActivity.EXTRA_CALL_ID, callMessage.callId)
                        intent.putExtra(IncomingCallActivity.EXTRA_CONTACT_ID, contact.id)
                        intent.putExtra(IncomingCallActivity.EXTRA_CONTACT_NAME, contact.displayName)
                        // Use voiceOnion from CALL_OFFER for sending CALL_ANSWER back
                        intent.putExtra(IncomingCallActivity.EXTRA_CONTACT_ONION, callMessage.voiceOnion)
                        intent.putExtra(IncomingCallActivity.EXTRA_CONTACT_ED25519_PUBLIC_KEY, contact.ed25519PublicKeyBytes)
                        intent.putExtra(IncomingCallActivity.EXTRA_CONTACT_X25519_PUBLIC_KEY, contact.x25519PublicKeyBytes)
                        intent.putExtra(IncomingCallActivity.EXTRA_EPHEMERAL_PUBLIC_KEY, callMessage.ephemeralPublicKey)
                        context.startActivity(intent)
                    } else {
                        Log.d(TAG, "Duplicate CALL_OFFER - not launching IncomingCallActivity again")
                    }
                }

                is CallSignaling.CallSignalingMessage.CallAnswer -> {
                    Log.i(TAG, "Call answered by ${contact.displayName} (voiceOnion: ${callMessage.voiceOnion})")

                    // CRITICAL: Update contact's voiceOnion if we don't have it
                    if (contact.voiceOnion.isNullOrEmpty() && callMessage.voiceOnion.isNotEmpty()) {
                        Log.i(TAG, "Updating contact ${contact.displayName} voiceOnion: ${callMessage.voiceOnion}")
                        val updatedContact = contact.copy(voiceOnion = callMessage.voiceOnion)
                        database.contactDao().updateContact(updatedContact)
                    }

                    val callManager = VoiceCallManager.getInstance(context)
                    callManager.handleCallAnswer(callMessage.callId, callMessage.ephemeralPublicKey)
                }

                is CallSignaling.CallSignalingMessage.CallReject -> {
                    Log.i(TAG, "Call rejected by ${contact.displayName}: ${callMessage.reason}")
                    val callManager = VoiceCallManager.getInstance(context)
                    callManager.handleCallReject(callMessage.callId, callMessage.reason)
                }

                is CallSignaling.CallSignalingMessage.CallEnd -> {
                    Log.i(TAG, "Call ended by ${contact.displayName}: ${callMessage.reason}")
                    val callManager = VoiceCallManager.getInstance(context)
                    callManager.endCall(callMessage.reason)
                }

                is CallSignaling.CallSignalingMessage.CallBusy -> {
                    Log.i(TAG, "Contact ${contact.displayName} is busy")
                    val callManager = VoiceCallManager.getInstance(context)
                    callManager.handleCallBusy(callMessage.callId)
                }
            }

            true // Message was handled, don't store in database

        } catch (e: Exception) {
            Log.e(TAG, "Error handling call signaling", e)
            false // Not a call signaling message (or error occurred)
        }
    }

    /**
     * Load all messages for a contact
     */
    suspend fun getMessagesForContact(contactId: Long): List<Message> = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val messages = database.messageDao().getMessagesForContact(contactId)
            Log.d(TAG, "Loaded ${messages.size} messages for contact $contactId")
            messages.forEach { msg ->
                Log.d(TAG, "- [${msg.messageType}] [${msg.encryptedContent.length}B] (id=${msg.id}, status=${msg.status})")
            }
            messages
        } catch (e: Exception) {
            Log.e(TAG, "Failed to load messages", e)
            emptyList()
        }
    }

    /**
     * Send encrypted message via Tor hidden service using Ping-Pong protocol
     */
    private suspend fun sendViaTor(onionAddress: String, encryptedData: String, messageId: String) {
        withContext(Dispatchers.IO) {
            try {
                Log.d(TAG, "Sending to Tor hidden service")
                Log.d(TAG, "Message ID: $messageId")
                Log.d(TAG, "Encrypted data length: ${encryptedData.length}")

                // Get database to retrieve recipient's keys
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

                // Find contact by onion address
                val contact = database.contactDao().getContactByOnionAddress(onionAddress)
                    ?: throw Exception("Contact not found for onion address: $onionAddress")

                // Get recipient's public keys
                val recipientEd25519PubKey = Base64.decode(contact.publicKeyBase64, Base64.NO_WRAP)
                val recipientX25519PubKey = Base64.decode(contact.x25519PublicKeyBase64, Base64.NO_WRAP)

                // Convert encrypted data to bytes
                val encryptedBytes = Base64.decode(encryptedData, Base64.NO_WRAP)

                // Send via Tor using Ping-Pong wake protocol
                val success = RustBridge.sendDirectMessage(
                    recipientEd25519PublicKey = recipientEd25519PubKey,
                    recipientX25519PublicKey = recipientX25519PubKey,
                    recipientOnion = onionAddress,
                    encryptedMessage = encryptedBytes
                )

                if (!success) {
                    throw Exception("Message delivery failed - recipient may be offline or declined")
                }

                Log.i(TAG, "Message sent successfully via Tor: $messageId")

            } catch (e: Exception) {
                Log.e(TAG, "Failed to send via Tor", e)
                throw e
            }
        }
    }

    /**
     * Generate deterministic message ID from content and sender
     * This ensures the same message from the same sender is detected as duplicate
     * NOTE: We don't use nonce because retries create new nonces but have same content
     */
    private fun generateMessageId(content: String, senderAddress: String): String {
        val data = "$content$senderAddress".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(data)
        return Base64.encodeToString(hash, Base64.NO_WRAP).take(32)
    }

    private fun safeAttachmentFileName(messageId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(messageId.toByteArray(Charsets.UTF_8))
        return hash.joinToString("") { "%02x".format(it) }
    }

    private fun retryRearmMsFor(message: Message): Long {
        return if (isFastModeEligible(message.messageType)) FAST_RETRY_REARM_MS else NORMAL_RETRY_REARM_MS
    }

    /**
     * Send Ping for a pending message (Phase 3: Async Ping sending)
     * Called by retry worker to attempt sending Pings for queued messages
     */
    suspend fun sendPingForMessage(message: Message): Result<String> = withContext(Dispatchers.IO) {
        if (message.isDeviceSyncImported) return@withContext Result.failure(
            IllegalStateException("Imported history has no contact-delivery ownership"))
        if (!pingSendInFlight.add(message.id)) {
            Log.d(TAG, "Skipping duplicate in-flight PING send for ${message.messageId}")
            return@withContext Result.failure(Exception("PING already in flight for ${message.messageId}"))
        }
        try {
            if (TorService.isTransportQuarantined()) {
                val remainingMs = TorService.getTransportQuarantineRemainingMs()
                Log.w(TAG, "Transport quarantine active - deferring PING send for ${message.messageId} (${remainingMs}ms remaining)")
                return@withContext Result.failure(Exception("Transport reset in progress - retry in ${remainingMs}ms"))
            }
            if (message.pingId == null) {
                return@withContext Result.failure(Exception("Message has no Ping ID"))
            }

            Log.d(TAG, "Sending Ping for message ${message.messageId} (Ping ID: ${message.pingId})")

            // Wait for transport gate - fail if gate doesn't open (retry worker handles recovery)
            Log.d(TAG, "Waiting for transport gate before sending Ping...")
            val gateOpen = TorService.getTransportGate()?.awaitOpen(com.securelegion.network.TransportGate.TIMEOUT_SEND_MS) ?: true
            if (!gateOpen) {
                Log.w(TAG, "Transport gate timed out for Ping send - deferring to retry worker")
                return@withContext Result.failure(Exception("Transport gate timeout"))
            }
            Log.d(TAG, "Transport gate open - proceeding with Ping send")

            // Check if Tor is warmed up (must wait 20s after restart/network change)
            val warmupRemainingMs = TorService.getTorWarmupRemainingMs()
            if (warmupRemainingMs == null) {
                Log.w(TAG, "TorService not running - cannot send Ping")
                return@withContext Result.failure(Exception("TorService not running"))
            }
            if (warmupRemainingMs > 0) {
                Log.w(TAG, "Tor still warming up (${warmupRemainingMs}ms remaining) - deferring send")
                return@withContext Result.failure(Exception("Tor warming up - retry in ${warmupRemainingMs}ms"))
            }
            Log.d(TAG, "Tor warm-up complete - OK to send")

            // Get database and contact
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val contact = database.contactDao().getContactById(message.contactId)
                ?: return@withContext Result.failure(Exception("Contact not found"))

            // Get recipient keys
            val recipientEd25519PubKey = Base64.decode(contact.publicKeyBase64, Base64.NO_WRAP)
            val recipientX25519PubKey = Base64.decode(contact.x25519PublicKeyBase64, Base64.NO_WRAP)

            // Get encrypted message payload (on-demand loading for CursorWindow safety -
            // bulk queries exclude encryptedPayload via NULL AS, so load it here if needed)
            val encryptedPayloadStr = message.encryptedPayload
                ?: database.messageDao().getEncryptedPayload(message.id)
            if (encryptedPayloadStr == null) {
                return@withContext Result.failure(Exception("Message has no encrypted payload"))
            }
            val encryptedBytes = Base64.decode(encryptedPayloadStr, Base64.NO_WRAP)
            Log.d(TAG, "Encrypted message size: ${encryptedBytes.size} bytes (Base64 encoded size: ${encryptedPayloadStr.length})")

            // Convert message type to wire protocol type byte
            val messageTypeByte: Byte = when (message.messageType) {
                Message.MESSAGE_TYPE_VOICE -> 0x04.toByte() // VOICE
                Message.MESSAGE_TYPE_IMAGE -> 0x09.toByte() // IMAGE
                Message.MESSAGE_TYPE_PAYMENT_REQUEST -> 0x0A.toByte() // PAYMENT_REQUEST
                Message.MESSAGE_TYPE_PAYMENT_SENT -> 0x0B.toByte() // PAYMENT_SENT
                Message.MESSAGE_TYPE_PAYMENT_ACCEPTED -> 0x0C.toByte() // PAYMENT_ACCEPTED
                Message.MESSAGE_TYPE_STICKER -> 0x0E.toByte() // STICKER
                Message.MESSAGE_TYPE_PROFILE_UPDATE -> 0x0F.toByte() // PROFILE_UPDATE
                Message.MESSAGE_TYPE_REACTION -> 0x10.toByte() // REACTION (own wire type, silent delivery)
                else -> 0x03.toByte() // TEXT (default)
            }
            Log.d(TAG, "Message type: ${message.messageType} -> wire byte: 0x${messageTypeByte.toString(16).padStart(2, '0')}")

            // Send Ping via Rust bridge (with message for instant mode)
            val onionAddress = contact.messagingOnion ?: ""
            Log.d(TAG, "Resolved messaging .onion for ${contact.displayName}")

            if (onionAddress.isBlank()) {
                return@withContext Result.failure(Exception("Contact has no messaging .onion address"))
            }

            // SELF-SEND GUARD: Prevent sending messages to our own .onion address
            val ourMessagingOnion = keyManager.getMessagingOnion()
            if (ourMessagingOnion != null && onionAddress.isNotEmpty() && onionAddress == ourMessagingOnion) {
                Log.e(TAG, "SELF_SEND_BLOCKED: contact ${contact.displayName} has OUR .onion address ($onionAddress)")
                return@withContext Result.failure(Exception("Cannot send message to own .onion address"))
            }

            // Suppress burst retries to the same peer while Tor circuits/HS routing is unstable.
            val retryableCooldownMs = getRetryableCooldownMs(onionAddress)
            if (retryableCooldownMs > 0L) {
                Log.w(TAG, "Peer retry cooldown active for $onionAddress (${retryableCooldownMs}ms remaining)")
                return@withContext Result.failure(
                    Exception("RETRYABLE: peer cooldown active for $onionAddress; retry in ${retryableCooldownMs}ms")
                )
            }

            // Preflight SOCKS connect only after repeated failures (streak >= 3).
            // Avoids 3.5s latency hit on normal retries; only fires when peer is persistently unreachable.
            val peerStreak = retryablePeerState[peerKey(onionAddress)]?.let { synchronized(it) { it.streak } } ?: 0
            if (peerStreak >= 3) {
                try {
                    val preflightRaw = RustBridge.torPreflightConnect(onionAddress, PING_HANDSHAKE_PORT, PRECHECK_TIMEOUT_MS)
                    val preflight = JSONObject(preflightRaw)
                    val ok = preflight.optBoolean("ok", false)
                    val latencyMs = preflight.optLong("latencyMs", -1L)
                    if (ok) {
                        Log.d(TAG, "Preflight OK for $onionAddress:$PING_HANDSHAKE_PORT (${latencyMs}ms)")
                    } else {
                        val preflightError = preflight.optString("error", "unknown preflight error")
                        val preflightBootstrap = preflight.optInt("bootstrap", -1)
                        val preflightCircuits = preflight.optInt("circuits", -1)
                        val delayMs = registerRetryableFailure(
                            onionAddress,
                            isHostUnreachable = preflightError.contains("Host unreachable", ignoreCase = true)
                        )
                        Log.w(
                            TAG,
                            "Preflight failed for $onionAddress:$PING_HANDSHAKE_PORT (bootstrap=$preflightBootstrap, circuits=$preflightCircuits, err=$preflightError). retry in ${delayMs}ms"
                        )
                        return@withContext Result.failure(
                            Exception("RETRYABLE: preflight failed ($preflightError); retry in ${delayMs}ms")
                        )
                    }
                } catch (preflightEx: Exception) {
                    Log.w(TAG, "Preflight check failed to parse/execute for $onionAddress: ${preflightEx.message}")
                }
            }

            // Validate timestamp — pingId is already guaranteed non-null by the guard at line 3102
            if (message.pingTimestamp == null) {
                return@withContext Result.failure(Exception("Message missing pingTimestamp - should be set at creation"))
            }

            Log.i(TAG, "Sending Ping with ID: ${message.pingId.take(8)}... (timestamp: ${message.pingTimestamp}, retries use SAME ID)")

            // Send Ping with provided pingId and timestamp (first send and ALL retries use same values)
            val pingResponse = try {
                RustBridge.sendPing(
                    recipientEd25519PubKey,
                    recipientX25519PubKey,
                    onionAddress,
                    encryptedBytes,
                    messageTypeByte,
                    message.pingId!!, // Generated once when message created
                    message.pingTimestamp!! // Generated once when message created
                )
            } catch (e: Exception) {
                val errorMsg = e.message ?: "Unknown error"
                val isHostUnreachable = errorMsg.contains("status 4", ignoreCase = true) ||
                    errorMsg.contains("Host unreachable", ignoreCase = true)

                // Check if this is a retryable SOCKS failure (Tor-native behavior)
                val isRetryable = when {
                    // SOCKS status=1 (general server failure) - temporary routing issue
                    errorMsg.contains("status 1", ignoreCase = true) -> true
                    errorMsg.contains("general SOCKS server failure", ignoreCase = true) -> true

                    // Circuit-related failures - circuits still establishing
                    errorMsg.contains("circuit", ignoreCase = true) -> true
                    errorMsg.contains("MEASUREMENT_EXPIRED", ignoreCase = true) -> true

                    // Network unreachable - temporary network issue
                    errorMsg.contains("Network unreachable", ignoreCase = true) -> true
                    errorMsg.contains("Host unreachable", ignoreCase = true) -> true

                    // Connection refused - HS might be offline/restarting
                    errorMsg.contains("Connection refused", ignoreCase = true) -> true

                    // SOCKS status=6 (TTL expired) - temporary routing/hop-limit issue
                    errorMsg.contains("status 6", ignoreCase = true) ||
                    errorMsg.contains("TTL expired", ignoreCase = true) -> true

                    else -> false
                }

                // Report status 6 / TTL expired to TorService (feeds SOCKS failure counter -> NEWNYM)
                // Only status 6, not every retryable error - avoids noise from transient circuit/network issues
                // Throttled to 1 report per 2s to prevent burst retries from spamming the counter
                val isTtlExpired = errorMsg.contains("status 6", ignoreCase = true) ||
                                   errorMsg.contains("TTL expired", ignoreCase = true)
                if (isTtlExpired) {
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastTtlReportMs > TTL_REPORT_COOLDOWN_MS) {
                        lastTtlReportMs = now
                        TorService.reportSocksFailure(context)
                    }
                }

                if (isHostUnreachable && shouldRunStatus4Diagnostics(onionAddress)) {
                    try {
                        val diagRaw = RustBridge.torPreflightConnect(onionAddress, PING_HANDSHAKE_PORT, PRECHECK_TIMEOUT_MS)
                        val diag = JSONObject(diagRaw)
                        val diagOk = diag.optBoolean("ok", false)
                        val diagErr = diag.optString("error", "")
                        val diagBootstrap = diag.optInt("bootstrap", -1)
                        val diagCircuits = diag.optInt("circuits", -1)
                        val diagLatency = diag.optLong("latencyMs", -1L)
                        Log.w(
                            TAG,
                            "Status4 diagnostics: peer=$onionAddress:$PING_HANDSHAKE_PORT ok=$diagOk bootstrap=$diagBootstrap circuits=$diagCircuits latencyMs=$diagLatency err=$diagErr"
                        )
                    } catch (diagEx: Exception) {
                        Log.w(TAG, "Status4 diagnostics failed for $onionAddress: ${diagEx.message}")
                    }
                }

                if (isRetryable) {
                    val delayMs = registerRetryableFailure(onionAddress, isHostUnreachable)
                    Log.w(TAG, "Soft failure (retryable): $errorMsg (next retry >= ${delayMs}ms)")
                    return@withContext Result.failure(Exception("RETRYABLE: $errorMsg; retry in ${delayMs}ms"))
                } else {
                    Log.e(TAG, "Hard failure (not retryable): $errorMsg", e)
                    return@withContext Result.failure(e)
                }
            }

            // Parse JSON response: {"pingId":"...","wireBytes":"...","instantMode":true/false}
            val pingId: String
            val wireBytes: String
            val instantMode: Boolean
            try {
                val json = org.json.JSONObject(pingResponse)
                pingId = json.getString("pingId")
                wireBytes = json.getString("wireBytes")
                instantMode = json.optBoolean("instantMode", false)
                Log.i(TAG, "Ping sent successfully (ID: ${pingId.take(8)}..., instantMode=$instantMode)")
            } catch (e: Exception) {
                Log.e(TAG, "Failed to parse sendPing response JSON", e)
                return@withContext Result.failure(e)
            }

            // INSTANT MODE: MESSAGE already sent on PING connection — mark STATUS_SENT
            // immediately so retryAllPendingMessages() won't discover a stale PONG via
            // pollForPong() and send a duplicate MESSAGE blob (different ID format → dedup miss).
            if (instantMode) {
                withContext(kotlinx.coroutines.NonCancellable) {
                    database.messageDao().updatePingDeliveredStatus(
                        message.id, true, Message.STATUS_SENT
                    )
                    broadcastMessageStatusChanged(message.contactId)
                }
                Log.i(TAG, "INSTANT_MODE: ${message.messageId} → STATUS_SENT (MESSAGE already delivered on PING connection)")
            }

            // Store wire bytes for resendPingWithWireBytes (backup retry method)
            // Skip if instant mode — message already sent, wire bytes only needed for delayed retry
            if (!instantMode && message.pingWireBytes == null) {
                withContext(kotlinx.coroutines.NonCancellable) {
                    // CRITICAL: Use partial update to avoid overwriting delivery status
                    // (fixes race where MESSAGE_ACK sets delivered=true between read and write)
                    database.messageDao().updatePingWireBytes(message.id, wireBytes)
                    Log.d(TAG, "Stored wire bytes for backup retry")

                    // VERIFY the update persisted (fix for race condition)
                    val verifyMessage = database.messageDao().getMessageByPingId(message.pingId ?: "")
                    if (verifyMessage?.pingWireBytes != null) {
                        Log.d(TAG, "VERIFIED wire bytes persisted to database for pingId=${message.pingId?.take(8)}")
                    } else {
                        Log.w(TAG, "WARNING: Wire bytes NOT persisted to database! Fallback to SharedPreferences may occur")
                    }
                }
            }

            if (!instantMode) {
                withContext(kotlinx.coroutines.NonCancellable) {
                    markPingTransportSent(database, message.id, message.contactId)
                }
            }

            // Outgoing ping tracking handled by ping_inbox DB on receiver side
            // Pong lookup uses ping_inbox.contactId - no SharedPrefs needed
            Log.i(TAG, "Outgoing Ping sent: contact_id=${contact.id}, ping_id=$pingId")

            val nowMs = System.currentTimeMillis()
            val rearmMs = retryRearmMsFor(message)
            database.messageDao().stampRetryCooldown(message.id, nowMs, nowMs + rearmMs)
            Log.d(TAG, "Stamped retry cooldown for ${message.messageId} (${rearmMs}ms)")

            Log.i(TAG, "Ping sent successfully: $pingId (instantMode=$instantMode)")
            clearRetryableFailureState(onionAddress)
            Result.success(pingId)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send Ping", e)
            // Note: Peer connection failures (SOCKS error 5) are normal when peer is offline
            // Don't report as Tor failure - only restart Tor when Tor daemon itself is broken
            Result.failure(e)
        } finally {
            pingSendInFlight.remove(message.id)
        }
    }

    /**
     * LEGACY ENTRYPOINT (kept for compatibility):
     * Protocol v2: thin wrapper around retryAllPendingMessages().
     * All call sites (fast retry, TAP retry, network restore, etc.) still work.
     */
    suspend fun pollForPongsAndSendMessages(): Result<Int> {
        return retryAllPendingMessages()
    }

    /**
     * Retry a specific message immediately (user-triggered via "Resend" button)
     * Bypasses WorkManager delay and runs on current coroutine scope
     *
     * @param messageId The database ID of the message to retry
     */
    suspend fun retryMessageNow(messageId: Long): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val message = database.messageDao().getMessageById(messageId)

            if (message == null) {
                Log.e(TAG, "Message $messageId not found for retry")
                return@withContext Result.failure(Exception("Message not found"))
            }

            if (!message.isSentByMe || message.isDeviceSyncImported) {
                Log.e(TAG, "Cannot retry incoming message $messageId")
                return@withContext Result.failure(Exception("Cannot retry incoming message"))
            }

            Log.i(TAG, "User-triggered immediate retry for message ${message.messageId} (id=$messageId)")

            if (message.messageId.startsWith("dev_")) {
                val sql = database.openHelper.writableDatabase
                val exists = sql.query(androidx.sqlite.db.SimpleSQLiteQuery(
                    "SELECT 1 FROM device_transport_jobs WHERE logical_id=? LIMIT 1",
                    arrayOf(message.messageId))).use { it.moveToFirst() }
                if (!exists) return@withContext Result.failure(IllegalStateException("No pending device delivery"))
                sql.execSQL("UPDATE device_transport_jobs SET next_try_at_ms=0 WHERE logical_id=?", arrayOf(message.messageId))
                return@withContext Result.success(Unit)
            }
            // Reset status to PING_SENT to allow retry
            database.messageDao().updateMessageStatus(messageId, com.securelegion.database.entities.Message.STATUS_PING_SENT)

            // Check if we have a PONG already (phase 2: need to send message blob)
            val hasPong = try {
                message.pingId?.let { pingId ->
                    com.securelegion.crypto.RustBridge.pollForPong(pingId)
                } ?: false
            } catch (e: Exception) {
                Log.w(TAG, "Error checking for pong: ${e.message}")
                false
            }

            if (hasPong) {
                // Phase 2: Pong already received, just retry sending message blob
                Log.d(TAG, "Pong already received for ${message.messageId}, retrying message blob send")
                pollForPongsAndSendMessages()
            } else {
                // Phase 1: Need to retry PING
                // ALWAYS use sendPingForMessage (never resendPingWithWireBytes)
                // because resendPingWithWireBytes doesn't re-register the signer
                // in OUTGOING_PING_SIGNERS, causing PONG_SIG_REJECT on the response
                Log.d(TAG, "No pong yet for ${message.messageId}, retrying PING via sendPingForMessage")
                val retryResult = sendPingForMessage(message)
                if (retryResult.isSuccess) {
                    Log.i(TAG, "Ping re-sent successfully for ${message.messageId}")
                } else {
                    Log.e(TAG, "Failed to re-send Ping for ${message.messageId}")
                    database.messageDao().updateMessageStatus(messageId, com.securelegion.database.entities.Message.STATUS_FAILED)
                    return@withContext Result.failure(Exception("Failed to resend PING"))
                }
            }

            Result.success(Unit)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to retry message $messageId", e)
            Result.failure(e)
        }
    }

    /**
     * Process buffered out-of-order messages after successfully decrypting a message
     * This recursively processes buffered messages that are now in sequence
     *
     * @param contactId The contact whose messages to process
     * @param database Database instance
     */
    private suspend fun processBufferedMessages(contactId: Long, database: SecureLegionDatabase) {
        val contactBuffer = messageBuffer[contactId] ?: return

        // Get current expected sequence number
        val keyChain = KeyChainManager.getKeyChain(context, contactId) ?: return
        val expectedSeq = keyChain.receiveCounter

        // Check if we have the next sequential message buffered
        val buffered = contactBuffer.remove(expectedSeq) ?: return

        Log.d(TAG, "Processing buffered message seq=$expectedSeq (buffer size: ${contactBuffer.size})")

        // Recursively process this buffered message
        try {
            val result = receiveMessage(
                encryptedData = buffered.encryptedData,
                senderPublicKey = buffered.senderPublicKey,
                senderOnionAddress = buffered.senderOnionAddress,
                messageType = buffered.messageType,
                voiceDuration = buffered.voiceDuration,
                selfDestructAt = buffered.selfDestructAt,
                requiresReadReceipt = buffered.requiresReadReceipt,
                pingId = buffered.pingId
            )

            if (result.isSuccess) {
                Log.d(TAG, "Buffered message seq=$expectedSeq processed successfully")
                // processBufferedMessages will be called recursively from receiveMessage
            } else {
                Log.w(TAG, "Failed to process buffered message seq=$expectedSeq: ${result.exceptionOrNull()?.message}")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error processing buffered message seq=$expectedSeq", e)
        }

        // Clean up empty buffers
        if (contactBuffer.isEmpty()) {
            messageBuffer.remove(contactId)
        }
    }

    /**
     * Protocol v2: Global retry - discover PONG arrivals and send ready blobs.
     * Direct replacement for pollForPongsAndSendMessages() at all global call sites.
     *
     * Phase 1: Check STATUS_PING_SENT messages for PONG arrival (Rust poll)
     *          -> transition matches to STATUS_PONG_RECEIVED
     * Phase 2: Send blobs for all STATUS_PONG_RECEIVED messages (per-contact)
     *
     * Called from: handleIncomingPong(), network reset, network restore, airplane mode restore
     */
    suspend fun retryAllPendingMessages(
        aggressive: Boolean = false,
        reason: String = "retry-cycle"
    ): Result<Int> = withContext(Dispatchers.IO) {
        try {
            if (TorService.isTransportQuarantined()) {
                val remainingMs = TorService.getTransportQuarantineRemainingMs()
                Log.w(TAG, "retryAllPendingMessages: transport quarantine active (${remainingMs}ms remaining) - skipping flush")
                return@withContext Result.success(0)
            }
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)
            val now = System.currentTimeMillis()

            val falseDeliveredCutoff = now - 5_000L
            val unstuckFalseDelivered = database.messageDao().unstickFalseDeliveredMessages(falseDeliveredCutoff)
            if (unstuckFalseDelivered > 0) {
                Log.w(TAG, "retryAllPendingMessages: recovered $unstuckFalseDelivered false-delivered message(s) back to retryable state")
            }

            val forceFresh = forceFreshFastAckRetryOnNextCycle.getAndSet(false)
            val phaseZeroAggressive = aggressive || forceFresh
            val fastSent = drainStoredPayloadFastQueue(
                database = database,
                now = now,
                aggressive = phaseZeroAggressive,
                reason = reason
            )

            // Phase 1: Discover PONGs for STATUS_PING_SENT messages
            val awaiting = database.messageDao()
                .getMessagesAwaitingPong()
                .sortedByDescending { isFastModeEligible(it.messageType) }
            val contactsWithReady = mutableSetOf<Long>()
            var discovered = 0
            var resentPings = 0

            for (msg in awaiting) {
                if (blobSendInFlight.contains(msg.id)) continue
                val pingId = msg.pingId ?: continue
                if (RustBridge.pollForPong(pingId)) {
                    // Guard: re-check status — instant mode may have already set STATUS_SENT
                    val fresh = database.messageDao().getMessageById(msg.id)
                    if (fresh == null || fresh.status == Message.STATUS_SENT || fresh.messageDelivered) {
                        Log.d(TAG, "retryAll: ${msg.messageId} already sent/delivered (status=${fresh?.status}) — skipping PONG promotion")
                        continue
                    }
                    database.messageDao().updatePingDeliveredStatus(
                        msg.id, true, Message.STATUS_PONG_RECEIVED
                    )
                    contactsWithReady.add(msg.contactId)
                    discovered++
                    Log.i(TAG, "retryAll: PONG discovered for ${msg.messageId}")
                } else if (msg.nextRetryAtMs == null || msg.nextRetryAtMs <= now) {
                    val retryResult = sendPingForMessage(msg)
                    if (retryResult.isSuccess) {
                        resentPings++
                        Log.i(TAG, "retryAll: re-sent PING for ${msg.messageId}")
                    } else {
                        Log.d(TAG, "retryAll: PING resend skipped/failed for ${msg.messageId}: ${retryResult.exceptionOrNull()?.message}")
                    }
                }
            }

            // Phase 1b: Legacy/full-handshake fallback for rows that cannot be
            // resent directly from stored ciphertext.
            val pendingPingCandidates = database.messageDao().getMessagesNeedingRetry(
                currentTimeMs = now,
                giveupAfterDays = 2
            ).filter {
                !it.messageDelivered &&
                    (it.status == Message.STATUS_PENDING || it.status == Message.STATUS_FAILED) &&
                    (it.nextRetryAtMs == null || it.nextRetryAtMs <= now)
            }.take(10)

            for (msg in pendingPingCandidates) {
                if (blobSendInFlight.contains(msg.id)) continue
                val fresh = database.messageDao().getMessageById(msg.id) ?: continue
                if (fresh.messageDelivered || fresh.status == Message.STATUS_SENT || fresh.status == Message.STATUS_DELIVERED) {
                    continue
                }
                val retryResult = sendPingForMessage(fresh)
                if (retryResult.isSuccess) {
                    resentPings++
                    Log.i(TAG, "retryAll: sent fallback PING for ${fresh.messageId}")
                } else {
                    Log.d(TAG, "retryAll: fallback PING skipped/failed for ${fresh.messageId}: ${retryResult.exceptionOrNull()?.message}")
                }
            }

            // Phase 2: Include any existing PONG_RECEIVED backlog (from event-driven path)
            contactsWithReady.addAll(database.messageDao().getContactsWithPongReceived())

            // Phase 3: Send blobs per contact
            var totalSent = 0
            for (contactId in contactsWithReady) {
                val result = sendPendingMessagesForContact(contactId)
                if (result.isSuccess) {
                    totalSent += result.getOrNull() ?: 0
                }
            }

            if (fastSent > 0 || discovered > 0 || resentPings > 0 || totalSent > 0) {
                Log.i(TAG, "retryAll: fastSent=$fastSent, discovered=$discovered PONGs, reSentPings=$resentPings, sent=$totalSent blobs")
            }
            Result.success(fastSent + totalSent)

        } catch (e: Exception) {
            Log.e(TAG, "retryAllPendingMessages failed", e)
            Result.failure(e)
        }
    }

    /**
     * Protocol v2: Send pending MESSAGE blobs for a contact after PONG received.
     * Replaces pollForPongsAndSendMessages() - scoped to one contact, no PONG_ACK step.
     *
     * Called from:
     * - TorService PONG handler (event-driven: PONG just arrived, status=PONG_RECEIVED)
     * - MessageRetryWorker (recovery: picks up PONG_RECEIVED messages after restart)
     *
     * @return Result with count of messages successfully sent
     */
    suspend fun sendPendingMessagesForContact(contactId: Long): Result<Int> = withContext(Dispatchers.IO) {
        val contactSendMutex = contactBlobSendMutexes.computeIfAbsent(contactId) { Mutex() }
        contactSendMutex.withLock {
        try {
            if (TorService.isTransportQuarantined()) {
                val remainingMs = TorService.getTransportQuarantineRemainingMs()
                Log.w(TAG, "sendPendingMessagesForContact($contactId): transport quarantine active (${remainingMs}ms remaining)")
                return@withLock Result.success(0)
            }
            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get all STATUS_PONG_RECEIVED messages for this contact (blob not yet sent)
            val pendingMessages = database.messageDao().getMessagesPendingBlobSend(contactId)

            if (pendingMessages.isEmpty()) {
                return@withLock Result.success(0)
            }

            Log.d(TAG, "sendPendingMessagesForContact($contactId): ${pendingMessages.size} messages ready")

            var sentCount = 0

            for (message in pendingMessages) {
                if (!blobSendInFlight.add(message.id)) {
                    Log.d(TAG, "${message.messageId}: blob send already in flight — skipping duplicate dispatch")
                    continue
                }
                try {
                    val pingId = message.pingId ?: continue

                    // Fresh DB check: skip if already delivered, or already sent and within ACK timeout
                    val fresh = database.messageDao().getMessageById(message.id)
                    if (fresh == null || fresh.messageDelivered) {
                        Log.d(TAG, "${message.messageId}: already delivered (status=${fresh?.status}) — skipping")
                        continue
                    }
                    // Skip STATUS_SENT only if it's recent (within 2-min ACK timeout) —
                    // stale SENT messages get reverted to PONG_RECEIVED by the worker
                    if (fresh.status == Message.STATUS_SENT) {
                        Log.d(TAG, "${message.messageId}: status=SENT, waiting for ACK — skipping")
                        continue
                    }

                    // Get contact for .onion address
                    val contact = database.contactDao().getContactById(message.contactId)
                    if (contact == null) {
                        Log.e(TAG, "Contact not found for message ${message.id}")
                        continue
                    }

                    Log.i(TAG, "${message.messageId}: PONG received - sending MESSAGE blob (no PONG_ACK)")

                    // Protocol v2: Send blob directly - PONG itself is the ack
                    sendMessageBlobAfterPong(message, contact, pingId)
                    sentCount++
                } finally {
                    blobSendInFlight.remove(message.id)
                }
            }

            Log.d(TAG, "sendPendingMessagesForContact($contactId) complete: $sentCount sent")
            Result.success(sentCount)

        } catch (e: Exception) {
            Log.e(TAG, "Failed to send pending messages for contact $contactId", e)
            Result.failure(e)
        }
        }
    }

    /**
     * Send message blob after PONG received (Protocol v2: no PONG_ACK step)
     * Status transitions: PONG_RECEIVED -> SENT (success) or PONG_RECEIVED -> FAILED (failure)
     *
     * @param message The message to send
     * @param contact The recipient contact
     * @param pingId The ping ID (for session cleanup)
     */
    private suspend fun sendMessageBlobAfterPong(
        message: com.securelegion.database.entities.Message,
        contact: com.securelegion.database.entities.Contact,
        pingId: String
    ) {
        if (message.isDeviceSyncImported) return
        try {
            // Gate check for blob send - PONG received, must have transport
            Log.d(TAG, "Waiting for transport gate before sending message blob...")
            val gateOpen = TorService.getTransportGate()?.awaitOpen(com.securelegion.network.TransportGate.TIMEOUT_QUICK_MS) ?: true
            if (!gateOpen) {
                Log.w(TAG, "Transport gate timed out for blob send - failing message ${message.id} (retry worker will handle)")
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val db = SecureLegionDatabase.getInstance(context, dbPassphrase)
                db.messageDao().updateMessageStatus(message.id, Message.STATUS_FAILED)
                db.messageDao().updateLastError(message.id, "Transport gate timeout (blob send)")
                return
            }
            Log.d(TAG, "Transport gate open - proceeding with message blob send")

            // SELF-SEND GUARD: Prevent sending blobs to our own .onion
            val recipientOnion = contact.messagingOnion ?: ""
            val ourOnionForBlob = keyManager.getMessagingOnion()
            if (ourOnionForBlob != null && recipientOnion.isNotEmpty() && recipientOnion == ourOnionForBlob) {
                Log.e(TAG, "SELF_SEND_BLOCKED: contact ${contact.displayName} has OUR .onion in sendMessageBlobAfterPong")
                return
            }

            // PEER COOLDOWN GATE: Don't hammer a peer that's known unreachable.
            // Same check as sendPingForMessage() — blob path was missing this.
            val retryableCooldownMs = getRetryableCooldownMs(recipientOnion)
            if (retryableCooldownMs > 0L) {
                Log.w(TAG, "Blob send skipped: peer cooldown active for ${recipientOnion.take(16)} (${retryableCooldownMs}ms remaining)")
                return
            }

            val dbPassphrase = keyManager.getDatabasePassphrase()
            val database = SecureLegionDatabase.getInstance(context, dbPassphrase)

            // Get stored encrypted payload (on-demand loading for CursorWindow safety -
            // bulk queries exclude encryptedPayload via NULL AS, so load it here if needed)
            val encryptedPayload = message.encryptedPayload
                ?: database.messageDao().getEncryptedPayload(message.id)
            if (encryptedPayload == null) {
                Log.e(TAG, "No encrypted payload stored for message ${message.id}")
                return
            }

            // Decode Base64 payload
            val encryptedBytes = android.util.Base64.decode(encryptedPayload, android.util.Base64.NO_WRAP)

            // Convert message type to wire protocol type byte
            val messageTypeByte: Byte = when (message.messageType) {
                com.securelegion.database.entities.Message.MESSAGE_TYPE_VOICE -> 0x04.toByte() // VOICE
                com.securelegion.database.entities.Message.MESSAGE_TYPE_IMAGE -> 0x09.toByte() // IMAGE
                com.securelegion.database.entities.Message.MESSAGE_TYPE_PAYMENT_REQUEST -> 0x0A.toByte() // PAYMENT_REQUEST
                com.securelegion.database.entities.Message.MESSAGE_TYPE_PAYMENT_SENT -> 0x0B.toByte() // PAYMENT_SENT
                com.securelegion.database.entities.Message.MESSAGE_TYPE_PAYMENT_ACCEPTED -> 0x0C.toByte() // PAYMENT_ACCEPTED
                com.securelegion.database.entities.Message.MESSAGE_TYPE_STICKER -> 0x0E.toByte() // STICKER
                com.securelegion.database.entities.Message.MESSAGE_TYPE_PROFILE_UPDATE -> 0x0F.toByte() // PROFILE_UPDATE
                com.securelegion.database.entities.Message.MESSAGE_TYPE_REACTION -> 0x10.toByte() // REACTION (own wire type)
                else -> 0x03.toByte() // TEXT (default)
            }

            // Send message blob with pingId in wire format for exact ping-to-blob matching
            val success = try {
                com.securelegion.crypto.RustBridge.sendMessageBlob(
                    contact.messagingOnion ?: "",
                    encryptedBytes,
                    messageTypeByte,
                    pingId
                )
            } catch (e: Exception) {
                Log.e(TAG, "sendMessageBlob threw exception", e)
                false
            } finally {
                // CRITICAL: ALWAYS clean up Pong session (success OR failure)
                // This prevents session leaks that cause all future messages to fail
                try {
                    com.securelegion.crypto.RustBridge.removePongSession(pingId)
                    Log.d(TAG, "Cleaned up Rust Pong session for pingId=${pingId.take(8)}...")
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to clean up Pong session (non-critical)", e)
                }
            }

            if (success) {
                // UI renders "Sent" from pingDelivered, not status alone.
                database.messageDao().updatePingDeliveredStatus(
                    message.id,
                    pingDelivered = true,
                    status = com.securelegion.database.entities.Message.STATUS_SENT
                )
                context.sendBroadcast(android.content.Intent("com.securelegion.MESSAGE_RECEIVED").apply {
                    setPackage(context.packageName)
                    putExtra("CONTACT_ID", message.contactId)
                })
                Log.i(TAG, "Message blob sent successfully: ${message.messageId}")
            } else {
                val newRetryCount = message.retryCount + 1
                Log.e(TAG, "Failed to send message blob for ${message.messageId} (attempt $newRetryCount)")

                // Register peer-level backoff (was missing — blob path ignored peer state)
                registerRetryableFailure(contact.messagingOnion ?: "", false)

                if (newRetryCount >= 3 && message.status == com.securelegion.database.entities.Message.STATUS_FAILED) {
                    // 3+ consecutive blob failures — downgrade to PING_SENT to force full handshake.
                    database.messageDao().updateMessageStatus(message.id, com.securelegion.database.entities.Message.STATUS_PING_SENT)
                    Log.w(TAG, "${message.messageId}: 3 blob failures — downgraded to PING_SENT for full re-handshake")
                } else {
                    database.messageDao().updateMessageStatus(message.id, com.securelegion.database.entities.Message.STATUS_FAILED)
                }

                // CRITICAL: Set nextRetryAtMs so the message respects backoff (was missing!)
                val nextRetryDelay = com.securelegion.database.entities.Message.computeRetryDelay(newRetryCount)
                database.messageDao().updateRetrySchedule(
                    message.id,
                    newRetryCount,
                    System.currentTimeMillis(),
                    System.currentTimeMillis() + nextRetryDelay
                )
                Log.d(TAG, "${message.messageId}: blob failure, next retry in ${nextRetryDelay}ms")
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error sending message blob after PONG: ${e.message}", e)
        }
    }
}

