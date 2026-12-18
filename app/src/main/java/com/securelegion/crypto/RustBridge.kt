package com.securelegion.crypto

/**
 * JNI bridge to Rust cryptographic library
 *
 * Provides access to:
 * - Message encryption/decryption (XChaCha20-Poly1305)
 * - Digital signatures (Ed25519)
 * - Password hashing (Argon2id)
 * - Key generation and management
 * - Tor network integration
 * - Ping-Pong Wake Protocol
 */
object RustBridge {

    private var libraryLoaded = false

    init {
        try {
            android.util.Log.d("RustBridge", "Loading native library...")
            System.loadLibrary("securelegion")
            libraryLoaded = true
            android.util.Log.d("RustBridge", "Native library loaded successfully")
        } catch (e: UnsatisfiedLinkError) {
            android.util.Log.e("RustBridge", "Failed to load native library", e)
            libraryLoaded = false
        }
    }

    // ==================== RESULT WRAPPER CLASSES ====================

    /**
     * Result of encryption with atomic key evolution
     * Signal-like approach: encryption and key evolution happen atomically
     */
    data class EncryptionResult(
        val ciphertext: ByteArray,
        val evolvedChainKey: ByteArray
    )

    /**
     * Result of decryption with atomic key evolution
     * Signal-like approach: decryption and key evolution happen atomically
     */
    data class DecryptionResult(
        val plaintext: String,
        val evolvedChainKey: ByteArray
    )

    enum class FriendRequestSendResult(val code: Int) {
        SUCCESS(0),
        TRANSIENT_NETWORK(1),
        TOR_NOT_READY(2),
        CANCELLED(3),
        PERMANENT_INPUT(4);

        companion object {
            fun fromCode(code: Int): FriendRequestSendResult =
                entries.firstOrNull { it.code == code } ?: TRANSIENT_NETWORK
        }
    }

    // ==================== CRYPTOGRAPHY ====================

    /** Bounded portable device authorization API. The account seed is required only for issuance. */
    external fun deviceAuthorization(request: ByteArray, accountSeed: ByteArray?): ByteArray

    /** Opaque memory-only Noise engine. Host code must recheck roster authority on every use. */
    external fun syncFsNew(account: ByteArray, deviceEdSeed: ByteArray, deviceXSecret: ByteArray): Long
    external fun syncFsCall(handle: Long, request: ByteArray): ByteArray
    external fun syncFsFree(handle: Long)

    /** Isolated installation onion; route only A3-A5 and B6-B7 here. */
    external fun createDeviceOnionService(serviceSeed: ByteArray): String
    external fun startDeviceOnionListener(): Boolean
    external fun pollDeviceOnionFrame(): ByteArray?
    external fun pollDeviceChatFrame(): ByteArray?
    external fun replyDeviceChatFrame(handle: Long, reply: ByteArray): Boolean
    external fun sendDeviceChatFrame(onion: String, wire: ByteArray, signature: ByteArray): ByteArray?
    external fun stopDeviceOnionListener()
    /** A bounded socket write only; application-level A5/settlement remains required. */
    external fun sendDeviceOnionFrame(onion: String, wire: ByteArray): Boolean
    external fun sendContactRosterFrame(onion: String, wire: ByteArray): Boolean
    external fun pollContactRosterFrame(): ByteArray?

    /** digest[32] || event_id[32] || canonical JSON delta, with topic bounds. */
    external fun deviceHistoryIdentity(deltaJson: ByteArray, topic: String, objectId: String,
                                       eventTsMs: Long): ByteArray

    /** Checks each signed CRDT envelope's real type before own-device group-link relay. */
    external fun validateDeviceGroupLinkOps(packedOps: ByteArray): Boolean

    /**
     * Encrypt a message using XChaCha20-Poly1305 with X25519 ECDH
     * Uses proper ECDH to derive shared secret for encryption
     * Wire format: [Our X25519 Public Key - 32 bytes][Encrypted Message]
     * @param plaintext The message to encrypt
     * @param recipientX25519PublicKey The recipient's X25519 public key (32 bytes)
     * @return Wire message bytes (our X25519 public key + encrypted data)
     */
    external fun encryptMessage(plaintext: String, recipientX25519PublicKey: ByteArray): ByteArray

    /**
     * Decrypt a message using XChaCha20-Poly1305 with X25519 ECDH
     * Uses proper ECDH to derive shared secret for decryption
     * Wire format: [Sender X25519 Public Key - 32 bytes][Encrypted Message]
     * @param wireMessage The wire message (sender X25519 public key + encrypted data)
     * @param senderPublicKey DEPRECATED - not used (kept for API compatibility)
     * @param privateKey DEPRECATED - not used (kept for API compatibility)
     * @return Decrypted plaintext string, or null if decryption fails
     */
    external fun decryptMessage(wireMessage: ByteArray, senderPublicKey: ByteArray, privateKey: ByteArray): String?

    /**
     * Generate a new Ed25519 keypair
     * @return Two arrays: public key, then private key (32 bytes each).
     */
    external fun generateKeypair(): Array<Any>

    /**
     * Sign data with Ed25519 private key
     * @param data The data to sign
     * @param privateKey The Ed25519 private key (32 bytes)
     * @return Signature (64 bytes)
     */
    external fun signData(data: ByteArray, privateKey: ByteArray): ByteArray

    /**
     * Verify Ed25519 signature
     * @param data The original data
     * @param signature The signature to verify (64 bytes)
     * @param publicKey The Ed25519 public key (32 bytes)
     * @return True if signature is valid
     */
    external fun verifySignature(data: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean

    /**
     * Hash a password using Argon2id
     * @param password The password to hash
     * @param salt The salt (16 bytes recommended)
     * @return Password hash
     */
    external fun hashPassword(password: String, salt: ByteArray): ByteArray

    // ==================== POST-QUANTUM CRYPTOGRAPHY (Hybrid X25519 + ML-KEM-1024) ====================

    /**
     * Generate hybrid post-quantum KEM keypair from seed (deterministic)
     * Combines X25519 (classical ECDH) with ML-KEM-1024 (NIST FIPS 203)
     * Security: Protected if EITHER X25519 OR Kyber-1024 remains unbroken
     * @param seed 32-byte seed for deterministic key derivation
     * @return Serialized keypair bytes: [x25519_pub:32][x25519_sec:32][kyber_pub:1568][kyber_sec:3168]
     */
    external fun generateHybridKEMKeypairFromSeed(seed: ByteArray): ByteArray

    external fun validateHybridPeer(x25519Public: ByteArray, kemPublic: ByteArray): Boolean

    /**
     * Hybrid KEM encapsulation - generate shared secret for recipient
     * Combines X25519 ECDH with Kyber-1024 encapsulation using HKDF-SHA256
     * @param theirX25519Public Recipient's X25519 public key (32 bytes)
     * @param theirKyberPublic Recipient's Kyber-1024 public key (1568 bytes)
     * @return Result bytes: [combined_secret:64][x25519_ephemeral:32][kyber_ciphertext:1568]
     */
    external fun hybridEncapsulate(theirX25519Public: ByteArray, theirKyberPublic: ByteArray): ByteArray

    /**
     * Hybrid KEM decapsulation - recover shared secret from ciphertext
     * Decapsulates both X25519 and Kyber-1024 components and combines using HKDF
     * @param ourX25519Secret Our X25519 secret key (32 bytes)
     * @param ourKyberSecret Our Kyber-1024 secret key (3168 bytes)
     * @param ciphertext Hybrid ciphertext: [x25519_ephemeral:32][kyber_ciphertext:1568]
     * @return Combined shared secret (64 bytes), or null if decapsulation fails
     */
    external fun hybridDecapsulate(ourX25519Secret: ByteArray, ourKyberSecret: ByteArray, ciphertext: ByteArray): ByteArray?

    // ==================== KEY EVOLUTION (Progressive Ephemeral Keys) ====================

    /**
     * Derive X25519 shared secret using ECDH
     * @param ourPrivateKey Our 32-byte X25519 private key
     * @param theirPublicKey Their 32-byte X25519 public key
     * @return 32-byte shared secret
     */
    external fun deriveSharedSecret(ourPrivateKey: ByteArray, theirPublicKey: ByteArray): ByteArray

    /**
     * Derive root key from X25519 shared secret using HKDF-SHA256
     * Initializes the key chain for a contact
     * @param sharedSecret 32-byte X25519 shared secret
     * @param info Context string (e.g., "SecureLegion-RootKey-v1")
     * @return 32-byte root key
     */
    external fun deriveRootKey(sharedSecret: ByteArray, info: String): ByteArray

    /**
     * Evolve chain key forward using HMAC-SHA256 (one-way function)
     * Provides forward secrecy - old chain keys cannot be recovered from new ones
     * @param chainKey Current 32-byte chain key (will be zeroized in Rust)
     * @return Next chain key (32 bytes)
     */
    external fun evolveChainKey(chainKey: ByteArray): ByteArray

    /**
     * Derive ephemeral message key from chain key
     * @param chainKey Current 32-byte chain key
     * @return 32-byte message key for encrypting/decrypting this message
     */
    external fun deriveMessageKey(chainKey: ByteArray): ByteArray

    /**
     * Derive receive chain key for a specific sender sequence (out-of-order decryption)
     * Two-stage derivation: direction key + evolution to sender's sequence
     * Allows decrypting messages from any past sequence (fixes "Cache miss" errors)
     * @param rootKey 32-byte root key (same for both parties)
     * @param senderSequence The sequence number the sender used to encrypt
     * @param ourOnion Our .onion address (for direction mapping)
     * @param theirOnion Their .onion address (for direction mapping)
     * @return 32-byte chain key at sender's sequence (for decrypting their message), or null on error
     */
    external fun deriveReceiveKeyAtSequence(
        rootKey: ByteArray,
        senderSequence: Long,
        ourOnion: String,
        theirOnion: String
    ): ByteArray?

    // ==================== PROTOCOL SECURITY FIXES (FIX #6, #7, #9) ====================

    /**
     * FIX #6: Deferred encryption result for two-phase ratchet commit
     * Contains both ciphertext and uncommitted next ratchet state
     */
    data class DeferredEncryptionResult(
        val ciphertext: ByteArray,
        val nextChainKey: ByteArray,
        val nextSequence: Long
    )

    /**
     * FIX #6: Committed ratchet state after PING_ACK
     * Contains the new chain key and sequence to commit
     */
    data class CommittedRatchet(
        val nextChainKey: ByteArray,
        val nextSequence: Long
    )

    /**
     * FIX #6 Phase 1: Encrypt message with deferred ratchet commitment
     * Encrypts the message but does NOT modify the chain key yet
     * Returns both ciphertext and the UNCOMMITTED next ratchet state
     *
     * CRITICAL: This prevents crypto desync when message sends fail
     *
     * @param plaintext Message to encrypt
     * @param chainKey Current chain key (NOT modified)
     * @param sequence Current sequence number
     * @return JSON string: {"ciphertext":"base64","nextChainKey":"base64","nextSequence":123}
     */
    external fun encryptMessageDeferred(
        plaintext: String,
        chainKey: ByteArray,
        sequence: Long
    ): String

    /**
     * FIX #6: Store pending ratchet advancement
     * After encrypting with deferred mode, store the uncommitted ratchet state
     * Will be committed when PING_ACK arrives, or rolled back on failure
     *
     * @param contactId Contact identifier
     * @param messageId Message identifier
     * @param nextChainKey The next chain key from encryptMessageDeferred
     * @param nextSequence The next sequence from encryptMessageDeferred
     * @return True if stored successfully
     */
    external fun storePendingRatchetAdvancement(
        contactId: String,
        messageId: String,
        nextChainKey: ByteArray,
        nextSequence: Long
    ): Boolean

    /**
     * FIX #6 Phase 2: Commit ratchet advancement after PING_ACK received
     * Call this when PING_ACK arrives to finalize the ratchet advancement
     * Returns the stored next ratchet state so caller can update their chain key
     *
     * @param contactId Contact identifier
     * @return JSON string: {"nextChainKey":"base64","nextSequence":123}, or null if not found
     */
    external fun commitRatchetAdvancement(contactId: String): String?

    /**
     * FIX #6: Rollback pending ratchet advancement
     * Call this when message send fails (no PING_ACK received within timeout)
     * This discards the uncommitted ratchet state, keeping the old chain key
     *
     * @param contactId Contact identifier
     * @return True if rollback succeeded
     */
    external fun rollbackRatchetAdvancement(contactId: String): Boolean

    /**
     * FIX #9: Check if PING is a replay attack
     * Uses Blake3 hash of PING wire bytes + sender pubkey for deduplication
     * LRU cache of 10,000 entries prevents memory exhaustion
     *
     * @param senderPubkey Sender's Ed25519 public key (32 bytes)
     * @param pingBytes Full PING wire bytes (will be hashed)
     * @return True if PING is NEW (should process), False if REPLAY (should drop)
     */
    external fun checkPingReplay(
        senderPubkey: ByteArray,
        pingBytes: ByteArray
    ): Boolean

    // validateAckOrdering and resetAckState removed — Protocol v2 simplified
    // ACK flow to PING_ACK + MESSAGE_ACK only. PONG_ACK eliminated.
    // JNI symbols kept in Rust for backward compatibility but no longer called.

    /**
     * Kotlin wrapper for encryptMessageDeferred with JSON parsing
     * Parses the JSON result into a DeferredEncryptionResult object
     */
    fun encryptMessageDeferredParsed(
        plaintext: String,
        chainKey: ByteArray,
        sequence: Long
    ): DeferredEncryptionResult {
        val jsonStr = encryptMessageDeferred(plaintext, chainKey, sequence)
        val json = org.json.JSONObject(jsonStr)

        val ciphertext = android.util.Base64.decode(
            json.getString("ciphertext"),
            android.util.Base64.NO_WRAP
        )
        val nextChainKey = android.util.Base64.decode(
            json.getString("nextChainKey"),
            android.util.Base64.NO_WRAP
        )
        val nextSequence = json.getLong("nextSequence")

        return DeferredEncryptionResult(ciphertext, nextChainKey, nextSequence)
    }

    /**
     * Kotlin wrapper for commitRatchetAdvancement with JSON parsing
     * Returns null if no pending ratchet found
     */
    fun commitRatchetAdvancementParsed(contactId: String): CommittedRatchet? {
        val jsonStr = commitRatchetAdvancement(contactId) ?: return null
        val json = org.json.JSONObject(jsonStr)

        val nextChainKey = android.util.Base64.decode(
            json.getString("nextChainKey"),
            android.util.Base64.NO_WRAP
        )
        val nextSequence = json.getLong("nextSequence")

        return CommittedRatchet(nextChainKey, nextSequence)
    }

    // ==================== NATIVE JNI FUNCTIONS (PRIVATE) ====================

    /**
     * Native JNI function for encryption with key evolution
     * Returns: [evolved_chain_key:32][ciphertext]
     */
    private external fun encryptMessageWithEvolutionJNI(
        plaintext: String,
        chainKey: ByteArray,
        sequence: Long
    ): ByteArray

    /**
     * Native JNI function for decryption with key evolution
     * Returns: [evolved_chain_key:32][plaintext_utf8], or null if decryption fails
     */
    private external fun decryptMessageWithEvolutionJNI(
        encryptedData: ByteArray,
        chainKey: ByteArray,
        expectedSequence: Long
    ): ByteArray?

    // ==================== PUBLIC WRAPPER FUNCTIONS ====================

    /**
     * Encrypt message with atomic key evolution
     * ATOMIC OPERATION like Signal's Double Ratchet
     *
     * Returns both encrypted message AND evolved key in one indivisible operation.
     * This prevents encryption/key-state desync bugs.
     *
     * @param plaintext Message to encrypt
     * @param chainKey Current chain key
     * @param sequence Message sequence number
     * @return EncryptionResult containing both ciphertext and evolved chain key
     */
    fun encryptMessageWithEvolution(
        plaintext: String,
        chainKey: ByteArray,
        sequence: Long
    ): EncryptionResult {
        // Call JNI function that returns [evolved_key:32][ciphertext]
        val result = encryptMessageWithEvolutionJNI(plaintext, chainKey, sequence)

        // Split result: first 32 bytes = evolved key, rest = ciphertext
        val evolvedKey = result.copyOfRange(0, 32)
        val ciphertext = result.copyOfRange(32, result.size)

        return EncryptionResult(ciphertext, evolvedKey)
    }

    /**
     * Decrypt message with atomic key evolution
     * ATOMIC OPERATION like Signal's Double Ratchet
     *
     * Returns both decrypted message AND evolved key in one indivisible operation.
     * This prevents decryption/key-state desync bugs.
     *
     * @param encryptedData Encrypted message with wire format header
     * @param chainKey Current chain key
     * @param expectedSequence Expected sequence number (for replay protection)
     * @return DecryptionResult containing both plaintext and evolved chain key, or null if decryption fails
     */
    fun decryptMessageWithEvolution(
        encryptedData: ByteArray,
        chainKey: ByteArray,
        expectedSequence: Long
    ): DecryptionResult? {
        // Call JNI function that returns [evolved_key:32][plaintext_raw_bytes]
        val result = decryptMessageWithEvolutionJNI(encryptedData, chainKey, expectedSequence)
            ?: return null

        // Split result: first 32 bytes = evolved key, rest = plaintext (raw bytes)
        val evolvedKey = result.copyOfRange(0, 32)
        val plaintextBytes = result.copyOfRange(32, result.size)
        // Use ISO_8859_1 (Latin-1) to preserve binary data (images, voice, etc.)
        // Rust now returns raw bytes, not UTF-8 — Latin-1 is a lossless byte↔char mapping
        val plaintext = String(plaintextBytes, Charsets.ISO_8859_1)

        return DecryptionResult(plaintext, evolvedKey)
    }

    /**
     * Decrypt message using a pre-derived message key
     * Used for decrypting skipped messages that arrive out-of-order
     *
     * @param ciphertext Encrypted message with wire format header
     * @param messageKey Pre-derived 32-byte message key for this specific sequence
     * @return Decrypted plaintext string, or null if decryption fails
     */
    external fun decryptWithMessageKey(
        ciphertext: ByteArray,
        messageKey: ByteArray
    ): String?

    // ==================== TOR NETWORK & MESSAGING ====================

    /**
     * Send encrypted message via Tor using Ping-Pong wake protocol
     * @param recipientEd25519PublicKey Recipient's Ed25519 public key (32 bytes)
     * @param recipientX25519PublicKey Recipient's X25519 public key (32 bytes)
     * @param recipientOnion Recipient's .onion address
     * @param encryptedMessage Pre-encrypted message bytes
     * @return True if message sent successfully
     */
    external fun sendDirectMessage(
        recipientEd25519PublicKey: ByteArray,
        recipientX25519PublicKey: ByteArray,
        recipientOnion: String,
        encryptedMessage: ByteArray
    ): Boolean

    /**
     * Receive incoming message after Pong is sent
     * @param connectionId Connection ID from Ping-Pong handshake
     * @return Encrypted message bytes, or null if no message
     */
    external fun receiveIncomingMessage(connectionId: Long): ByteArray?

    /**
     * Initialize Tor client and bootstrap connection to Tor network
     * This must be called before any other Tor operations
     * @return Status message
     */
    external fun initializeTor(): String

    /**
     * Shut down Arti completely — drops TorClient, all onion services, cancels listeners.
     * MUST be called from onDestroy() so the next initializeTor() creates a fresh client.
     */
    external fun shutdownArti()

    /**
     * Reset Arti's locally-poisoned guard / circuit-timeout / dirmgr state.
     *
     * MUST be paired with `shutdownArti()` before and `initializeTor()` after — this
     * only manipulates files on disk. Preserves the HS keystore so the user's `.onion`
     * address is unchanged.
     *
     * Returns a JSON summary string (state_files_removed, state_files_failed,
     * cache_entries_removed). Throws RuntimeException on hard failure.
     *
     * Use only when an Arti error matches `AllGuardsDown` / `No usable guards` —
     * NOT for generic peer-offline / descriptor-miss failures.
     */
    external fun resetArtiGuardState(): String

    /**
     * True when Arti has accumulated ≥3 `AllGuardsDown`-class failures in the
     * last 60s AND ≥180s have elapsed since the last reset. TorService polls
     * this on every health tick and escalates above NEWNYM when true.
     */
    external fun shouldAutoResetGuards(): Boolean

    /**
     * Lightweight outbound connect/close probe before risky sends. Mirrors iOS
     * `securelegion_arti_preflight_connect`. Use to gate a full PING+PONG+ACK
     * exchange behind a cheap connectivity test when a peer's failure streak is
     * high — saves the cost of repeated full sends to a peer whose circuit graph
     * is currently dead, and avoids tripping the heavy guard reset for what is
     * actually a transient per-peer connect failure.
     *
     * Return value (packed jlong):
     *   `>= 0`  success — value is latency in milliseconds
     *   `-1`    Arti not ready (not bootstrapped)
     *   `-2`    timed out within `timeoutMs`
     *   `-3`    connect failed (peer unreachable / poisoned circuit graph)
     *
     * @param onionAddress the peer's `.onion` (no scheme prefix, no trailing slash)
     * @param port the protocol-level destination port (typically 9150 for messaging,
     *             9151 for friend-request)
     * @param timeoutMs probe timeout in milliseconds; 3500 matches iOS default
     */
    external fun artiPreflightConnect(
        onionAddress: String,
        port: Int,
        timeoutMs: Int
    ): Long

    /**
     * Initialize VOICE Tor control connection (port 9052)
     * Must be called AFTER voice Tor daemon is started by TorManager
     * Voice Tor runs with Single Onion Service configuration for reduced latency
     * @return Status message
     */
    external fun initializeVoiceTorControl(cookiePath: String): String

    /**
     * Create a hidden service and get the .onion address
     * @param servicePort The virtual port on the .onion address (default 9150)
     * @param localPort The local port to forward connections to (default 9150)
     * @return The .onion address for receiving connections
     */
    external fun createHiddenService(servicePort: Int = 9150, localPort: Int = 9150): String

    /**
     * Pre-compute a v3 .onion address from a BIP39 seed + domain separator, without Tor.
     *
     * Uses the exact same derivation as createHiddenService:
     *   SHA-256(seed || domainSep) -> Ed25519 seed -> pubkey -> .onion address
     *
     * @param seed 64-byte BIP39 seed
     * @param domainSep Domain separation string: "tor_hs", "friend_req", or "tor_voice"
     * @return The v3 .onion address (e.g., "xxxx...xxxx.onion")
     * @throws IllegalArgumentException if seed is not 64 bytes or domainSep is invalid
     */
    @JvmStatic
    external fun computeOnionAddressFromSeed(seed: ByteArray, domainSep: String): String

    /**
     * Clear all ephemeral hidden services from Tor control port
     * This removes orphaned services from previous failed account creation attempts
     * @return The number of services deleted, or -1 on error
     */
    external fun clearAllEphemeralServices(): Int

    /**
     * Get the current hidden service .onion address (if created)
     * @return The .onion address or null if not created yet
     */
    external fun getHiddenServiceAddress(): String?

    // ==================== NEW v2.0: Friend Request System ====================

    /**
     * Create a second hidden service specifically for friend requests (v2.0)
     * The existing createHiddenService() is for messaging
     * @param servicePort The virtual port on the .onion address (default 9151)
     * @param localPort The local port to forward connections to (default 8081)
     * @param directory Subdirectory name (default "friend_requests")
     * @return The friend request .onion address
     */
    external fun createFriendRequestHiddenService(
        servicePort: Int = 9151,
        localPort: Int = 8081,
        directory: String = "friend_requests"
    ): String

    /**
     * Start contact exchange endpoint for friend request handling (v2.0)
     * Listens on localPort and serves:
     * - GET /contact-card
     * - POST /friend-request
     * - POST /friend-response
     * @param port The local port to listen on (default 8081)
     * @return True if endpoint started successfully
     */
    external fun startFriendRequestServer(port: Int = 8081): Boolean

    /**
     * Stop contact exchange endpoint (v2.0)
     */
    external fun stopFriendRequestServer()

    /**
     * Serve encrypted contact card at GET /contact-card (v2.0)
     * @param encryptedCard The encrypted contact card bytes
     * @param cardLength The length of the encrypted card (for JNI)
     * @param cid The IPFS CID for this card
     */
    external fun serveContactCard(encryptedCard: ByteArray, cardLength: Int, cid: String)

    /**
     * Serve contact list on contact exchange endpoint (v5 architecture)
     * @param cid The IPFS CID for this contact list
     * @param encryptedList The encrypted contact list data
     * @param listLength Length of the encrypted data
     */
    external fun serveContactList(cid: String, encryptedList: ByteArray, listLength: Int)

    /**
     * Create voice hidden service for voice calling (v2.0)
     * Uses seed-derived voice service Ed25519 key from KeyManager
     * Returns the .onion address (port 9152)
     * @return The voice .onion address for receiving voice calls
     */
    external fun createVoiceHiddenService(): String

    /**
     * Make an HTTPS GET over Arti. Plain HTTP and redirects are rejected.
     * @param url The URL to fetch
     * @return Response body or null on error
     */
    external fun httpGetViaTor(url: String): String?

    /**
     * Make an HTTPS POST over Arti. Plain HTTP and redirects are rejected.
     * @param url The URL to post to
     * @param body The POST body (JSON string)
     * @return Response body or null on error
     */
    external fun httpPostViaTor(url: String, body: String): String?

    // ==================== Push Recovery (v5 Contact List Mesh) ====================

    /**
     * Enable recovery mode on the contact exchange endpoint.
     * After seed restore, if contacts weren't found locally, call this so friends
     * can push the encrypted contact list blob via POST /recovery/push/{cid}.
     * Rust writes the blob directly to ipfs_pins/{cid} on disk.
     *
     * @param enabled True to enable, false to disable
     * @param expectedCid The deterministic contact list CID (derived from seed)
     * @param dataDir The app's files directory path (context.filesDir.absolutePath)
     */
    external fun setRecoveryMode(enabled: Boolean, expectedCid: String, dataDir: String)

    /**
     * Clear recovery mode after contacts have been successfully imported.
     */
    external fun clearRecoveryMode()

    /**
     * Poll whether a friend has pushed a recovery blob to disk.
     * Returns true if recoverFromIPFS() should be called to try importing.
     */
    external fun pollRecoveryReady(): Boolean

    /**
     * POST raw binary data over Arti using HTTPS or an authenticated v3 onion.
     * Used by the friend side to push encrypted contact list bytes.
     *
     * @param url The URL (e.g. http://{onion}/recovery/push/{cid})
     * @param data Raw binary data to POST
     * @return Response body as String, or null on error
     */
    external fun httpPostBinaryViaTor(url: String, data: ByteArray): String?

    // ==================== END Push Recovery ====================

    // ==================== END v2.0: Friend Request System ====================

    /**
     * Start the hidden service listener on the specified port
     * This enables receiving incoming Ping tokens
     * @param port The local port to listen on (default 8080, NOT 9150 which is SOCKS!)
     * @return True if listener started successfully
     */
    external fun startHiddenServiceListener(port: Int = 8080): Boolean

    /**
     * Start the tap listener on the specified port
     * This enables receiving incoming tap notifications
     * @param port The local port to listen on (default 9151)
     * @return True if listener started successfully
     */
    external fun startTapListener(port: Int = 9151): Boolean

    /**
     * Stop the TAP listener
     */
    external fun stopTapListener()

    /**
     * Start the friend request listener (separate from TAP to avoid interference)
     * Initializes dedicated channel for 0x07/0x08 wire protocol messages
     * @return True if listener started successfully
     */
    external fun startFriendRequestListener(): Boolean

    /**
     * Start the pong listener on the specified port
     * This enables receiving incoming pong responses
     * @param port The local port to listen on (default 9152)
     * @return True if listener started successfully
     */
    external fun startPongListener(port: Int = 9152): Boolean

    /**
     * Stop the hidden service listener
     */
    external fun stopHiddenServiceListener()

    /**
     * Start SOCKS5 proxy on 127.0.0.1:9050
     * Routes all HTTP traffic (wallet RPC, IPFS) through Tor for privacy
     * @return True if proxy started successfully
     */
    external fun startSocksProxy(): Boolean

    /**
     * Stop SOCKS5 proxy
     */
    external fun stopSocksProxy()

    /**
     * Check if SOCKS5 proxy is currently running
     * @return True if proxy is active
     */
    external fun isSocksProxyRunning(): Boolean

    /**
     * Test SOCKS5 proxy connectivity
     * Attempts a test connection through the SOCKS proxy
     * @return True if SOCKS proxy is functional
     */
    external fun testSocksConnectivity(): Boolean

    /**
     * Start the Tor bootstrap event listener
     * This should be called early, before Tor initialization
     */
    external fun startBootstrapListener(cookiePath: String?)

    /**
     * Check if the bootstrap event listener thread is currently running.
     * Returns true if the listener is alive, false if it has died or was stopped.
     * Use this in health monitoring to detect a dead listener and restart it.
     */
    @JvmStatic
    external fun isEventListenerRunning(): Boolean

    /**
     * Stop the bootstrap event listener (call before restart to allow a fresh listener)
     * Signals the listener to exit; the guard is cleared so a new one can be spawned.
     */
    external fun stopBootstrapListener()

    /**
     * Wake the event listener from exponential backoff sleep.
     * Call when network returns so the listener reconnects to ControlSocket immediately
     * instead of sleeping up to 30s. No-op if listener is not in backoff.
     */
    @JvmStatic
    external fun wakeTorEventListener()

    /**
     * Called when Android detects network loss (NOT validated). Single entry point:
     * clears circuit/HS/proof state, enables stale-status suppression so Tor's
     * zombie circuit-established=1 from the local control socket is blocked.
     */
    @JvmStatic
    external fun onNetworkLost()

    /**
     * Called when NET_CAPABILITY_VALIDATED flips true (real internet back).
     * Queues SIGNAL NEWNYM to force Tor to drop zombie circuits (optimization).
     */
    @JvmStatic
    external fun onNetworkValidated()

    /**
     * Called when HS self-test passes (SOCKS5 connect to own .onion succeeded).
     * Records proof timestamp and lifts stale-status suppression.
     * This is the gold-standard signal: our onion service is reachable.
     */
    @JvmStatic
    external fun setTorProofOk()

    /**
     * Get last proof-of-reachability timestamp (epoch millis).
     * Returns 0 if no proof since last network loss.
     * UI compares against lastNetworkChangeMs to determine "receivable."
     */
    @JvmStatic
    external fun getLastTorProofMs(): Long

    /**
     * Get Tor bootstrap status (0-100%)
     * @return Bootstrap percentage (0-100), or -1 on error
     */
    external fun getBootstrapStatus(): Int

    /**
     * Get circuit established status
     * Fast atomic read, updated every 5 seconds by ControlPort polling
     * @return 1 if circuits established, 0 if no circuits
     */
    external fun getCircuitEstablished(): Int

    private external fun getArtiBridgeMode(): Int

    /** Effective guard configuration of the current native client, if it can be read. */
    fun activeArtiBridgesEnabled(): Boolean? = try {
        when (getArtiBridgeMode()) {
            0 -> false
            1 -> true
            else -> null
        }
    } catch (_: UnsatisfiedLinkError) {
        null
    } catch (_: RuntimeException) {
        null
    }

    /**
     * Get a JSON snapshot of the current outbound Tor circuit for the Tor Health screen.
     *
     * Shape: `{"hops":[{"role":"Entry Node","fp":"ABCDEF..","nickname":"foo","country":"DE"}, ...]}`.
     * `hops` is empty when no outbound Arti connection has been made yet, or when circuit
     * introspection fails. `nickname` and `country` may individually be null if the NetDir
     * isn't populated yet or the relay isn't listed.
     *
     * Updated on every successful `client.connect()` to a .onion peer.
     */
    external fun getCurrentCircuitInfo(): String?

    /**
     * Get messaging HS publisher status string.
     * Returns: "Running", "Bootstrapping", "Broken", "Shutdown", "NotLaunched", etc.
     * Used by TorHealthMonitorWorker to check real HS state instead of assuming healthy.
     */
    external fun getHsPublisherStatus(): String?

    /**
     * Get event listener heartbeat (epoch millis of last successful control port operation).
     * Returns 0 if the listener has never run or the control port connection is dead.
     * Use to detect stale/frozen listener: if heartbeat > 30s old and tor state is RUNNING,
     * the listener is dead and health should be treated as unhealthy.
     */
    external fun getLastListenerHeartbeat(): Long

    /**
     * Get HS listener loop heartbeat (epoch millis).
     * Proves the accept loop task is alive and ticking every ~30s.
     * Returns 0 if listener never started or was reset.
     * If stale >90s → listener task is wedged/dead → restart.
     */
    external fun getLastHsLoopHeartbeat(): Long

    /**
     * Get HS accept heartbeat (epoch millis).
     * Updated only after a valid protocol frame is received (not just TCP accept).
     * Returns 0 if no valid inbound connection has been processed.
     * Use alongside self-circuit-test to distinguish "idle" from "broken".
     */
    external fun getLastHsAcceptHeartbeat(): Long

    /**
     * Get HS descriptor upload count - how many HSDirs confirmed our descriptor
     * v3 onions upload to ~6-8 HSDirs; >= 1 means partially reachable, >= 3 is good
     * Updated in real-time by event listener (no control port query)
     */
    external fun getHsDescUploadCount(): Int

    /**
     * Reset HS descriptor upload counter (call before creating a new hidden service)
     */
    external fun resetHsDescUploadCount()

    /**
     * Register callback for Tor ControlPort events (CIRC, HS_DESC, STATUS_GENERAL, etc)
     * Callback receives event type and relevant fields for fast reaction
     */
    external fun setTorEventCallback(callback: TorEventCallback)

    /**
     * Callback interface for Tor ControlPort events
     */
    interface TorEventCallback {
        fun onTorEvent(
            eventType: String,
            circId: String,
            reason: String,
            address: String,
            severity: String,
            message: String,
            progress: Int
        )
    }

    /**
     * Stop all listeners (hidden service listener, tap listener, ping listener)
     */
    external fun stopListeners()

    /**
     * Send NEWNYM signal to Tor via ControlPort
     * Rotates Tor guards and circuits (rate-limited by Tor itself, ~10 seconds)
     * @return true on success, false if failed or rate-limited
     */
    external fun sendNewnym(): Boolean

    /**
     * Notify Arti that the network changed. Forces circuit teardown and HS re-publication.
     */
    external fun notifyNetworkChanged()

    /**
     * Poll for an incoming Ping token (non-blocking)
     * @return Encoded data: [connection_id (8 bytes)][encrypted_ping_bytes] or null if no ping available
     */
    external fun pollIncomingPing(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for a Ping. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollIncomingPingBlocking(): ByteArray?

    /**
     * Poll for incoming MESSAGE (TEXT/VOICE/IMAGE/PAYMENT) from listener
     * Returns encoded data: [connection_id (8 bytes)][encrypted message blob]
     * @return Encoded data or null if no message available
     */
    external fun pollIncomingMessage(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for a Message. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollIncomingMessageBlocking(): ByteArray?

    /**
     * Unified event frame: [version=1][kind][connectionId little-endian u64][payload].
     * Blocks for at most timeoutMs and must only be called from Dispatchers.IO.
     */
    @JvmStatic
    external fun pollIncomingEventBlocking(timeoutMs: Int): ByteArray?

    /** Wakes the unified blocking poll immediately during service teardown. */
    @JvmStatic
    external fun stopIncomingEventPolling()

    /**
     * Poll for incoming VOICE call signaling (CALL_SIGNALING) from listener
     * Returns encoded data: [connection_id (8 bytes)][encrypted call signaling blob]
     * Completely separate from MESSAGE channel to allow simultaneous text messaging during voice calls
     * @return Encoded data or null if no message available
     */
    external fun pollVoiceMessage(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for Voice signaling. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollVoiceMessageBlocking(): ByteArray?

    // ========== Opus Audio Codec (Voice Calling) ==========

    /**
     * Create Opus encoder for voice calling
     * @param bitrate Bitrate in bits per second (e.g., 24000 for 24kbps)
     * @return Encoder handle or -1 on error
     */
    external fun opusEncoderCreate(bitrate: Int): Long

    /**
     * Destroy Opus encoder
     * @param handle Encoder handle from opusEncoderCreate
     */
    external fun opusEncoderDestroy(handle: Long)

    /**
     * Encode PCM audio to Opus
     * @param handle Encoder handle
     * @param pcmData 16-bit PCM audio samples (little-endian)
     * @return Opus-encoded bytes or null on error
     */
    external fun opusEncode(handle: Long, pcmData: ByteArray): ByteArray?

    /**
     * Create Opus decoder for voice calling
     * @return Decoder handle or -1 on error
     */
    external fun opusDecoderCreate(): Long

    /**
     * Destroy Opus decoder
     * @param handle Decoder handle from opusDecoderCreate
     */
    external fun opusDecoderDestroy(handle: Long)

    /**
     * Decode Opus to PCM audio
     * @param handle Decoder handle
     * @param opusData Opus-encoded bytes
     * @return 16-bit PCM audio samples (little-endian) or null on error
     */
    external fun opusDecode(handle: Long, opusData: ByteArray): ByteArray?

    /**
     * Decode Opus with FEC to recover missing frame
     * Uses in-band Forward Error Correction data from packet N+1 to recover frame N
     * @param handle Decoder handle
     * @param opusData Opus-encoded bytes of packet N+1 (contains FEC data for frame N)
     * @return 16-bit PCM audio samples for the PREVIOUS frame (N) or null if FEC failed
     */
    external fun opusDecodeFEC(handle: Long, opusData: ByteArray): ByteArray?

    /**
     * Get Opus library version string
     * Returns version like "libopus 1.4" or "libopus 1.6"
     * @return Opus version string
     */
    external fun getOpusVersion(): String

    // ========== Voice Streaming (v2.0) ==========

    /**
     * Callback interface for receiving voice packets from Rust
     */
    interface VoicePacketCallback {
        /**
         * Called when a voice packet is received from the network
         * @param callId The call ID for this packet
         * @param sequence Packet sequence number
         * @param timestamp Packet timestamp in milliseconds
         * @param circuitIndex Which circuit this packet came from (v2)
         * @param ptype Packet type: 0x01=AUDIO, 0x02=CONTROL (v2)
         * @param audioData Opus-encoded audio data
         */
        fun onVoicePacket(callId: String, sequence: Int, timestamp: Long, circuitIndex: Byte, ptype: Byte, audioData: ByteArray)
    }

    /**
     * Callback interface for incoming signaling messages over voice onion (v2.0)
     * Handles CALL_OFFER, CALL_ANSWER, etc received via HTTP POST
     */
    interface VoiceSignalingCallback {
        /**
         * Called when a signaling message is received
         * @param senderPubkey Sender's X25519 public key (32 bytes)
         * @param wireMessage Full wire message including type byte
         */
        fun onSignalingMessage(senderPubkey: ByteArray, wireMessage: ByteArray)
    }

    /**
     * Set callback handler for incoming voice packets (v2.0)
     * Must be called before starting voice streaming listener
     * @param callback The callback that will receive packets
     */
    external fun setVoicePacketCallback(callback: VoicePacketCallback)

    /**
     * Set callback handler for incoming signaling messages (v2.0)
     * Handles CALL_OFFER, CALL_ANSWER, etc received via HTTP POST to voice onion
     * Must be called before starting voice streaming listener
     * @param callback The callback that will receive signaling messages
     */
    external fun setVoiceSignalingCallback(callback: VoiceSignalingCallback)

    /**
     * Start voice streaming listener on port 9152 (v2.0)
     * Must be called before accepting or creating voice sessions
     * Runs in background and accepts incoming voice connections
     */
    external fun startVoiceStreamingServer()

    /**
     * Create outgoing voice session to peer's voice .onion with multiple circuits (v2.0)
     * Connects to peer's voice hidden service on port 9152
     * @param callId Unique call ID (UUID string)
     * @param peerVoiceOnion Peer's voice .onion address
     * @param numCircuits Number of parallel Tor circuits to create (typically 3)
     * @return True if session created successfully
     */
    external fun createVoiceSession(callId: String, peerVoiceOnion: String, numCircuits: Int): Boolean

    /**
     * Send audio packet to peer in active voice session on specific circuit (v2.0)
     * Audio data should be Opus-encoded
     * @param callId Call ID for this session
     * @param sequence Packet sequence number
     * @param timestamp Timestamp in milliseconds since call start
     * @param audioData Opus-encoded audio bytes
     * @param circuitIndex Which circuit to use (0 to numCircuits-1)
     * @param ptype Packet type: 0x01=AUDIO, 0x02=CONTROL
     * @return True if packet sent successfully
     */
    external fun sendAudioPacket(
        callId: String,
        sequence: Int,
        timestamp: Long,
        audioData: ByteArray,
        circuitIndex: Int,
        ptype: Int
    ): Boolean

    /**
     * End voice session and close connection (v2.0)
     * @param callId Call ID to end
     */
    external fun endVoiceSession(callId: String)

    /**
     * Get number of active voice sessions (v2.0)
     * @return Count of active voice streaming sessions
     */
    external fun getActiveVoiceSessions(): Int

    /**
     * Rebuild a specific voice circuit (close and reconnect with fresh Tor path)
     * When a circuit has persistent packet loss, this closes it and creates a new one
     * with incremented rebuild_epoch, forcing Tor to select a different relay path
     * @param callId Active call session ID
     * @param circuitIndex Circuit to rebuild (0-2)
     * @param rebuildEpoch Incremented counter (forces fresh SOCKS5 isolation)
     * @return True if rebuild succeeded, false if failed
     */
    external fun rebuildVoiceCircuit(
        callId: String,
        circuitIndex: Int,
        rebuildEpoch: Int
    ): Boolean

    /**
     * Check if a connection is still alive and responsive
     * @param connectionId The connection ID to check
     * @return True if connection is alive and can send/receive data
     */
    external fun isConnectionAlive(connectionId: Long): Boolean

    /**
     * Send encrypted Pong response back to a pending connection and receive the message
     * @param connectionId The connection ID extracted from pollIncomingPing
     * @param encryptedPongBytes The encrypted Pong token bytes (from respondToPing)
     * @return The encrypted message bytes sent by the sender, or null on error/timeout
     */
    external fun sendPongBytes(connectionId: Long, encryptedPongBytes: ByteArray): ByteArray?

    /**
     * Send encrypted Pong over a NEW connection to sender's .onion address
     * Used when original connection has closed (e.g., downloading message hours later)
     * @param senderOnionAddress The sender's .onion address
     * @param encryptedPongBytes The encrypted Pong token bytes (from respondToPing)
     * @return True if Pong sent successfully
     */
    external fun sendPongToNewConnection(senderOnionAddress: String, encryptedPongBytes: ByteArray): Boolean

    /**
     * Send encrypted Pong to sender's Pong listener (port 9152)
     * Used for delayed downloads - sends pong to sender's listening port
     * @param senderOnionAddress The sender's .onion address
     * @param encryptedPongBytes The encrypted Pong token bytes (from respondToPing)
     * @return True if Pong sent successfully to listener
     */
    external fun sendPongToListener(senderOnionAddress: String, encryptedPongBytes: ByteArray): Boolean

    /**
     * Decrypt an incoming encrypted Ping token and store it
     * Wire format: [Sender X25519 Public Key - 32 bytes][Encrypted Ping Token]
     * @param encryptedPingWire The encrypted wire message from pollIncomingPing
     * @return Ping ID (String) to pass to respondToPing, or null on failure
     */
    external fun decryptIncomingPing(encryptedPingWire: ByteArray): String?

    /**
     * Get the sender's Ed25519 public key from a stored Ping
     * @param pingId The Ping ID from decryptIncomingPing
     * @return Sender's Ed25519 public key (32 bytes), or null if not found
     */
    external fun getPingSenderPublicKey(pingId: String): ByteArray?

    /**
     * Decrypt an incoming encrypted Pong token and store it
     * Wire format: [Sender X25519 Public Key - 32 bytes][Encrypted Pong Token]
     * @param encryptedPongWire The encrypted wire message
     * @return Ping ID (String) that the Pong is responding to, or null on failure
     */
    external fun decryptIncomingPong(encryptedPongWire: ByteArray): String?

    // ==================== PING-PONG PROTOCOL ====================

    /**
     * Send an encrypted Ping token to a recipient
     * @param recipientEd25519PublicKey The recipient's Ed25519 public key (for signature verification)
     * @param recipientX25519PublicKey The recipient's X25519 public key (for encryption)
     * @param recipientOnion The recipient's .onion address
     * @param encryptedMessage The encrypted message to send after Pong
     * @param messageTypeByte The message type (0x03 = TEXT, 0x04 = VOICE)
     * @param pingId The ping ID (hex-encoded 24-byte nonce) - generated once in Kotlin, never changes
     * @param pingTimestamp The timestamp when ping was created (epoch millis) - also from Kotlin
     * @return JSON string: {"pingId":"...","wireBytes":"..."} for tracking and retry
     */
    external fun sendPing(recipientEd25519PublicKey: ByteArray, recipientX25519PublicKey: ByteArray, recipientOnion: String, encryptedMessage: ByteArray, messageTypeByte: Byte, pingId: String, pingTimestamp: Long): String

    /**
     * Preflight Tor SOCKS5 connect to a peer onion/port before sending payload.
     * Returns JSON:
     * {"ok":true,"onion":"...","port":9150,"latencyMs":123,"bootstrap":100,"circuits":1}
     * or
     * {"ok":false,"onion":"...","port":9150,"error":"...","bootstrap":100,"circuits":1}
     */
    external fun torPreflightConnect(onion: String, port: Int, timeoutMs: Int): String

    /**
     * Resend a Ping using stored wire bytes (for retry without regenerating nonce)
     * This prevents ghost pings by ensuring retries use the SAME Ping ID
     * @param wireBytesBase64 Base64-encoded encrypted Ping wire bytes from sendPing response
     * @param recipientOnion The recipient's .onion address
     * @return True if sent successfully
     */
    external fun resendPingWithWireBytes(wireBytesBase64: String, recipientOnion: String): Boolean

    /**
     * Wait for a Pong response
     * @param pingId The Ping ID returned from sendPing
     * @param timeoutSeconds Timeout in seconds
     * @return True if Pong received and authenticated
     */
    external fun waitForPong(pingId: String, timeoutSeconds: Int): Boolean

    /**
     * Check if a Pong has been received (non-blocking)
     * @param pingId The Ping ID to check
     * @return True if Pong has been received and is waiting
     */
    external fun pollForPong(pingId: String): Boolean

    /**
     * Remove Pong session after message blob is sent
     * Call this immediately after successfully sending message to prevent memory leak
     * @param pingId The Ping ID associated with the Pong
     */
    external fun removePongSession(pingId: String)

    /**
     * Remove Ping session after Pong is sent
     * Call this immediately after successfully sending Pong to prevent memory leak
     * @param pingId The Ping ID
     */
    external fun removePingSession(pingId: String)

    /**
     * Remove ACK session after processing
     * Call this immediately after processing ACK to prevent memory leak
     * @param itemId The Ping ID or Message ID that was acknowledged
     */
    external fun removeAckSession(itemId: String)

    /**
     * Clean up expired Ping/Pong/ACK sessions (older than 5 minutes)
     * Call this periodically as a safety net for orphaned entries from crashes
     */
    external fun cleanupExpiredSessions()

    /**
     * Send encrypted message blob after Pong is received.
     * When pingIdHex is non-empty, Rust prepends the pingId to the wire so the
     * receiver can correlate the blob to the exact pending ping. Legacy callers
     * may pass an empty pingIdHex and keep the older wire layout.
     * @param recipientOnion The recipient's .onion address
     * @param encryptedMessage The encrypted message bytes
     * @param messageTypeByte The message type (0x03 = TEXT, 0x04 = VOICE)
     * @param pingIdHex The related pingId in hex, or empty string for legacy/untracked blobs
     * @return True if message sent successfully
     */
    external fun sendMessageBlob(
        recipientOnion: String,
        encryptedMessage: ByteArray,
        messageTypeByte: Byte,
        pingIdHex: String = ""
    ): Boolean

    /**
     * Fast Mode: Send message directly without PING/PONG handshake.
     * Sends the encrypted message and waits up to 30s for ACK on the same connection.
     * Used for small payloads (TEXT, STICKER, REACTION).
     *
     * @return JSON string: {"success":true/false, "ackReceived":true/false}
     */
    external fun sendMessageDirect(
        recipientOnion: String,
        encryptedMessage: ByteArray,
        messageTypeByte: Byte,
        messageId: String,
        pingIdHex: String
    ): String?

    /**
     * Send call signaling message via HTTP POST to voice .onion
     * This bypasses the VOICE channel routing and sends directly to the voice streaming listener
     * @param voiceOnion Recipient's voice .onion address
     * @param senderX25519Pubkey Our X25519 public key (32 bytes) - included in wire format
     * @param encryptedMessage The encrypted call signaling message
     * @return True if HTTP POST successful (200 OK received)
     */
    external fun sendHttpToVoiceOnion(voiceOnion: String, senderX25519Pubkey: ByteArray, encryptedMessage: ByteArray): Boolean

    /**
     * Respond to an incoming Ping with a Pong
     * @param pingId The Ping ID from decryptIncomingPing
     * @param authenticated Whether user successfully authenticated
     * @param deviceProtection Whether receiver used Device Protection mode (M5 timing mitigation)
     * @return Encrypted Pong wire message to send via sendPongBytes, or null if denied
     */
    external fun respondToPing(pingId: String, authenticated: Boolean, deviceProtection: Boolean = false): ByteArray?

    /**
     * Send a "tap" (presence notification) to a contact
     * Tap tells the contact "I'm online now, retry any pending operations"
     * @param recipientEd25519PublicKey Recipient's Ed25519 public key (32 bytes)
     * @param recipientX25519PublicKey Recipient's X25519 public key (32 bytes)
     * @param recipientOnion Recipient's .onion address
     * @return True if tap sent successfully
     */
    external fun sendTap(
        recipientEd25519PublicKey: ByteArray,
        recipientX25519PublicKey: ByteArray,
        recipientOnion: String
    ): Boolean

    /**
     * Send a friend request notification to a contact (fire-and-forget)
     * Friend requests contain minimal info (username + IPFS CID) for privacy
     * Recipient must enter PIN to download full contact card from IPFS
     * @param recipientOnion Recipient's .onion address
     * @param encryptedFriendRequest Pre-encrypted friend request data (with wire type byte 0x07)
     * @return True if friend request sent successfully
     */
    external fun sendFriendRequest(
        recipientOnion: String,
        encryptedFriendRequest: ByteArray
    ): Boolean

    /**
     * Send friend request accepted notification via Tor
     * Notifies the original requester that you've accepted their friend request
     * @param recipientOnion Recipient's .onion address
     * @param encryptedAcceptance Pre-encrypted acceptance notification (with wire type byte 0x08)
     * @return True if notification sent successfully
     */
    external fun sendFriendRequestAccepted(
        recipientOnion: String,
        encryptedAcceptance: ByteArray
    ): Boolean

    /** One bounded native attempt. Room/WorkManager owns all retry timing. */
    private external fun sendFriendRequestResult(
        recipientOnion: String,
        encryptedFriendRequest: ByteArray,
        operationId: String
    ): Int

    /** One bounded Phase 2/3 attempt. Room/WorkManager owns all retry timing. */
    private external fun sendFriendRequestAcceptedResult(
        recipientOnion: String,
        encryptedAcceptance: ByteArray,
        operationId: String
    ): Int

    external fun cancelFriendRequestOperation(operationId: String)

    fun sendFriendRequestTyped(
        recipientOnion: String,
        encryptedFriendRequest: ByteArray,
        operationId: String
    ): FriendRequestSendResult = FriendRequestSendResult.fromCode(
        sendFriendRequestResult(recipientOnion, encryptedFriendRequest, operationId)
    )

    fun sendFriendRequestAcceptedTyped(
        recipientOnion: String,
        encryptedAcceptance: ByteArray,
        operationId: String
    ): FriendRequestSendResult = FriendRequestSendResult.fromCode(
        sendFriendRequestAcceptedResult(recipientOnion, encryptedAcceptance, operationId)
    )

    /**
     * Poll for an incoming tap (non-blocking)
     * Wire format from sender: [Sender X25519 Public Key - 32 bytes][Encrypted Tap]
     * @return Tap wire message bytes, or null if no tap available
     */
    external fun pollIncomingTap(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for a Tap. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollIncomingTapBlocking(): ByteArray?

    /**
     * Poll for an incoming friend request (non-blocking)
     * Wire protocol messages (0x07 FRIEND_REQUEST or 0x08 FRIEND_REQUEST_ACCEPTED)
     * Returns raw encrypted bytes - Kotlin will decrypt based on message type
     * @return Raw encrypted friend request bytes, or null if no request available
     */
    external fun pollFriendRequest(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for a FriendRequest. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollFriendRequestBlocking(): ByteArray?

    /**
     * Decrypt an incoming tap and get sender's Ed25519 public key
     * @param tapWire The tap wire message from pollIncomingTap
     * @return Sender's Ed25519 public key (32 bytes), or null if decryption fails
     */
    external fun decryptIncomingTap(tapWire: ByteArray): ByteArray?

    /**
     * Poll for an incoming pong (non-blocking)
     * Wire format from recipient: [Recipient X25519 Public Key - 32 bytes][Encrypted Pong]
     * @return Pong wire message bytes, or null if no pong available
     */
    external fun pollIncomingPong(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for a Pong. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollIncomingPongBlocking(): ByteArray?

    /**
     * Decrypt incoming pong from listener and store in GLOBAL_PONG_SESSIONS
     * Wire format: [Recipient X25519 Public Key - 32 bytes][Encrypted Pong]
     * @param pongWire The encrypted pong wire message from pollIncomingPong
     * @return True if decryption and storage succeeded
     */
    external fun decryptAndStorePongFromListener(pongWire: ByteArray): Boolean

    /**
     * Decrypt incoming pong from listener and return ping_id for PONG_ACK sending
     * Wire format: [Recipient X25519 Public Key - 32 bytes][Encrypted Pong]
     * @param pongWire The encrypted pong wire message from pollIncomingPong
     * @return ping_id as String, or null on failure
     */
    external fun decryptPongAndGetPingId(pongWire: ByteArray): String?

    // ==================== DELIVERY ACK (CONFIRMATION) ====================

    /**
     * Send a delivery ACK (confirmation) to recipient
     * @param itemId The ping_id, message_id, tap_nonce, or pong_nonce being acknowledged
     * @param ackType "PING_ACK", "MESSAGE_ACK", "TAP_ACK", or "PONG_ACK"
     * @param recipientEd25519Pubkey Recipient's Ed25519 signing public key (32 bytes)
     * @param recipientX25519Pubkey Recipient's X25519 encryption public key (32 bytes)
     * @param recipientOnion Recipient's .onion address
     * @return True if ACK was sent successfully
     */
    external fun sendDeliveryAck(
        itemId: String,
        ackType: String,
        recipientEd25519Pubkey: ByteArray,
        recipientX25519Pubkey: ByteArray,
        recipientOnion: String
    ): Boolean

    /**
     * Send ACK on an existing connection (instant reply, C-Tor era)
     */
    external fun sendAckOnConnection(
        connectionId: Long,
        itemId: String,
        ackType: String,
        recipientX25519Pubkey: ByteArray
    ): Boolean

    /**
     * Send ACK on the SAME Arti DataStream the message arrived on (instant, no circuit setup).
     * Returns true on success; false if stream was already dropped/stale.
     * Caller should fall back to sendDeliveryAck on failure.
     */
    external fun sendAckOnArtiStream(
        connId: Long,
        itemId: String,
        ackType: String,
        recipientX25519Pubkey: ByteArray
    ): Boolean

    /**
     * Initialize the ACK routing channel used by the main messaging listener.
     * ACK frames are delivered on the messaging hidden service path; this call
     * just ensures the internal channel exists and is safe to poll.
     * @param port Requested port (kept for compatibility; routed via main listener)
     * @return True if the ACK channel is ready
     */
    external fun startAckListener(port: Int): Boolean

    /**
     * Poll for an incoming ACK (non-blocking)
     * Wire format from sender: [Sender X25519 Public Key - 32 bytes][Encrypted ACK]
     * @return ACK wire message bytes, or null if no ACK available
     */
    external fun pollIncomingAck(): ByteArray?

    /** Blocking variant — blocks up to 5s waiting for an ACK. Use from Dispatchers.IO only. */
    @JvmStatic
    external fun pollIncomingAckBlocking(): ByteArray?

    /**
     * Decrypt incoming ACK from listener and store in GLOBAL_ACK_SESSIONS
     * Wire format: [Sender X25519 Public Key - 32 bytes][Encrypted ACK]
     * @param ackWire The encrypted ACK wire message from pollIncomingAck
     * @return JSON string with item_id and ack_type: {"item_id":"...","ack_type":"PING_ACK|MESSAGE_ACK|TAP_ACK|PONG_ACK"}, or null if failed
     */
    external fun decryptAndStoreAckFromListener(ackWire: ByteArray): String?

    // ==================== NLx402 PAYMENT PROTOCOL ====================

    /**
     * Create a payment quote for NLx402 protocol
     * @param recipient Recipient wallet address
     * @param amount Amount in smallest unit (lamports/zatoshis)
     * @param token Token type (SOL, USDC, etc.)
     * @param description Optional human-readable description (empty string for none)
     * @param senderHandle Optional sender's handle (empty string for none)
     * @param recipientHandle Optional recipient's handle (empty string for none)
     * @param expirySecs Quote expiration time in seconds (e.g., 86400 for 24 hours)
     * @return JSON string containing the quote
     */
    external fun createPaymentQuote(
        recipient: String,
        amount: Long,
        token: String,
        description: String,
        senderHandle: String,
        recipientHandle: String,
        expirySecs: Long
    ): String

    /**
     * Get the memo string for a payment quote (for embedding in transaction)
     * @param quoteJson The quote JSON from createPaymentQuote
     * @return Memo string to embed in transaction (format: "NLx402:hash")
     */
    external fun getQuoteMemo(quoteJson: String): String

    /**
     * Verify a payment against a quote
     * Checks memo hash, amount, recipient, and token match
     * NOTE: Replay protection (tx signature checking) should be done in Kotlin with local DB
     * @param quoteJson The quote JSON to verify against
     * @param txMemo Transaction memo containing the quote hash
     * @param txAmount Amount sent in the transaction (in smallest unit)
     * @param txRecipient Recipient address in the transaction
     * @param txToken Token type in the transaction
     * @return True if payment is valid
     */
    external fun verifyPayment(
        quoteJson: String,
        txMemo: String,
        txAmount: Long,
        txRecipient: String,
        txToken: String
    ): Boolean

    /**
     * Check if a quote has expired
     * @param quoteJson The quote JSON to check
     * @return True if the quote has expired
     */
    external fun isQuoteExpired(quoteJson: String): Boolean

    /**
     * Extract quote hash from a transaction memo
     * @param memo Transaction memo string
     * @return The quote hash hex string, or empty string if memo is not valid NLx402 format
     */
    external fun extractQuoteHashFromMemo(memo: String): String

    /**
     * Get the NLx402 protocol version
     * @return Version string (e.g., "1.0.0")
     */
    external fun getNLx402Version(): String

    // ==================== SHADOWWIRE ZK RANGE PROOFS ====================

    /**
     * Result of generating a Bulletproof range proof
     * @param proofBytes The serialized range proof (~672 bytes)
     * @param commitment The 32-byte Pedersen commitment to the amount
     * @param blindingFactor The 32-byte blinding factor
     */
    data class RangeProofResult(
        val proofBytes: ByteArray,
        val commitment: ByteArray,
        val blindingFactor: ByteArray
    )

    /**
     * Generate a Bulletproof range proof for private transfers.
     * Proves amount is in range [0, 2^bitLength) without revealing it.
     *
     * @param amount Amount in lamports (must be >= 0)
     * @param bitLength Range bit length (8, 16, 32, or 64)
     * @return Raw packed bytes: [4-byte proof_len BE][proof][32-byte commitment][32-byte blinding]
     */
    private external fun generateRangeProof(amount: Long, bitLength: Int): ByteArray

    /**
     * Verify a Bulletproof range proof
     * @param proofBytes The serialized range proof
     * @param commitment The 32-byte Pedersen commitment
     * @param bitLength Range bit length (8, 16, 32, or 64)
     * @return True if proof is valid
     */
    external fun verifyRangeProof(proofBytes: ByteArray, commitment: ByteArray, bitLength: Int): Boolean

    /**
     * Generate and parse a Bulletproof range proof for private transfers.
     * Kotlin wrapper that unpacks the raw JNI result into a structured object.
     *
     * @param amount Amount in lamports
     * @param bitLength Range bit length (default 64 for full u64 range)
     * @return RangeProofResult with proof, commitment, and blinding factor
     */
    fun generateRangeProofParsed(amount: Long, bitLength: Int = 64): RangeProofResult {
        val raw = generateRangeProof(amount, bitLength)
        // Unpack: [4-byte proof_len BE][proof_bytes][32-byte commitment][32-byte blinding]
        val proofLen = ((raw[0].toInt() and 0xFF) shl 24) or
                ((raw[1].toInt() and 0xFF) shl 16) or
                ((raw[2].toInt() and 0xFF) shl 8) or
                (raw[3].toInt() and 0xFF)
        val proofBytes = raw.copyOfRange(4, 4 + proofLen)
        val commitment = raw.copyOfRange(4 + proofLen, 4 + proofLen + 32)
        val blindingFactor = raw.copyOfRange(4 + proofLen + 32, 4 + proofLen + 64)
        return RangeProofResult(proofBytes, commitment, blindingFactor)
    }

    // ==================== STRESS TEST & DEBUG METRICS ====================

    /**
     * Get all debug counters as JSON string
     * Returns error categorization, session leaks, MESSAGE_TX drops, listener thrashing
     * @return JSON string with all counters
     */
    external fun getDebugCountersJson(): String

    /**
     * Get current Pong session count (session leak detector)
     * @return Number of active Pong sessions
     */
    external fun getPongSessionCount(): Long

    /**
     * Get listener replaced count (thrashing indicator)
     * @return Number of times listener was replaced mid-run
     */
    external fun getListenerReplacedCount(): Long

    /**
     * Get MESSAGE_TX drop count (initialization race indicator)
     * @return Number of messages dropped due to channel not initialized
     */
    external fun getMessageTxDropCount(): Long

    /**
     * Reset all debug counters (dev-only, for fast iteration)
     */
    external fun resetDebugCounters()

    // ==================== CRDT GROUP OPERATIONS ====================

    /**
     * Rebuild group state from serialized ops (call on app startup / opening a group).
     * serializedOpsBytes is length-prefixed: [4-byte BE len][op bytes]...
     * @return true on success, false on error
     */
    external fun crdtLoadGroup(groupIdHex: String, serializedOpsBytes: ByteArray): Boolean

    /**
     * Free group state from memory (off-screen / low-memory).
     */
    external fun crdtUnloadGroup(groupIdHex: String)

    /**
     * Apply batch of received ops to a group. Ops must already be signed.
     *
     * `selfPubkeyHex` is the caller's Ed25519 identity (64 hex chars). Used to
     * count MsgAdd ops authored by others vs by this user, so notification/
     * badge logic can suppress self-echo. Pass an empty string to disable
     * self filtering (every applied MsgAdd will count as "from others").
     *
     * @return JSON: {"applied": N, "rejected": N, "applied_messages": N,
     *               "applied_messages_from_others": N, "limit_status": "Ok|..."}
     */
    external fun crdtApplyOps(
        groupIdHex: String,
        serializedOpsBytes: ByteArray,
        selfPubkeyHex: String
    ): String

    /**
     * Create a signed op, apply it locally, and return JSON with serialized bytes + metadata.
     * @return JSON: {"op_bytes_b64": "...", "op_id": "...", "op_type": "...", "lamport": N, "msg_id_hex": "..."}
     */
    external fun crdtCreateOp(
        groupIdHex: String,
        opTypeStr: String,
        paramsJson: String,
        authorPubkey: ByteArray,
        authorPrivkey: ByteArray
    ): String

    /**
     * Query derived state for a loaded group.
     * queryType: "members", "messages", "messages_after", "metadata", "heads", "state_hash", "limit_status"
     * @return JSON (varies by queryType)
     */
    external fun crdtQuery(groupIdHex: String, queryType: String, paramsJson: String): String

    /**
     * Derive a CRDT DeviceID from an Ed25519 public key.
     * Returns 32-char hex (BLAKE3(pubkey)[..16]). Empty/null on error.
     */
    external fun crdtDeriveDeviceId(pubkeyBytes: ByteArray): String?

    // ==================== CRDT GROUP SYNC (Phase 6) ====================
    //
    // All sync entrypoints return a JSON action array that the caller must
    // execute in order:
    //   [{"type":"SendFrame","wireType":51,"bytesB64":"..."},
    //    {"type":"PersistOps","opsBytesB64":"..."},
    //    {"type":"CloseSession","reason":"Normal"},
    //    {"type":"Error","kind":"GlobalCapReached"}]
    //
    // Wire types (decimal): 51=HELLO 52=REQUEST 53=CHUNK 54=ACK
    //
    // Reentrancy: `syncBackendComputeDelta` (the Rust→Kotlin callback) is
    // invoked synchronously from inside `crdtSyncProcessFrame` and MUST NOT
    // call any other crdtSync* function — doing so deadlocks the manager.

    /**
     * Initialize the SyncManager with the local device's Ed25519 public key.
     * Rust derives the DeviceID via BLAKE3. Idempotent — replaces any prior
     * manager and aborts its in-flight sessions.
     */
    external fun crdtSyncInit(localPubkeyBytes: ByteArray): Boolean

    /** Start an outbound (Initiator) sync session. */
    external fun crdtSyncBuildHello(
        groupIdHex: String,
        peerDeviceIdHex: String,
        headsJson: String,
        bloomB64: String,
        bloomK: Int,
        bloomN: Int,
        sessionId: Long,
        nowMs: Long
    ): String

    /**
     * Process an inbound transport frame. `wireType` is the Tor byte
     * (0x31..0x34). `bodyBytes` is the bincode body (no transport envelope,
     * no signature — those are validated by the transport layer).
     */
    external fun crdtSyncProcessFrame(
        peerDeviceIdHex: String,
        wireType: Int,
        bodyBytes: ByteArray,
        nowMs: Long
    ): String

    /** Periodic timeout sweep. Caller invokes periodically (e.g. every 60s). */
    external fun crdtSyncTick(nowMs: Long): String

    /** Observability snapshot. Returns a JSON array of SessionInfo objects. */
    external fun crdtSyncListSessions(): String

    /** Abort all sessions for a group (e.g. on group deletion). */
    external fun crdtSyncAbortGroup(groupIdHex: String): String

    /**
     * Rust→Kotlin callback for op-log delta queries. Called from inside
     * `crdtSyncProcessFrame` whenever an inbound HELLO triggers Responder
     * construction. MUST NOT call any crdtSync* function (would deadlock
     * the manager mutex).
     *
     * @param headsJson `{"<deviceHex>": <lamport>, ...}` — peer's per-author
     *                  lamport ceiling (peer claims to have everything <=).
     * @param bloomB64  Base64-encoded bloom filter of OpIDs the peer has.
     *                  Empty string when no bloom is in use.
     * @param bloomK    Number of hash functions the peer used (0 if no bloom).
     * @return Length-prefixed packed ops: [4-byte BE len][op bytes]...
     *         Empty byte[] on error or no delta.
     */
    @JvmStatic
    fun syncBackendComputeDelta(
        groupIdHex: String,
        headsJson: String,
        bloomB64: String,
        bloomK: Int
    ): ByteArray {
        return com.securelegion.services.CrdtGroupManager
            .computeDeltaForSync(groupIdHex, headsJson, bloomB64, bloomK)
    }

    // ==================== XCHACHA20 SYMMETRIC ENCRYPTION ====================

    /**
     * Encrypt plaintext with XChaCha20-Poly1305.
     * @param plaintext Data to encrypt
     * @param key 32-byte encryption key
     * @param nonce 24-byte nonce
     * @return Ciphertext with Poly1305 authentication tag appended
     */
    external fun xchacha20Encrypt(plaintext: ByteArray, key: ByteArray, nonce: ByteArray): ByteArray

    /**
     * Decrypt ciphertext with XChaCha20-Poly1305.
     * @param ciphertext Data to decrypt (includes Poly1305 tag)
     * @param key 32-byte encryption key
     * @param nonce 24-byte nonce
     * @return Decrypted plaintext, or null on authentication failure
     */
    external fun xchacha20Decrypt(ciphertext: ByteArray, key: ByteArray, nonce: ByteArray): ByteArray?

    // ==================== CONTACT LIST SYNC (0x80/0x81/0x82) ====================
    // Binary backup-mesh protocol — see CONTACT_LIST_SYNC_PROTOCOL.md at repo root.
    // All sends are blocking; expect them to take up to ~60s over Tor with retries.

    /**
     * Send a CONTACT_LIST_PUSH (0x82) frame to a friend's messaging .onion.
     * Used on friend-add and on every mutation of our own contact list.
     * @param recipientOnion friend's messaging .onion (without port)
     * @param cid our own deterministic contact-list CID
     * @param blob AES-256-GCM encrypted contact list (seed-derived PIN)
     * @return 1 on success, 0 on failure
     */
    external fun sendContactListPush(recipientOnion: String, cid: String, blob: ByteArray): Int

    /**
     * Send a CONTACT_LIST_REQUEST (0x80) frame — "send me the blob at CID X".
     * Used during recovery on a new device.
     * @param recipientOnion friend's messaging .onion (without port)
     * @param cid CID we want back (normally OUR own CID during recovery)
     * @return 1 on success, 0 on failure
     */
    external fun sendContactListRequest(recipientOnion: String, cid: String): Int

    /**
     * Send a CONTACT_LIST_RESPONSE (0x81) frame — reply to a REQUEST.
     * Empty `blob` = NACK (we don't hold that CID / not authorized).
     * @param recipientOnion original requester's messaging .onion
     * @param cid CID being returned
     * @param blob the encrypted contact-list blob, or empty bytes for NACK
     * @return 1 on success, 0 on failure
     */
    external fun sendContactListResponse(recipientOnion: String, cid: String, blob: ByteArray): Int

    /**
     * Poll the inbound contact-list queue. Returns null if empty.
     * Serialized layout (caller must unpack):
     *   [type:1][sender_pk:32][timestamp:8 BE][cid_len:2 BE][cid:N][blob_len:4 BE][blob:M]
     * The signature has already been verified by Rust — caller only does authorization.
     */
    external fun pollContactListFrame(): ByteArray?

    /**
     * Current depth of the inbound queue (diagnostic / backpressure signal).
     */
    external fun contactListInboundQueueLen(): Int

    // ==================== HELPER FUNCTIONS ====================

    /**
     * Check if the Rust library loaded successfully
     */
    fun isLibraryLoaded(): Boolean {
        return try {
            // Try to call a simple native method
            initializeTor()
            true
        } catch (e: UnsatisfiedLinkError) {
            false
        } catch (e: Exception) {
            false
        }
    }

    // ==================== WIRE FORMAT NORMALIZATION ====================

    // Message type constants (must match tor.rs)
    private const val MSG_TYPE_PING: Byte = 0x01
    private const val MSG_TYPE_PONG: Byte = 0x02
    private const val MSG_TYPE_TEXT: Byte = 0x03
    private const val MSG_TYPE_VOICE: Byte = 0x04
    private const val MSG_TYPE_TAP: Byte = 0x05
    private const val MSG_TYPE_DELIVERY_CONFIRMATION: Byte = 0x06
    private const val MSG_TYPE_FRIEND_REQUEST: Byte = 0x07
    private const val MSG_TYPE_FRIEND_REQUEST_ACCEPTED: Byte = 0x08
    private const val MSG_TYPE_IMAGE: Byte = 0x09
    private const val MSG_TYPE_PAYMENT_REQUEST: Byte = 0x0A.toByte()
    private const val MSG_TYPE_PAYMENT_SENT: Byte = 0x0B.toByte()
    private const val MSG_TYPE_PAYMENT_ACCEPTED: Byte = 0x0C.toByte()
    private const val MSG_TYPE_CALL_SIGNALING: Byte = 0x0D.toByte()
    private const val MSG_TYPE_STICKER: Byte = 0x0E.toByte()
    private const val MSG_TYPE_PROFILE_UPDATE: Byte = 0x0F.toByte()
    private const val MSG_TYPE_REACTION: Byte = 0x10.toByte()
    private const val MSG_TYPE_CRDT_OPS: Byte = 0x30.toByte()
    private const val MSG_TYPE_SYNC_HELLO: Byte = 0x31.toByte()
    private const val MSG_TYPE_SYNC_REQUEST: Byte = 0x32.toByte()
    private const val MSG_TYPE_SYNC_CHUNK: Byte = 0x33.toByte()
    private const val MSG_TYPE_SYNC_ACK: Byte = 0x34.toByte()
    private const val MSG_TYPE_ROUTING_UPDATE: Byte = 0x35.toByte()
    private const val MSG_TYPE_ROUTING_REQUEST: Byte = 0x36.toByte()
    private const val MSG_TYPE_CONTACT_LIST_REQUEST: Byte = 0x80.toByte()
    private const val MSG_TYPE_CONTACT_LIST_RESPONSE: Byte = 0x81.toByte()
    private const val MSG_TYPE_CONTACT_LIST_PUSH: Byte = 0x82.toByte()

    private val KNOWN_MESSAGE_TYPES = setOf(
        MSG_TYPE_PING,
        MSG_TYPE_PONG,
        MSG_TYPE_TEXT,
        MSG_TYPE_VOICE,
        MSG_TYPE_TAP,
        MSG_TYPE_DELIVERY_CONFIRMATION,
        MSG_TYPE_FRIEND_REQUEST,
        MSG_TYPE_FRIEND_REQUEST_ACCEPTED,
        MSG_TYPE_IMAGE,
        MSG_TYPE_PAYMENT_REQUEST,
        MSG_TYPE_PAYMENT_SENT,
        MSG_TYPE_PAYMENT_ACCEPTED,
        MSG_TYPE_CALL_SIGNALING,
        MSG_TYPE_STICKER,
        MSG_TYPE_PROFILE_UPDATE,
        MSG_TYPE_REACTION,
        MSG_TYPE_CRDT_OPS,
        MSG_TYPE_SYNC_HELLO,
        MSG_TYPE_SYNC_REQUEST,
        MSG_TYPE_SYNC_CHUNK,
        MSG_TYPE_SYNC_ACK,
        MSG_TYPE_ROUTING_UPDATE,
        MSG_TYPE_ROUTING_REQUEST,
        MSG_TYPE_CONTACT_LIST_REQUEST,
        MSG_TYPE_CONTACT_LIST_RESPONSE,
        MSG_TYPE_CONTACT_LIST_PUSH
    )

    /**
     * Check if the first byte is a known protocol message type
     * Used to detect legacy wire bytes missing type byte
     */
    private fun isKnownMessageType(typeByte: Byte): Boolean {
        return KNOWN_MESSAGE_TYPES.contains(typeByte)
    }

    /**
     * Normalize stored wire bytes by detecting and prepending missing type byte
     *
     * Legacy packets from older builds may be missing the type byte prefix.
     * This function migrates them to the new format: [type][pubkey32][ciphertext...]
     *
     * @param expectedType The message type this wire blob should have (based on context)
     * @param wireBytes The stored wire bytes (may or may not have type byte)
     * @return Normalized wire bytes with type byte at offset 0
     *
     * Example usage:
     * ```
     * // When loading stored PING from DB/SharedPrefs:
     * val normalizedWire = RustBridge.normalizeWireBytes(0x01, storedPingWire)
     *
     * // When loading stored ACK:
     * val normalizedWire = RustBridge.normalizeWireBytes(0x06, storedAckWire)
     * ```
     */
    fun normalizeWireBytes(expectedType: Byte, wireBytes: ByteArray): ByteArray {
        if (wireBytes.isEmpty()) {
            android.util.Log.w("RustBridge", "normalizeWireBytes: empty wire bytes")
            return wireBytes
        }

        val firstByte = wireBytes[0]
        val isTyped = isKnownMessageType(firstByte)

        return if (isTyped) {
            // Already has type byte, verify it matches expected
            if (firstByte != expectedType) {
                android.util.Log.w("RustBridge",
                    "normalizeWireBytes: type mismatch! expected=0x%02x, found=0x%02x (len=%d)"
                        .format(expectedType, firstByte, wireBytes.size))
            }
            wireBytes // Already typed, return as-is
        } else {
            // Legacy format without type byte - prepend expected type
            android.util.Log.i("RustBridge",
                "LEGACY_WIRE_MIGRATED: prepending type=0x%02x to %d-byte legacy wire blob"
                    .format(expectedType, wireBytes.size))
            byteArrayOf(expectedType) + wireBytes
        }
    }
}
