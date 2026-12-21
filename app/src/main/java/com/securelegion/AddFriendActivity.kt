package com.securelegion

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Bundle
import android.util.Log
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.securelegion.crypto.KeyManager
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.PendingFriendRequest as PendingFriendRequestEntity
import com.securelegion.design.Design
import com.securelegion.design.addFriendPanel
import com.securelegion.design.line
import com.securelegion.models.FriendInviteQr
import com.securelegion.services.FriendRequestEnvelope
import com.securelegion.services.FriendRequestRetryMigration
import com.securelegion.utils.ThemedToast
import com.securelegion.workers.FriendRequestWorker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Handles one contact invite. Incoming requests are managed in the Contacts tab. */
class AddFriendActivity : BaseActivity() {
    companion object {
        const val AUTO_SCAN = "AUTO_SCAN"
        const val AUTO_GALLERY = "AUTO_GALLERY"
        private const val TAG = "AddFriend"
        private const val FRIEND_RETRY_PREFS = "friend_request_retry_map"
    }

    private var sending = false
    private val scan = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) {
            handleScannedQrData(result.data?.getStringExtra("SCANNED_ADDRESS").orEmpty())
        } else {
            finish()
        }
    }

    private val photos = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) {
            finish()
        } else {
            lifecycleScope.launch {
                val content = try {
                    withContext(Dispatchers.IO) { readGalleryQr(uri) }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) { null }
                if (content == null) showOptions("No QR code found. Try another image.")
                else handleScannedQrData(content)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CoroutineScope(Dispatchers.IO).launch {
            FriendRequestRetryMigration.runIfNeeded(applicationContext)
        }
        FriendRequestWorker.schedulePeriodicSweep(applicationContext)
        showOptions()
        // The result registry restores an outstanding camera or photo request on rotation.
        if (savedInstanceState == null) {
            when {
                intent.getBooleanExtra(AUTO_SCAN, false) -> openCamera()
                intent.getBooleanExtra(AUTO_GALLERY, false) -> photos.launch("image/*")
            }
        }
    }

    private fun openCamera() {
        scan.launch(Intent(this, QRScannerActivity::class.java).putExtra(QRScannerActivity.FRIEND_INVITE, true))
    }

    private fun showOptions(error: String? = null) {
        setContentView(Design(this).addFriendPanel(
            close = { finish() },
            scan = ::openCamera,
            gallery = { photos.launch("image/*") },
            error = error
        ))
    }

    internal fun handleScannedQrData(data: String) {
        if (sending || isFinishing || isDestroyed) return
        val invite = try {
            FriendInviteQr.parse(data)
        } catch (e: FriendInviteQr.Invalid) {
            showOptions(e.reason)
            return
        }
        if (invite.onion.equals(KeyManager.getInstance(this).getFriendRequestOnion(), ignoreCase = true)) {
            showOptions("This is your own QR code. Scan a friend’s code instead.")
            return
        }
        sending = true
        with(Design(this)) {
            page(this@AddFriendActivity, "Add friend").line(text("Sending friend request…"))
        }
        initiateFriendRequest(invite)
    }

    private fun getExifRotation(uri: android.net.Uri): Int {
        return try {
            val exif = contentResolver.openInputStream(uri)?.use { android.media.ExifInterface(it) } ?: return 0
            when (exif.getAttributeInt(
                android.media.ExifInterface.TAG_ORIENTATION,
                android.media.ExifInterface.ORIENTATION_NORMAL
            )) {
                android.media.ExifInterface.ORIENTATION_ROTATE_90 -> 90
                android.media.ExifInterface.ORIENTATION_ROTATE_180 -> 180
                android.media.ExifInterface.ORIENTATION_ROTATE_270 -> 270
                else -> 0
            }
        } catch (_: Exception) {
            0
        }
    }

    /**
     * Rotate a bitmap by the given degrees. Returns the original if rotation is 0.
     */
    private fun rotateBitmap(bitmap: android.graphics.Bitmap, degrees: Int): android.graphics.Bitmap {
        if (degrees == 0) return bitmap
        val matrix = android.graphics.Matrix()
        matrix.postRotate(degrees.toFloat())
        return android.graphics.Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
    }

    internal fun readGalleryQr(uri: Uri): String? {
        val rotation = getExifRotation(uri)
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, options) }
        if (options.outWidth <= 0 || options.outHeight <= 0) return null
        options.inJustDecodeBounds = false
        while (maxOf(options.outWidth, options.outHeight) / options.inSampleSize.coerceAtLeast(1) > 2048) {
            options.inSampleSize = options.inSampleSize.coerceAtLeast(1) * 2
        }
        val bitmap = contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, options)
        } ?: return null
        try {
            val image = rotateBitmap(bitmap, rotation)
            try {
                val pixels = IntArray(image.width * image.height)
                image.getPixels(pixels, 0, image.width, 0, 0, image.width, image.height)
                val source = com.google.zxing.RGBLuminanceSource(image.width, image.height, pixels)
                val reader = com.google.zxing.qrcode.QRCodeReader()
                val hints = mapOf(com.google.zxing.DecodeHintType.TRY_HARDER to true)
                for (candidate in listOf(source, source.invert())) {
                    try {
                        val binary = com.google.zxing.BinaryBitmap(com.google.zxing.common.HybridBinarizer(candidate))
                        return reader.decode(binary, hints).text
                    } catch (_: com.google.zxing.ReaderException) {
                        reader.reset()
                    }
                }
                return null
            } finally { if (image !== bitmap) image.recycle() }
        } finally { bitmap.recycle() }
    }

    private fun initiateFriendRequest(invite: FriendInviteQr) {
        // Keep the durable retry record and its UI mapping together if this screen closes.
        CoroutineScope(Dispatchers.Main).launch {
            try {
                val sanitizedOnion = invite.onion
                val friendPin = invite.pin
                // Get YOUR info for Phase 1
                val keyManager = KeyManager.getInstance(this@AddFriendActivity)
                val ownDisplayName = keyManager.getUsername()
                    ?: throw Exception("Username not set")
                val ownFriendRequestOnion = keyManager.getFriendRequestOnion()
                    ?: throw Exception("Friend request .onion not set")
                val ownX25519PublicKey = keyManager.getEncryptionPublicKey()
                val ownKyberPublicKey = keyManager.getKyberPublicKey()

                // Build Phase 1 payload (minimal public info + Kyber key for quantum resistance)
                val phase1UnsignedJson = org.json.JSONObject().apply {
                    put("username", ownDisplayName)
                    put("friend_request_onion", ownFriendRequestOnion)
                    put("x25519_public_key", android.util.Base64.encodeToString(ownX25519PublicKey, android.util.Base64.NO_WRAP))
                    put("kyber_public_key", android.util.Base64.encodeToString(ownKyberPublicKey, android.util.Base64.NO_WRAP))
                    put("phase", 1)
                }.toString()

                // Sign Phase 1 with our Ed25519 key (defense-in-depth against .onion MitM)
                val ownSigningKey = keyManager.getSigningKeyBytes()
                val ownSigningPublicKey = keyManager.getSigningPublicKey()
                val phase1Signature = com.securelegion.crypto.RustBridge.signData(
                    phase1UnsignedJson.toByteArray(Charsets.UTF_8),
                    ownSigningKey
                )

                // Add signature, signing public key, and exact signed bytes to payload
                val phase1Payload = org.json.JSONObject(phase1UnsignedJson).apply {
                    put("ed25519_public_key", android.util.Base64.encodeToString(ownSigningPublicKey, android.util.Base64.NO_WRAP))
                    put("signature", android.util.Base64.encodeToString(phase1Signature, android.util.Base64.NO_WRAP))
                    put("signed_payload", android.util.Base64.encodeToString(phase1UnsignedJson.toByteArray(Charsets.UTF_8), android.util.Base64.NO_WRAP))
                }.toString()

                Log.d(TAG, "Phase 1 payload signed with Ed25519")

                // Build sender's full ContactCard JSON for the v2 envelope
                val ownContactPin = keyManager.getContactPin() ?: ""
                val ownMessagingOnion = keyManager.getMessagingOnion() ?: ""
                val ownVoiceOnion = keyManager.getVoiceOnion().takeUnless { it.isNullOrBlank() } ?: ""
                val ownInviteToken = keyManager.getInviteToken() ?: keyManager.generateAndStoreInviteToken()
                val ownSolanaPublicKey = keyManager.getSolanaPublicKey()
                val ownSolanaAddress = keyManager.getSolanaAddress()
                val ownIpfsCid = keyManager.getIPFSCID() ?: ""
                val senderCard = com.securelegion.models.ContactCard(
                    displayName = ownDisplayName,
                    solanaPublicKey = ownSolanaPublicKey,
                    x25519PublicKey = ownX25519PublicKey,
                    kyberPublicKey = ownKyberPublicKey,
                    solanaAddress = ownSolanaAddress,
                    friendRequestOnion = ownFriendRequestOnion,
                    messagingOnion = ownMessagingOnion,
                    voiceOnion = ownVoiceOnion,
                    contactPin = ownContactPin,
                    inviteToken = ownInviteToken,
                    ipfsCid = ownIpfsCid,
                    timestamp = System.currentTimeMillis() / 1000
                )
                val senderCardJson = senderCard.toJson()

                val envelopeJson = FriendRequestEnvelope.build(
                    recipientInviteToken = invite.token,
                    senderCardJson = senderCardJson
                )

                // Encrypt the v2 envelope with PIN
                val cardManager = com.securelegion.services.ContactCardManager(this@AddFriendActivity)
                val encryptedPhase1 = withContext(Dispatchers.IO) {
                    cardManager.encryptWithPin(envelopeJson, friendPin)
                }

                Log.d(TAG, "Encrypted Phase 1 payload: ${encryptedPhase1.size} bytes")

                // Save as "sending" immediately — background worker will update to pending/failed
                val requestId = java.util.UUID.randomUUID().toString()
                val pendingRequest = com.securelegion.models.PendingFriendRequest(
                    displayName = invite.username ?: "Pending Friend",
                    ipfsCid = sanitizedOnion,
                    direction = com.securelegion.models.PendingFriendRequest.DIRECTION_OUTGOING,
                    status = com.securelegion.models.PendingFriendRequest.STATUS_SENDING,
                    timestamp = System.currentTimeMillis(),
                    contactCardJson = phase1Payload,
                    id = requestId
                )
                val retryDbId = persistPhase1RetryRecord(
                    uiRequestId = requestId,
                    recipientOnion = sanitizedOnion,
                    recipientPin = friendPin,
                    phase1Payload = envelopeJson
                )
                try {
                    savePendingFriendRequest(pendingRequest)
                } catch (e: Exception) {
                    try {
                        rollbackRetryRecord(requestId, retryDbId)
                    } catch (rollbackError: Exception) {
                        e.addSuppressed(rollbackError)
                    }
                    throw e
                }

                com.securelegion.services.TorService.sendFriendRequestInBackground(
                    requestId, sanitizedOnion, encryptedPhase1, applicationContext
                )
                if (!isFinishing && !isDestroyed) {
                    ThemedToast.show(this@AddFriendActivity, "Sending friend request…")
                    startActivity(Intent(this@AddFriendActivity, MainActivity::class.java).apply {
                        flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                        putExtra("SHOW_REQUESTS_TAB", true)
                    })
                    finish()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Could not queue friend request")
                sending = false
                if (!isFinishing && !isDestroyed) showOptions("Couldn’t send the request. Try scanning again.")
            }
        }
    }

    private fun savePendingFriendRequest(request: com.securelegion.models.PendingFriendRequest) {
        synchronized(com.securelegion.services.TorService.pendingRequestPrefsLock) {
            val prefs = getSharedPreferences("friend_requests", Context.MODE_PRIVATE)
            val pendingRequestsSet = prefs
                .getStringSet("pending_requests_v2", emptySet())
                ?.toSet()
                ?: emptySet()

            // Remove any existing request to the same recipient+direction (prevents duplicates on resend)
            val newSet = mutableSetOf<String>()
            for (existingJson in pendingRequestsSet) {
                try {
                    val existing = com.securelegion.models.PendingFriendRequest.fromJson(existingJson)
                    if (existing.ipfsCid != request.ipfsCid || existing.direction != request.direction) {
                        newSet.add(existingJson)
                    }
                } catch (e: Exception) {
                    newSet.add(existingJson)
                }
            }
            newSet.add(request.toJson())

            check(
                prefs.edit()
                    .putStringSet("pending_requests_v2", newSet)
                    .commit()
            ) { "Failed to commit pending friend request ${request.id}" }
        }

        // Broadcast so MainActivity's requests list refreshes
        sendBroadcast(Intent("com.securelegion.FRIEND_REQUEST_STATUS_CHANGED").setPackage(packageName))
    }

    private suspend fun persistPhase1RetryRecord(
        uiRequestId: String,
        recipientOnion: String,
        recipientPin: String,
        phase1Payload: String
    ): Long = withContext(Dispatchers.IO) {
        try {
                val keyManager = KeyManager.getInstance(this@AddFriendActivity)
                val dbPassphrase = keyManager.getDatabasePassphrase()
                val database = SecureLegionDatabase.getInstance(this@AddFriendActivity, dbPassphrase)
                val now = System.currentTimeMillis()

                val entity = PendingFriendRequestEntity(
                    recipientOnion = recipientOnion,
                    recipientPin = recipientPin,
                    phase = PendingFriendRequestEntity.PHASE_1_SENT,
                    direction = PendingFriendRequestEntity.DIRECTION_OUTGOING,
                    // Persist as due before the direct sender starts. If the process dies between
                    // these operations, the dispatcher can recover this row on the next run.
                    needsRetry = true,
                    nextRetryAt = now,
                    phase1PayloadJson = phase1Payload,
                    leaseToken = null,
                    leaseExpiresAt = 0L
                )
                val dbId = database.pendingFriendRequestDao().insertRequest(entity)
                check(dbId > 0L) { "Room returned an invalid Phase 1 outbox ID" }
                try {
                    rememberRetryDbId(uiRequestId, dbId)
                } catch (e: Exception) {
                    database.pendingFriendRequestDao().deleteById(dbId)
                    throw e
                }
                Log.d(TAG, "Persisted Phase 1 retry record (ui=$uiRequestId, db=$dbId)")
                dbId
        } catch (e: Exception) {
            Log.e(TAG, "Failed to persist Phase 1 retry record", e)
            throw e
        }
    }

    private fun rememberRetryDbId(uiRequestId: String, dbId: Long) {
        check(
            getSharedPreferences(FRIEND_RETRY_PREFS, Context.MODE_PRIVATE)
                .edit()
                .putLong(uiRequestId, dbId)
                .commit()
        ) { "Failed to commit retry mapping for request $uiRequestId" }
    }

    private suspend fun rollbackRetryRecord(uiRequestId: String, dbId: Long) {
        withContext(Dispatchers.IO) {
            val keyManager = KeyManager.getInstance(this@AddFriendActivity)
            val database = SecureLegionDatabase.getInstance(
                this@AddFriendActivity,
                keyManager.getDatabasePassphrase()
            )
            database.pendingFriendRequestDao().deleteById(dbId)
            check(
                getSharedPreferences(FRIEND_RETRY_PREFS, Context.MODE_PRIVATE)
                    .edit()
                    .remove(uiRequestId)
                    .commit()
            ) { "Failed to remove retry mapping during Phase 2 rollback" }
            Log.w(TAG, "Rolled back uncommitted friend-request outbox (ui=$uiRequestId, db=$dbId)")
        }
    }
}
