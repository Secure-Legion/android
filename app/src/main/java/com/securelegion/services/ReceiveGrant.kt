package com.securelegion.services

import android.content.Context
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.RustBridge
import com.securelegion.crypto.LinkedProfileContentCrypto
import com.securelegion.crypto.LinkedProfileCredentialStore
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.ReceiveContentWriter
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.LinkedChatStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.sync.DeviceChatPayloadStore
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.utils.SessionManager
import java.io.Closeable

/** Wire operations used by the receive loop. No access to the send queue. */
internal class ReceiveTransport(
    val connected: () -> Boolean,
    val pollDirect: () -> ByteArray? = RustBridge::pollDeviceChatFrame,
    val pollShared: () -> ByteArray? = RustBridge::pollDeviceOnionFrame,
    val send: (String, ByteArray) -> Boolean = RustBridge::sendDeviceOnionFrame,
    val inline: (Long, ByteArray) -> Boolean = RustBridge::replyDeviceChatFrame
)

/** Valid for one already-open database, installation and signed roster only.
 * Never reconstructed by a sticky service restart while locked. */
internal class ReceiveGrant private constructor(
    private val context: Context, val database: SecureLegionDatabase,
    val account: ByteArray, val device: String, private val address: String,
    private val signed: ByteArray, private val primary: Boolean,
    private val writer: ReceiveContentWriter?, val inbox: ReceiveInbox
) : Closeable {
    val roster = DeviceRosterStore(database)
    @Volatile private var closed = false

    companion object {
        fun arm(context: Context, database: SecureLegionDatabase, account: ByteArray,
                identity: LocalDeviceIdentity, linked: LinkedProfileContentCrypto?): ReceiveGrant {
            check(SessionManager.isUnlocked(context))
            val roster = DeviceRosterStore(database)
            val signed = requireNotNull(roster.fetchSignedRoster(account))
            check(roster.listAuthorizedDevices(account).any { it.isSelf &&
                it.deviceId == identity.deviceId && it.onion == identity.onionAddress &&
                it.expiresAtMs > System.currentTimeMillis() })
            val generation = ReceiveInbox.digest(account, identity.deviceId.toByteArray(), signed)
            val inbox = ReceiveInbox(database.openHelper.writableDatabase, generation)
            val writer = if (roster.isLocalAuthorized(account, identity.deviceId, 1)) try {
                linked?.receiveWriter(context) ?: KeyManager.getInstance(context).receiveWriter(context)
            } catch (_: Exception) {
                // Keystore unavailable. Keep ciphertext for authenticated foreground retry.
                ReceiveStats.count(ReceiveStats.Event.WRITER_UNAVAILABLE)
                null
            } else null
            return ReceiveGrant(context, database, account.copyOf(), identity.deviceId,
                identity.onionAddress, signed, linked == null, writer, inbox)
        }
    }

    fun current(identity: LocalDeviceIdentity): Boolean = try {
        !closed && database.isOpen && identity.deviceId == device && identity.onionAddress == address &&
            (roster.isLocalAuthorized(account, device, 1) || roster.isLocalAuthorized(account, device, 4)) &&
            signed.contentEquals(roster.fetchSignedRoster(account)) &&
            if (primary) KeyManager.getInstance(context).let {
                it.isInitialized() && it.getSigningPublicKey().contentEquals(account)
            } else LinkedProfileCredentialStore(context).activeProfile()?.accountEd?.contentEquals(account) == true
    } catch (_: Exception) { false }

    fun chat(identity: LocalDeviceIdentity, transport: ReceiveTransport, active: () -> Boolean): DeviceChatTransportRuntime {
        val media = DeviceSyncMediaFiles(context,
            { requireNotNull(writer).encryptImage(it) }, { requireNotNull(writer).encryptVoice(it) })
        val seal: (String) -> String = { requireNotNull(writer).encryptText(it) }
        val payloads = DeviceChatPayloadStore(seal, media::storeRaw,
            if (primary) null else LinkedChatStore(database, roster, seal, media))
        return DeviceChatTransportRuntime(context, database, roster,
            DeviceTransportSessionStore(database, roster), payloads, account, identity, primary,
            { error("No chat access") }, { _, _ -> error("No media access") }) {
            active() && current(identity) && roster.isLocalAuthorized(account, device, 1)
        }.also { it.receiveOnly(inbox, writer != null, transport) }
    }

    override fun close() {
        closed = true
        writer?.close()
    }
}
