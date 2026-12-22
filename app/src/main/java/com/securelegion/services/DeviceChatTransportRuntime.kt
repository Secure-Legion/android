package com.securelegion.services

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.util.Log
import androidx.sqlite.db.SimpleSQLiteQuery
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.database.DeviceChatDeliveryStore
import com.securelegion.database.DeviceChatRepairStore
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.sync.DeviceChatPayloadStore
import com.securelegion.sync.DeviceTransportFrame
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.nio.ByteBuffer
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/** Chat ingress, receipt retries and DATA sends each progress independently of sync and groups. */
internal class DeviceChatTransportRuntime(
    private val context: Context, private val database: SecureLegionDatabase,
    private val roster: DeviceRosterStore, private val transport: DeviceTransportSessionStore,
    private val payloads: DeviceChatPayloadStore, private val account: ByteArray,
    private val identity: LocalDeviceIdentity, private val primary: Boolean, private val decrypt: (String) -> String,
    private val readMedia: (String, String?) -> ByteArray,
    private val active: () -> Boolean
) {
    private val db get() = database.openHelper.writableDatabase
    private val activeSends = ConcurrentHashMap.newKeySet<String>()
    private val activeHandshakes = ConcurrentHashMap.newKeySet<String>()
    private val activeReplies = ConcurrentHashMap.newKeySet<String>()
    private var pruneAt = 0L
    private var readAt = 0L

    private var io: ReceiveTransport? = null
    private val restricted get() = io != null
    private var canSeal = true
    private var staged: ReceiveInbox? = null

    fun receiveOnly(inbox: ReceiveInbox, available: Boolean, transport: ReceiveTransport) {
        io = transport
        canSeal = available
        staged = inbox
    }

    suspend fun run(backlog: ReceiveInbox? = null): Unit = coroutineScope {
        if (!restricted) staged = backlog
        launch { loop(100) { receive(this@coroutineScope) } }
        launch { loop(250) { replies(this@coroutineScope) } }
        if (!restricted) launch { loop(350) { outgoing(this@coroutineScope) } }
    }

    private suspend fun loop(pause: Long, tick: () -> Unit) {
        while (kotlin.coroutines.coroutineContext.isActive) {
            try { if (active()) tick() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { ReceiveStats.count(ReceiveStats.Event.REJECTED) }
            delay(pause)
        }
    }

    private fun receive(scope: CoroutineScope) {
        val inbox = staged
        // Keep inline stream offers only for this poll. Replays use the existing
        // durable response outbox and can never write to an old stream handle.
        val offers = HashMap<String, Long>()
        if (restricted) {
            for (poll in 0 until 8) {
                val packet = requireNotNull(io).pollDirect() ?: break
                try {
                    val (frame, handle) = parsePacket(packet)
                    val id = requireNotNull(inbox).offer(ReceiveInbox.Lane.DIRECT, frame.senderAccount, frame.wire)
                    if (id != null && handle != 0L) offers[id] = handle
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { ReceiveStats.count(ReceiveStats.Event.REJECTED) }
            }
            if (!canSeal) return
        }
        for (index in 0 until 16) {
            val item = inbox?.next(ReceiveInbox.Lane.DIRECT)
            val (frame, handle) = if (item != null)
                DeviceTransportFrame.parse(item.wire) to (offers[item.id] ?: 0L)
            else if (restricted) return
            else parsePacket(RustBridge.pollDeviceChatFrame() ?: return)
            val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 1) ?: continue
            val wire = process(scope, frame, handle != 0L)
            if (item != null) inbox.done(item)
            if (handle != 0L && wire != null) {
                val response = DeviceTransportFrame.parse(wire)
                scope.launch {
                    try {
                        if (active() && roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 1)?.onion == peer.onion) {
                            val written = io?.inline?.invoke(handle, wire) ?: RustBridge.replyDeviceChatFrame(handle, wire)
                            traceReceipt(response, written)
                            if (written) DeviceChatDeliveryStore.responseAttempt(db, response, true, System.currentTimeMillis())
                        }
                    } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { traceReceipt(response, false) }
                }
            }
        }
    }

    private fun parsePacket(packet: ByteArray): Pair<DeviceTransportFrame, Long> {
        val handle = ByteBuffer.wrap(packet).long
        val frame = DeviceTransportFrame.parse(packet.copyOfRange(if (handle == 0L) 8 else 72, packet.size))
        require(active() && frame.recipientAccount.contentEquals(account) && frame.recipientDeviceId == identity.deviceId)
        val peer = requireNotNull(roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 1))
        if (restricted) require(frame.verify(peer.signingKey))
        val inline = handle != 0L && RustBridge.verifySignature(frame.replyOffer(), packet.copyOfRange(8, 72), peer.signingKey)
        return frame to if (inline) handle else 0L
    }

    internal fun process(scope: CoroutineScope, frame: DeviceTransportFrame, inline: Boolean): ByteArray? {
        if (restricted || staged != null) {
            check(active() && frame.recipientAccount.contentEquals(account) && frame.recipientDeviceId == identity.deviceId)
        }
        when (frame.kind) {
            DeviceTransportFrame.Kind.SESSION_REQUEST -> {
                val prekey = transport.acceptRequest(frame, identity)
                com.securelegion.database.DeviceChatPqeEvidence.changed()
                db.beginTransaction()
                try {
                    DeviceChatDeliveryStore.enqueueResponse(db, DeviceTransportFrame.parse(prekey), System.currentTimeMillis(), inline)
                    db.setTransactionSuccessful()
                } finally { db.endTransaction() }
                return prekey
            }
            DeviceTransportFrame.Kind.PREKEY -> transport.acceptPrekey(frame, identity)
            DeviceTransportFrame.Kind.DATA -> {
                var changed = false
                var storedMessage: String? = null
                val incoming = DeviceTransportFrame.logicalId(frame.senderAccount, frame.senderDeviceId, frame.jobId)
                ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.RECEIVED, incoming)
                val reply = try {
                    transport.acceptData(frame, identity, { transaction, logical, body ->
                        val ready = payloads.apply(transaction, frame.senderAccount, logical, body) {
                            transaction.execSQL("INSERT OR IGNORE INTO device_chat_alerts(message_id) VALUES (?)",
                                arrayOf(logical))
                            storedMessage = logical
                        }
                        if (restricted) check(active())
                        changed = true
                        ready
                    }, allowRepair = inline)
                } catch (e: Exception) {
                    ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.RECEIVE_FAILED, incoming)
                    throw e
                }
                if (storedMessage != null) ReceiveStats.count(ReceiveStats.Event.COMMITTED)
                storedMessage?.let { ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.STORED, it) }
                if (!changed) {
                    val kind = DeviceTransportFrame.parse(reply).kind
                    val event = if (kind == DeviceTransportFrame.Kind.BOOTSTRAP_NEEDED)
                        ChatDeliveryTrace.Event.SESSION_NEEDED else ChatDeliveryTrace.Event.REPLAY
                    ChatDeliveryTrace.record(context.cacheDir, event, incoming)
                }
                if (changed && !restricted) refresh(frame.senderAccount)
                // The authenticated inline reply can proceed while Android posts the durable alert.
                if (storedMessage != null) scope.launch {
                    try { drainAlerts() }
                    catch (e: CancellationException) { throw e }
                    catch (e: Exception) { Log.w(TAG, "Stored notification awaits retry", e) }
                }
                return reply
            }
            DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK, DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK -> {
                val messageId = transport.acceptAcknowledgment(frame, identity)
                ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.RECEIPT_ACCEPTED, messageId)
                if (!restricted) refresh(frame.senderAccount)
                if (!restricted) Log.i(TAG, "C0 ACK committed kind=${frame.kind} job=${tag(frame)}")
            }
            else -> throw IllegalArgumentException("Unexpected incoming C0 kind")
        }
        return null
    }

    private fun refresh(sender: ByteArray) {
        com.securelegion.database.DeviceChatPqeEvidence.changed()
        if (!primary) return
        val contact = db.query(SimpleSQLiteQuery("SELECT id FROM contacts WHERE publicKeyBase64=? AND isBlocked=0",
            arrayOf(Base64.getEncoder().encodeToString(sender)))).use { if (it.moveToFirst()) it.getLong(0) else null }
        if (contact != null) context.sendBroadcast(Intent("com.securelegion.MESSAGE_RECEIVED")
            .setPackage(context.packageName).putExtra("CONTACT_ID", contact))
    }

    @Synchronized private fun drainAlerts() {
        val now = System.currentTimeMillis()
        val pending = db.query(SimpleSQLiteQuery("SELECT message_id FROM device_chat_alerts " +
            "WHERE posted=0 AND retry_at_ms<=? ORDER BY rowid LIMIT 16", arrayOf(now))).use { rows ->
            buildList { while (rows.moveToNext()) add(rows.getString(0)) }
        }
        for (id in pending) {
            try {
                if (restricted && !active()) return
                val outcome = DirectMessageNotifications.showCommitted(context, db, primary, id, decrypt, restricted)
                ReceiveStats.count(if (outcome == ChatDeliveryTrace.Event.NOTIFICATION_POSTED)
                    ReceiveStats.Event.ALERT_POSTED else ReceiveStats.Event.ALERT_SUPPRESSED)
                ChatDeliveryTrace.record(context.cacheDir, outcome, id)
                db.execSQL("UPDATE device_chat_alerts SET posted=1 WHERE message_id=?", arrayOf(id))
            } catch (e: Exception) {
                ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.NOTIFICATION_RETRY, id)
                db.execSQL("UPDATE device_chat_alerts SET retry_at_ms=? WHERE message_id=?", arrayOf(now + 30_000L, id))
            }
        }
    }

    private fun replies(scope: CoroutineScope) {
        val now = System.currentTimeMillis()
        if (now >= pruneAt) { drainAlerts(); DeviceChatDeliveryStore.prune(db, now); pruneAt = now + 60_000 }
        for (wire in DeviceChatDeliveryStore.responses(db, identity.deviceId, now)) {
            val frame = DeviceTransportFrame.parse(wire)
            if (restricted && frame.kind !in setOf(DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK,
                    DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK, DeviceTransportFrame.Kind.PREKEY)) continue
            dispatch(scope, activeReplies, frame, 3) { onion ->
                var written = false
                try {
                    written = io?.send?.invoke(onion, wire) ?: RustBridge.sendDeviceOnionFrame(onion, wire)
                } finally {
                    traceReceipt(frame, written)
                    DeviceChatDeliveryStore.responseAttempt(db, frame, written, System.currentTimeMillis())
                }
            }
        }
    }

    private fun outgoing(scope: CoroutineScope) {
        if (activeSends.size >= 4 && activeHandshakes.size >= 2) return
        val now = System.currentTimeMillis()
        if (now >= readAt) {
            readAt = now + 1000
            DeviceChatDeliveryStore.stageReadBatch(database, roster, account, identity, now)
        }
        transport.promoteWaiting(account, identity, now)
        for (i in 0 until 4) {
            if (transport.nextDataWire(account, identity, draftOnly = true) == null) break
        }
        for (pending in transport.dueSends(identity)) {
            val frame = DeviceTransportFrame.parse(pending.wire)
            val handshake = frame.kind == DeviceTransportFrame.Kind.SESSION_REQUEST
            dispatch(scope, if (handshake) activeHandshakes else activeSends, frame, if (handshake) 2 else 4) { onion ->
                transport.recordSendAttempt(frame.wire)
                val logical = if (handshake) null else DeviceTransportFrame.logicalId(frame.senderAccount, frame.senderDeviceId, frame.jobId)
                logical?.let { ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.SEND_STARTED, it) }
                val at = SystemClock.elapsedRealtime()
                val reply = try {
                    RustBridge.sendDeviceChatFrame(onion, frame.wire, identity.sign(frame.replyOffer()))
                } catch (e: Exception) {
                    logical?.let { ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.Event.SEND_RETRY, it) }
                    throw e
                }
                logical?.let { ChatDeliveryTrace.record(context.cacheDir,
                    if (reply != null) ChatDeliveryTrace.Event.SEND_WRITTEN else ChatDeliveryTrace.Event.SEND_RETRY, it) }
                Log.d(TAG, "C0 send kind=${frame.kind} job=${tag(frame)} elapsed_ms=${SystemClock.elapsedRealtime()-at} written=${reply != null}")
                if (reply != null && reply.isNotEmpty() && active()) {
                    val response = DeviceTransportFrame.parse(reply)
                    require(frame.matchesReply(response))
                    if (response.kind == DeviceTransportFrame.Kind.BOOTSTRAP_NEEDED) {
                        transport.acceptBootstrapNeeded(response, identity, { sql, peerAccount, logical, created ->
                            DeviceChatRepairStore.retainedBody(sql, peerAccount, logical, created, primary, decrypt, readMedia)
                        })
                        refresh(response.senderAccount)
                    } else process(scope, response, false)
                }
            }
        }
    }

    private fun dispatch(scope: CoroutineScope, busy: MutableSet<String>, frame: DeviceTransportFrame,
                         limit: Int, send: (String) -> Unit) {
        val peer = frame.recipientDeviceId
        if (busy.size >= limit || !busy.add(peer)) return
        scope.launch {
            try {
                if (active() && frame.senderAccount.contentEquals(account) && frame.senderDeviceId == identity.deviceId)
                    roster.authorizedPeer(frame.recipientAccount, peer, 1)?.let { send(it.onion) }
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { Log.w(TAG, "C0 send deferred") }
            finally { busy.remove(peer) }
        }
    }

    private fun tag(frame: DeviceTransportFrame) = frame.jobId.take(4).joinToString("") { "%02x".format(it) }

    private fun traceReceipt(frame: DeviceTransportFrame, written: Boolean) {
        if (frame.kind == DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK || frame.kind == DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK) {
            if (written) ReceiveStats.count(ReceiveStats.Event.RECEIPT_WRITTEN)
            val logical = DeviceTransportFrame.logicalId(frame.recipientAccount, frame.recipientDeviceId, frame.jobId)
            ChatDeliveryTrace.record(context.cacheDir,
                if (written) ChatDeliveryTrace.Event.RECEIPT_WRITTEN else ChatDeliveryTrace.Event.RECEIPT_RETRY, logical)
        }
    }
    private companion object { const val TAG = "DeviceChatTransport" }
}
