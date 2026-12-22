package com.securelegion.services

import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.util.Log
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.LinkedProfileCredentialStore
import com.securelegion.crypto.LinkedProfileContentCrypto
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.database.GroupNameExchange
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceChatDeliveryStore
import com.securelegion.database.DelegatedGroupReceiver
import com.securelegion.database.DelegatedGroupProofExchange
import com.securelegion.database.DelegatedGroupRootApproval
import com.securelegion.database.DelegatedGroupDeliveryStore
import com.securelegion.database.DelegatedGroupMessageOutbox
import com.securelegion.database.LinkedChatStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.sync.DeviceRosterExchange
import com.securelegion.sync.DeviceRosterAuthority
import com.securelegion.sync.DeviceEnrollmentReceiptVerifier
import com.securelegion.sync.DeviceEnrollmentOwnerCoordinator
import com.securelegion.sync.DeviceEnrollmentWire
import com.securelegion.sync.DeviceSyncWireRoute
import com.securelegion.sync.DeviceSyncFrameV2
import com.securelegion.sync.DeviceSyncHelloWire
import com.securelegion.sync.DeviceSyncPushWire
import com.securelegion.sync.DeviceSyncTorPolicy
import com.securelegion.sync.DeviceSyncAccountSettingsReceiver
import com.securelegion.database.DeviceSyncChunkStore
import com.securelegion.database.DeviceSyncOutboxStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.DeviceLegacyTextRelay
import com.securelegion.sync.DeviceSyncAccountSettingsPublisher
import com.securelegion.sync.DeviceSyncOutboundWire
import com.securelegion.sync.DeviceSyncContactReceiver
import com.securelegion.sync.DeviceSyncContactPublisher
import com.securelegion.sync.DeviceSyncGroupReceiver
import com.securelegion.sync.DeviceSyncGroupLinkPublisher
import com.securelegion.sync.DeviceSyncLiveMessageReceiver
import com.securelegion.sync.DeviceSyncLiveReceiptReceiver
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.sync.DeviceSyncLivePublisher
import com.securelegion.sync.DeviceGroupFrame
import com.securelegion.sync.DeviceChatPayloadStore
import androidx.sqlite.db.SimpleSQLiteQuery
import com.securelegion.utils.SessionManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** Own-device A4/A5 loop. It never enters the legacy contact message parser. */
internal class DeviceRosterRuntime(private val context: Context) {
    private var job: Job? = null
    private var directArti = false
    private val listener = DeviceOnionListener { RustBridge.stopDeviceOnionListener() }
    private var lastChatWakeMs = -30_000L
    private var nextProofScanMs = 0L
    private var nextAccountAckScanMs = 0L
    private var proofScanCursor = ""
    private val proofDue = java.util.concurrent.ConcurrentHashMap<String, Long>()

    fun start(scope: CoroutineScope, directArti: Boolean = false) {
        if (job?.isActive == true) return
        this.directArti = directArti
        job = scope.launch(Dispatchers.IO) {
            var bufferingWhileLocked = false
            try {
                while (isActive) {
                    val connected = networkReady()
                    if (!connected || !SessionManager.isUnlocked(context)) {
                        val buffering = listener.whileLocked(connected, System.currentTimeMillis())
                        if (buffering && !bufferingWhileLocked) {
                            ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.ListenerEvent.BUFFERING_WHILE_LOCKED)
                        }
                        bufferingWhileLocked = buffering
                        delay(1_000)
                        continue
                    }
                    if (bufferingWhileLocked) {
                        ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.ListenerEvent.APP_UNLOCKED)
                        bufferingWhileLocked = false
                    }
                    var grant: ReceiveGrant? = null
                    try {
                        runAuthorizedSession { grant = it }
                        val authorized = grant
                        if (authorized != null && SessionManager.isLocked(context) &&
                            listener.whileLocked(networkReady(), System.currentTimeMillis())) {
                            bufferingWhileLocked = true
                            runLocked(authorized, ReceiveTransport(connected = {
                                networkReady() && (directArti || !TorService.isUserDisabled(context))
                            }, send = { onion, wire ->
                                (directArti || TorService.getTransportGate()?.isOpenNow() == true) &&
                                    RustBridge.sendDeviceOnionFrame(onion, wire)
                            }))
                        }
                    }
                    catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (e: Exception) {
                        listener.close()
                        Log.w(TAG, "Device roster runtime unavailable")
                    } finally { grant?.close() }
                    if (bufferingWhileLocked && SessionManager.isUnlocked(context)) continue
                    if (SessionManager.isUnlocked(context)) {
                        listener.close()
                        delay(5_000)
                    }
                }
            } finally { listener.close() }
        }
    }

    fun stop() { job?.cancel(); job = null; DeviceEnrollmentOwnerCoordinator.cancel() }

    suspend fun stopAndJoin() {
        val current = job.also { job = null }
        current?.cancelAndJoin()
        DeviceEnrollmentOwnerCoordinator.cancel()
    }

    // Enter only after all foreground publishers, enrollment, sync and chat jobs
    // have stopped and their profile credentials have been closed.
    internal suspend fun runLocked(grant: ReceiveGrant, transport: ReceiveTransport) = kotlinx.coroutines.coroutineScope {
        val owner = this
        val database = grant.database
        val account = grant.account
        val roster = grant.roster
        val inbox = grant.inbox
        val identity = LocalDeviceIdentity.loadExisting(context)
        val writers = GroupPacketWriters(this)
        fun connected() = owner.isActive && SessionManager.isLocked(context) && transport.connected()
        fun groupAllowed() = connected() && grant.current(identity) &&
            roster.isLocalAuthorized(account, identity.deviceId, 4)
        var chatJob: Job? = null
        try {
            val receiver = DelegatedGroupReceiver(database)
            val delivery = DelegatedGroupDeliveryStore(database)
            val cadence = GroupPollCadence()
            val exchange = DeviceRosterExchange(database, roster)
            ReceiveStats.count(ReceiveStats.Event.LISTENING)
            ReceiveStats.count(if (SessionManager.needsSignIn) ReceiveStats.Event.AUTH_LOCK else ReceiveStats.Event.IDLE_LOCK)
            ChatDeliveryTrace.record(context.cacheDir, ChatDeliveryTrace.ListenerEvent.BUFFERING_WHILE_LOCKED)
            if (grant.current(identity) && roster.isLocalAuthorized(account, identity.deviceId, 1)) {
                val chat = grant.chat(identity, transport, ::connected)
                chatJob = launch(Dispatchers.IO) { chat.run() }
            }
            var maintenance = 0L
            while (connected() && grant.current(identity)) {
                if (SystemClock.elapsedRealtime() >= maintenance) {
                    maintenance = SystemClock.elapsedRealtime() + 60_000
                    inbox.prune(System.currentTimeMillis())
                    if (groupAllowed()) runCatching {
                        DirectMessageNotifications.drainGroups(context, database.openHelper.writableDatabase)
                    }
                }
                for (poll in 0 until 8) {
                    val frame = transport.pollShared() ?: break
                    if (!connected() || !grant.current(identity)) break
                    try {
                        when (val type = frame[0].toInt() and 255) {
                            DeviceGroupFrame.TYPE -> {
                                val parsed = DeviceGroupFrame.parse(frame)
                                require(groupAllowed() && parsed.recipientDeviceId == identity.deviceId &&
                                    parsed.recipientAccount.contentEquals(account))
                                val lane = if (parsed.kind == DeviceGroupFrame.Kind.DATA || parsed.isAcknowledgment)
                                    ReceiveInbox.Lane.GROUP else ReceiveInbox.Lane.CONTROL
                                inbox.offer(lane, parsed.senderAccount, frame)
                            }
                            0xA4 -> {
                                // A signed removal must take effect before another delivery.
                                if (frame.size >= 43 && frame.copyOfRange(11, 43).contentEquals(account))
                                    exchange.acceptUpdate(frame, account, identity)
                                else inbox.offer(ReceiveInbox.Lane.CONTROL, frame.copyOfRange(11, 43), frame)
                            }
                            0xB6, 0xB7 -> {
                                val peer = DeviceSyncWireRoute.peerId(frame, identity.deviceId, account)
                                require(roster.authorizedPeer(account, peer, 2) != null)
                                inbox.offer(ReceiveInbox.Lane.CONTROL, peer.toByteArray(), frame)
                            }
                            0xA3, 0xA5 -> inbox.offer(ReceiveInbox.Lane.CONTROL, byteArrayOf(type.toByte()), frame)
                        }
                    } catch (_: Exception) { ReceiveStats.count(ReceiveStats.Event.REJECTED) }
                }
                for (index in 0 until 8) {
                    val item = inbox.next(ReceiveInbox.Lane.GROUP) ?: break
                    if (!groupAllowed()) break
                    try {
                        handleGroupFrame(writers, item.wire, account, identity, roster, receiver,
                            delivery, database, cadence, transport, ::groupAllowed)
                        inbox.done(item)
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (_: Exception) { ReceiveStats.count(ReceiveStats.Event.REJECTED) }
                }
                delay(200)
            }
        } finally {
            withContext(NonCancellable) {
                chatJob?.cancelAndJoin()
                writers.stop()
            }
            if (!grant.current(identity)) {
                runCatching { inbox.invalidate() }
                listener.close()
            }
            identity.close()
        }
    }

    private suspend fun runAuthorizedSession(armed: (ReceiveGrant) -> Unit) {
        val keyManager = KeyManager.getInstance(context)
        val primary = keyManager.isInitialized()
        val linkedStore = if (primary) null else LinkedProfileCredentialStore(context)
        val linkedProfile = linkedStore?.activeProfile()
        if (!primary && linkedProfile == null) return
        val account = if (primary) keyManager.getSigningPublicKey()
            else linkedProfile!!.accountEd
        if (account.size != 32) return
        // A completed primary profile needs an independent installation identity
        // and an account-signed initial roster before it can receive device frames.
        val identity = if (primary) LocalDeviceIdentity.loadOrCreate(context)
            else LocalDeviceIdentity.loadExisting(context)
        val linkedCrypto = if (primary) null else LinkedProfileContentCrypto(context)
        val localCapabilities = setOf(
            "tor_metadata_only_v1", "contact_roster_v1", "durable_history_v2",
            "account_profile_v1", "group_links_v1", DeviceSyncTorPolicy.LIVE_CAPABILITY, DeviceLegacyTextRelay.TOPIC)
        try {
            val databaseKey = if (primary) keyManager.getDatabasePassphrase()
                else linkedStore!!.activeDatabaseKey()
                    ?: throw IllegalStateException("Linked profile database unavailable")
            val database = try { SecureLegionDatabase.getInstance(context, databaseKey) }
                finally { databaseKey.fill(0) }
            val roster = DeviceRosterStore(database)
            if (roster.fetchSignedRoster(account) == null) {
                if (!primary) throw IllegalStateException("Linked roster unavailable")
                val model = Build.MODEL.orEmpty().filter { it.code >= 32 && it.code !in 127..159 }
                    .trim().take(64).ifBlank { "Android" }
                DeviceRosterAuthority(roster).ensurePrimaryRoster(keyManager, identity, model)
            }
            val grant = ReceiveGrant.arm(context, database, account, identity, linkedCrypto)
            armed(grant)
            val settingsReceiver = DeviceSyncAccountSettingsReceiver(database, roster)
            val mediaFiles = if (primary) DeviceSyncMediaFiles(context, keyManager)
                else DeviceSyncMediaFiles(context, linkedCrypto!!::encryptImage,
                    linkedCrypto::encryptVoice)
            val linkedChat = if (primary) null else LinkedChatStore(database, roster,
                linkedCrypto!!::encryptText, mediaFiles).also { it.ensureSchema() }
            val contactReceiver = DeviceSyncContactReceiver(database, roster, linkedChat)
            val messageReceiver = DeviceSyncLiveMessageReceiver(database, roster,
                if (primary) keyManager::encryptDeviceSyncContent else linkedCrypto!!::encryptText,
                mediaFiles::store, linkedChat)
            val receiptReceiver = DeviceSyncLiveReceiptReceiver(database, roster,
                linkedChat)
            val groupReceiver = DeviceSyncGroupReceiver(database, roster)
            val delegatedReceiver = DelegatedGroupReceiver(database)
            val delegatedDelivery = DelegatedGroupDeliveryStore(database)
            val delegatedMessages = DelegatedGroupMessageOutbox(database)
            val contactPublisher = DeviceSyncContactPublisher(database, roster,
                linked = !primary)
            val livePublisher = if (primary)
                DeviceSyncLivePublisher(context, database, roster, keyManager)
                else DeviceSyncLivePublisher(context, database, roster,
                    linkedCrypto!!::decryptText, linkedCrypto::decryptImage,
                    linkedCrypto::decryptVoice, linked = true,
                    linkedStore = linkedChat)
            val settingsPublisher = DeviceSyncAccountSettingsPublisher(database, roster)
            val groupPublisher = DeviceSyncGroupLinkPublisher(database, roster)
            val outbox = DeviceSyncOutboxStore(database, roster)
            val transport = DeviceTransportSessionStore(database, roster)
            val chatPayloads = DeviceChatPayloadStore(
                if (primary) keyManager::encryptDeviceSyncContent else linkedCrypto!!::encryptText,
                mediaFiles::storeRaw, linkedChat)
            val uptime = SystemClock.elapsedRealtime()
            if (uptime - lastChatWakeMs >= 30_000L && roster.isLocalAuthorized(account, identity.deviceId, 1)) {
                DeviceChatDeliveryStore.wakeAfterReconnect(database.openHelper.writableDatabase, identity.deviceId, System.currentTimeMillis())
                lastChatWakeMs = uptime
            }
            val chat = DeviceChatTransportRuntime(context, database, roster, transport, chatPayloads,
                account, identity, primary, if (primary) keyManager::decryptMessageContent else linkedCrypto!!::decryptText,
                livePublisher::readChatMedia) {
                SessionManager.isUnlocked(context) && networkReady() && roster.isLocalAuthorized(account, identity.deviceId, 1) &&
                    (if (primary) keyManager.getSigningPublicKey().contentEquals(account)
                     else linkedStore?.activeProfile()?.accountEd?.contentEquals(account) == true)
            }
            if (!roster.isLocalAuthorized(account, identity.deviceId, 2)) {
                if (roster.isLocalAuthorized(account, identity.deviceId, 1) || roster.isLocalAuthorized(account, identity.deviceId, 4))
                    runLimitedSession(database, roster, account, identity, chat, grant)
                return
            }
            val exchange = DeviceRosterExchange(database, roster)
            val syncHost = DeviceSyncFsHost(account, identity, roster)
            val peerCapabilities = HashMap<String, Set<String>>()
            val lastHelloMs = HashMap<String, Long>()
            val lastGroupPrepareMs = HashMap<String, Long>()
            val receiptVerifier = DeviceEnrollmentReceiptVerifier(roster)
            openListener(roster, account, identity)
            val controlJob = SupervisorJob(kotlin.coroutines.coroutineContext[Job])
            val contactJob = SupervisorJob(kotlin.coroutines.coroutineContext[Job])
            val controlQueue = DeviceSyncControlQueue(
                CoroutineScope(controlJob + Dispatchers.IO), account, identity.deviceId,
                valid = { peerId ->
                    SessionManager.isUnlocked(context) && networkReady() &&
                        runCatching {
                            if (primary) keyManager.isInitialized() &&
                                keyManager.getSigningPublicKey().contentEquals(account)
                            else linkedStore?.activeProfile()?.accountEd?.contentEquals(account) == true
                        }.getOrDefault(false) &&
                        roster.isLocalAuthorized(account, identity.deviceId, 0x02) &&
                        roster.authorizedPeer(account, peerId, 0x02) != null
                },
                send = { peerId, wire ->
                    val peer = roster.authorizedPeer(account, peerId, 0x02)
                    peer != null && RustBridge.sendDeviceOnionFrame(peer.onion, wire)
                },
                onFailure = { peerId, error ->
                    Log.w(TAG, "Sync control send deferred for ${peerId.take(8)}: ${error?.message ?: "authorization or transport"}")
                })
            val contactQueue = ContactRosterSendQueue(
                CoroutineScope(contactJob + Dispatchers.IO),
                valid = { item ->
                    SessionManager.isUnlocked(context) && networkReady() &&
                        runCatching { keyManager.isInitialized() &&
                            keyManager.getSigningPublicKey().contentEquals(account) }
                            .getOrDefault(false) &&
                        exchange.canSendBootstrap(account, identity.deviceId, item)
                },
                send = { item -> RustBridge.sendContactRosterFrame(item.onion, item.wire) })
            fun queueControl(peer: DeviceRosterStore.PeerKeys, outgoing: List<ByteArray>) {
                if (outgoing.isEmpty()) return
                val generation = syncHost.generation(peer.deviceId)
                if (!controlQueue.enqueue(peer.deviceId, outgoing) {
                        syncHost.generation(peer.deviceId) == generation &&
                            roster.authorizedPeer(account, peer.deviceId, 0x02)?.let {
                                it.onion == peer.onion &&
                                    it.signingKey.contentEquals(peer.signingKey) &&
                                    it.encryptionKey.contentEquals(peer.encryptionKey)
                            } == true
                    }) Log.w(TAG, "Sync control queue full or invalid for ${peer.deviceId.take(8)}")
            }
            var nextSendMs = 0L
            var reconnectBootstrap = true
            var nextSourceCheckMs = 0L
            var lastSourceSequence = sourceSequence(database)
            val chatJob = CoroutineScope(kotlin.coroutines.coroutineContext).launch(Dispatchers.IO) { chat.run(grant.inbox) }
            val groupWriters = GroupPacketWriters(CoroutineScope(kotlin.coroutines.coroutineContext))
            val cadence = GroupPollCadence()
            try {
                if (primary) runCatching { settingsPublisher.capturePrimary(context, keyManager) }
                    .onFailure { Log.w(TAG, "Account setting capture deferred: ${it.message}") }
                var settingsMaterialized = if (primary) runCatching {
                    settingsReceiver.materializePrimary(context, keyManager)
                }.onFailure {
                    Log.w(TAG, "Account settings materialization deferred: ${it.message}")
                }.isSuccess else false
                while (kotlin.coroutines.coroutineContext.isActive &&
                    SessionManager.isUnlocked(context) &&
                    networkReady() &&
                    roster.isLocalAuthorized(account, identity.deviceId, 0x02)) {
                    var handledGroup = false
                    val queued = grant.inbox.next(ReceiveInbox.Lane.CONTROL)
                        ?: grant.inbox.next(ReceiveInbox.Lane.GROUP)
                    val frame = queued?.wire ?: RustBridge.pollDeviceOnionFrame()
                    if (frame != null && frame.isNotEmpty()) {
                        try {
                            when (frame[0].toInt() and 0xff) {
                                0xA3 -> {
                                    val enrollment = DeviceEnrollmentWire.decodeFrame(frame)
                                    if (enrollment.type == "committed") {
                                        if (receiptVerifier.verifyAndComplete(frame))
                                            DeviceEnrollmentOwnerCoordinator.committed(enrollment.transcriptId)
                                    } else DeviceEnrollmentOwnerCoordinator.receive(context, frame)
                                }
                                0xA4 -> exchange.acceptUpdate(frame, account, identity)?.let { reply ->
                                    peerCapabilities.clear()
                                    lastHelloMs.clear()
                                    // A removed endpoint may acknowledge the public
                                    // revocation before this listener shuts down.
                                    if (SessionManager.isUnlocked(context) &&
                                        exchange.canSendReply(account, identity.deviceId, reply)) {
                                        RustBridge.sendDeviceOnionFrame(reply.onion, reply.wire)
                                    }
                                }
                                0xA5 -> exchange.acceptAcknowledgment(frame, account)
                                DeviceGroupFrame.TYPE -> {
                                    handleGroupFrame(groupWriters, frame, account, identity,
                                        roster, delegatedReceiver, delegatedDelivery, database, cadence)
                                    handledGroup = true
                                }
                                0xB6, 0xB7 -> {
                                    val peerId = DeviceSyncWireRoute.peerId(frame,
                                        identity.deviceId, account)
                                    val outcome = syncHost.receive(peerId, frame)
                                    try {
                                        val peer = roster.authorizedPeer(account, peerId, 0x02)
                                            ?: throw IllegalStateException("Sync peer was revoked")
                                        queueControl(peer, outcome.outgoing)
                                        outcome.message?.let { plaintext ->
                                            val inner = DeviceSyncFrameV2.decode(plaintext, peerId,
                                                identity.deviceId, frame)
                                            when (inner.kind) {
                                                DeviceSyncFrameV2.Kind.HELLO,
                                                DeviceSyncFrameV2.Kind.HELLO_ACK -> {
                                                    val hello = DeviceSyncHelloWire.parse(inner.payload)
                                                    peerCapabilities[peerId] = hello.capabilities
                                                    val inboxSql = database.openHelper.writableDatabase
                                                    val selfAccount = java.util.Base64.getEncoder().encodeToString(account)
                                                    if ("durable_own_inbox_v1" in hello.capabilities && DeviceSyncTorPolicy.LIVE_CAPABILITY in hello.capabilities) {
                                                        inboxSql.execSQL("INSERT OR IGNORE INTO device_chat_inbox_peers VALUES (?,?)",arrayOf(selfAccount,peerId))
                                                    } else {
                                                        inboxSql.execSQL("DELETE FROM device_chat_inbox_peers WHERE account_ed=? AND peer_device_id=?",arrayOf(selfAccount,peerId))
                                                    }
                                                    syncHost.noteCapabilities(peerId, hello.capabilities,
                                                        localCapabilities)
                                                    if (inner.kind == DeviceSyncFrameV2.Kind.HELLO) {
                                                        sendSyncApplication(syncHost, roster, account,
                                                            identity.deviceId, peerId, peer.onion,
                                                            DeviceSyncFrameV2.Kind.HELLO_ACK,
                                                            DeviceSyncHelloWire.payload(
                                                                localCapabilities,
                                                                cursorSnapshot(database, peerId)))
                                                    }
                                                }
                                                DeviceSyncFrameV2.Kind.PUSH -> {
                                                    val topic = inner.payload.optString("topic")
                                                    if (topic == DeviceLegacyTextRelay.TOPIC &&
                                                        peerCapabilities[peerId]?.contains(topic) == true) {
                                                        val result = DeviceLegacyTextRelay.receive(context, database, roster,
                                                            account, identity.deviceId, peerId, inner.payload, System.currentTimeMillis())
                                                        if (result != null) sendSyncApplication(syncHost, roster, account,
                                                            identity.deviceId, peerId, peer.onion, DeviceSyncFrameV2.Kind.PUSH, result)
                                                    } else if (topic == "contacts") {
                                                        val part = DeviceSyncPushWire.parse(inner,
                                                            liveNegotiated = false)
                                                        if (contactReceiver.receive(account,
                                                                identity.deviceId, part) ==
                                                            DeviceSyncChunkStore.Result.COMMITTED) {
                                                            sendSyncApplication(syncHost, roster, account,
                                                                identity.deviceId, peerId, peer.onion,
                                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                                                DeviceSyncPushWire.settled(part))
                                                        }
                                                    } else if (topic == "settings") {
                                                        if (primary) settingsPublisher.capturePrimary(context,
                                                            keyManager)
                                                        val part = DeviceSyncPushWire.parse(inner,
                                                            liveNegotiated = false)
                                                        if (settingsReceiver.receive(account,
                                                                identity.deviceId, part) ==
                                                            DeviceSyncChunkStore.Result.COMMITTED) {
                                                            sendSyncApplication(syncHost, roster, account,
                                                                identity.deviceId, peerId, peer.onion,
                                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                                                DeviceSyncPushWire.settled(part))
                                                            if (primary) settingsReceiver.materializePrimary(
                                                                context, keyManager)
                                                        }
                                                    } else if (topic == "group_links" &&
                                                        peerCapabilities[peerId]
                                                            ?.contains("group_links_v1") == true) {
                                                        val part = DeviceSyncPushWire.parse(inner,
                                                            liveNegotiated = false)
                                                        if (groupReceiver.receive(account,
                                                                identity.deviceId, part) ==
                                                            DeviceSyncChunkStore.Result.COMMITTED) {
                                                            sendSyncApplication(syncHost, roster, account,
                                                                identity.deviceId, peerId, peer.onion,
                                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                                                DeviceSyncPushWire.settled(part))
                                                        }
                                                    } else if (topic == "messages" &&
                                                        syncHost.liveNegotiated(peerId)) {
                                                        val part = DeviceSyncPushWire.parse(inner,
                                                            liveNegotiated = true)
                                                        if (messageReceiver.receive(account,
                                                                identity.deviceId, part, true) ==
                                                            DeviceSyncChunkStore.Result.COMMITTED) {
                                                            sendSyncApplication(syncHost, roster, account,
                                                                identity.deviceId, peerId, peer.onion,
                                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                                                DeviceSyncPushWire.settled(part))
                                                        }
                                                    } else if (topic == "receipts" &&
                                                        syncHost.liveNegotiated(peerId)) {
                                                        val part = DeviceSyncPushWire.parse(inner,
                                                            liveNegotiated = true)
                                                        if (receiptReceiver.receive(account,
                                                                identity.deviceId, part, true) ==
                                                            DeviceSyncChunkStore.Result.COMMITTED) {
                                                            sendSyncApplication(syncHost, roster, account,
                                                                identity.deviceId, peerId, peer.onion,
                                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                                                DeviceSyncPushWire.settled(part))
                                                        }
                                                    } else if (topic !in DeviceSyncTorPolicy.metadataTopics &&
                                                        topic in setOf("messages", "receipts", "groups") &&
                                                        peerCapabilities.containsKey(peerId)) {
                                                        val policyAware = peerCapabilities[peerId]
                                                            ?.contains("tor_metadata_only_v1") == true
                                                        val response = if (policyAware)
                                                            DeviceSyncPushWire.transportSkipped(inner.payload)
                                                        else DeviceSyncPushWire.legacySettled(inner.payload)
                                                        sendSyncApplication(syncHost, roster, account,
                                                            identity.deviceId, peerId, peer.onion,
                                                            DeviceSyncFrameV2.Kind.PULL_RESPONSE, response)
                                                    }
                                                }
                                                DeviceSyncFrameV2.Kind.PULL_RESPONSE ->
                                                    outbox.consumeAuthenticatedResponse(account,
                                                        identity.deviceId, inner,
                                                        DeviceSyncOutboxStore.Transport.TOR,
                                                        syncHost.liveNegotiated(peerId))
                                                else -> Unit
                                            }
                                        }
                                    } finally {
                                        // Clear decrypted application bytes after the
                                        // authenticated topic importer returns.
                                        outcome.message?.fill(0)
                                    }
                                }
                            }
                            if (queued != null) grant.inbox.done(queued)
                        } catch (e: Exception) { Log.w(TAG, "Device roster frame rejected") }
                    }
                    val now = System.currentTimeMillis()
                    var localChangeWake = false
                    if (now >= nextSourceCheckMs) {
                        nextSourceCheckMs = now + 1_000L
                        val sequence = sourceSequence(database)
                        if (sequence != lastSourceSequence) {
                            localChangeWake = true
                            lastSourceSequence = sequence
                        }
                    }
                    if ((directArti || TorService.getTransportGate()?.isOpenNow() == true) &&
                        (now >= nextSendMs || localChangeWake ||
                            DeviceSyncAccountSettingsPublisher.consumeWake())) {
                        if (primary) {
                            for (item in exchange.contactBootstraps(account, now,
                                    reconnect = reconnectBootstrap)) {
                                if (!SessionManager.isUnlocked(context)) break
                                if (!contactQueue.enqueue(item))
                                    Log.w(TAG, "Contact roster control queue full")
                            }
                            reconnectBootstrap = false
                        }
                        for (pending in exchange.pendingNotifications(account, now)) {
                            if (!SessionManager.isUnlocked(context) ||
                                !roster.isLocalAuthorized(account, identity.deviceId, 0x02)) break
                            try { RustBridge.sendDeviceOnionFrame(pending.onion, pending.wire) }
                            catch (e: Exception) { Log.w(TAG, "Roster notice send failed: ${e.message}") }
                            exchange.recordAttempt(account, pending, now)
                        }
                        if (roster.fetchSignedRoster(account) != null) {
                            for (grant in roster.pendingEnrollmentGrants(account, now)) {
                                if (!SessionManager.isUnlocked(context) ||
                                    !roster.isLocalAuthorized(account, identity.deviceId, 0x02)) break
                                val candidate = roster.authorizedPeer(account, grant.candidateDeviceId, 0x02)
                                    ?: continue
                                try { RustBridge.sendDeviceOnionFrame(candidate.onion, grant.wireFrame) }
                                catch (e: Exception) { Log.w(TAG, "Grant retry failed: ${e.message}") }
                            }
                        }
                        nextSendMs = now + 10_000L
                        cadence.pumped(SystemClock.elapsedRealtime())
                        pumpGroup(groupWriters, account, identity, roster, delegatedMessages,
                            delegatedDelivery, database, now)
                        if (primary) runCatching {
                            settingsPublisher.capturePrimary(context, keyManager, now)
                        }.onFailure { Log.w(TAG, "Account setting capture deferred: ${it.message}") }
                        if (primary && !settingsMaterialized) {
                            settingsMaterialized = runCatching {
                                settingsReceiver.materializePrimary(context, keyManager)
                            }.isSuccess
                        }
                        for (applied in contactReceiver.drainPending(account,
                                identity.deviceId, now)) {
                            val peer = roster.authorizedPeer(account, applied.peerDeviceId, 0x02)
                                ?: continue
                            runCatching {
                                sendSyncApplication(syncHost, roster, account,
                                    identity.deviceId, peer.deviceId, peer.onion,
                                    DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                    DeviceSyncPushWire.settled(applied))
                            }
                        }
                        for (applied in messageReceiver.drainPending(account,
                                identity.deviceId, { syncHost.liveNegotiated(it) }, now)) {
                            val peer = roster.authorizedPeer(account, applied.peerDeviceId, 0x02)
                                ?: continue
                            runCatching {
                                sendSyncApplication(syncHost, roster, account,
                                    identity.deviceId, peer.deviceId, peer.onion,
                                    DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                    DeviceSyncPushWire.settled(applied.eventId,
                                        applied.digestHex, "messages", applied.objectId,
                                        applied.eventTimeMs))
                            }
                        }
                        for (applied in receiptReceiver.drainPending(account,
                                identity.deviceId, { syncHost.liveNegotiated(it) }, now)) {
                            val peer = roster.authorizedPeer(account, applied.peerDeviceId, 0x02)
                                ?: continue
                            runCatching {
                                sendSyncApplication(syncHost, roster, account,
                                    identity.deviceId, peer.deviceId, peer.onion,
                                    DeviceSyncFrameV2.Kind.PULL_RESPONSE,
                                    DeviceSyncPushWire.settled(applied.eventId,
                                        applied.digestHex, "receipts", applied.objectId,
                                        applied.eventTimeMs))
                            }
                        }
                        for (device in roster.listAuthorizedDevices(account)) {
                            if (device.isSelf || device.capabilities and 0x02 == 0 ||
                                device.expiresAtMs <= now) continue
                            try {
                                val peer = roster.authorizedPeer(account, device.deviceId, 0x02)
                                    ?: continue
                                val control = syncHost.ensure(peer.deviceId, now)
                                queueControl(peer, control.outgoing)
                                if (control.ready && now - (lastHelloMs[peer.deviceId] ?: 0L) >= 30_000L) {
                                    if (sendSyncApplication(syncHost, roster, account,
                                            identity.deviceId, peer.deviceId, peer.onion,
                                            DeviceSyncFrameV2.Kind.HELLO,
                                            DeviceSyncHelloWire.payload(
                                                localCapabilities,
                                                cursorSnapshot(database, peer.deviceId)))) {
                                        lastHelloMs[peer.deviceId] = now
                                    }
                                }
                                if (control.ready && !primary && peerCapabilities[peer.deviceId]?.contains(DeviceLegacyTextRelay.TOPIC) == true &&
                                    roster.isAuthorized(account, peer.deviceId, 3, now)) {
                                    val sql = database.openHelper.writableDatabase
                                    for (intent in DeviceLegacyTextRelay.due(sql, account, identity.deviceId,
                                            peer.deviceId, linkedCrypto!!::decryptText, now)) {
                                        sendSyncApplication(syncHost, roster, account, identity.deviceId,
                                            peer.deviceId, peer.onion, DeviceSyncFrameV2.Kind.PUSH, intent)
                                        DeviceLegacyTextRelay.attempted(sql, account, identity.deviceId,
                                            peer.deviceId, intent.getString("message_id"), now)
                                    }
                                }
                                val durableInbox = database.openHelper.readableDatabase.query(SimpleSQLiteQuery(
                                    "SELECT 1 FROM device_chat_inbox_peers WHERE account_ed=? AND peer_device_id=?",
                                    arrayOf(java.util.Base64.getEncoder().encodeToString(account),peer.deviceId))).use { it.moveToFirst() } &&
                                    roster.isAuthorized(account, peer.deviceId, 3, now) && roster.isLocalAuthorized(account,identity.deviceId,3,now)
                                if (durableInbox || control.ready && peerCapabilities[peer.deviceId]
                                        ?.contains("durable_history_v2") == true) {
                                    contactPublisher.prepareBatch(account, identity.deviceId,
                                        peer.deviceId, now,
                                        peerCapabilities[peer.deviceId]
                                            ?.contains("contact_roster_v1") == true)
                                    if (durableInbox || syncHost.liveNegotiated(peer.deviceId)) {
                                        livePublisher.prepareBatch(account, identity.deviceId,
                                            peer.deviceId, now)
                                    }
                                    if (settingsMaterialized && peerCapabilities[peer.deviceId]
                                            ?.contains("account_profile_v1") == true) {
                                        settingsPublisher.enqueueForPeer(account, identity.deviceId,
                                            peer.deviceId, now)
                                    }
                                    if (peerCapabilities[peer.deviceId]
                                            ?.contains("group_links_v1") == true &&
                                        now - (lastGroupPrepareMs[peer.deviceId] ?: 0L) >= 60_000L &&
                                        roster.isLocalAuthorized(account, identity.deviceId, 0x06, now) &&
                                        roster.isAuthorized(account, peer.deviceId, 0x06, now)) {
                                        groupPublisher.prepare(account, identity.deviceId,
                                            peer.deviceId, now)
                                        lastGroupPrepareMs[peer.deviceId] = now
                                    }
                                    for (event in outbox.dueTor(account, identity.deviceId,
                                            peer.deviceId, now,
                                            liveNegotiated = durableInbox || syncHost.liveNegotiated(peer.deviceId))) {
                                        try {
                                            for (payload in DeviceSyncOutboundWire.payloads(event)) {
                                                if (durableInbox && (event.isLive || event.topic == "contacts") &&
                                                    transport.queueInbox(account, peer.deviceId, identity, DeviceSyncFrameV2.encode(
                                                        DeviceSyncFrameV2.Kind.PUSH,identity.deviceId,peer.deviceId,payload,event.eventTimeMs),now)) continue
                                                if (!sendSyncApplication(syncHost, roster, account,
                                                        identity.deviceId, peer.deviceId, peer.onion,
                                                        DeviceSyncFrameV2.Kind.PUSH, payload)) break
                                            }
                                        } finally {
                                            outbox.recordTorAttempt(account, identity.deviceId,
                                                event, now,
                                                liveNegotiated = durableInbox || syncHost.liveNegotiated(peer.deviceId))
                                        }
                                    }
                                }
                            } catch (e: Exception) {
                                Log.w(TAG, "Sync peer retry deferred: ${e.message}")
                            }
                        }
                    }
                    // A committed receipt can free a per-device batch slot.
                    // Wake group work alone, without advancing unrelated sync timers.
                    if (cadence.due(SystemClock.elapsedRealtime()) &&
                        SessionManager.isUnlocked(context) && networkReady() &&
                        (directArti || TorService.getTransportGate()?.isOpenNow() == true) &&
                        roster.isLocalAuthorized(account, identity.deviceId, 4)) {
                        cadence.pumped(SystemClock.elapsedRealtime())
                        pumpGroup(groupWriters, account, identity, roster, delegatedMessages,
                            delegatedDelivery, database, System.currentTimeMillis())
                    }
                    val pause = cadence.pauseMillis(handledGroup)
                    if (pause == 0L) kotlinx.coroutines.yield() else delay(pause)
                }
            } finally {
                withContext(NonCancellable) { groupWriters.stop(); chatJob.cancelAndJoin() }
                withContext(NonCancellable) { controlJob.cancelAndJoin() }
                withContext(NonCancellable) { contactJob.cancelAndJoin() }
                syncHost.close()
                DeviceEnrollmentOwnerCoordinator.cancel()
            }
        } finally { linkedCrypto?.close(); identity.close() }
    }

    private suspend fun runLimitedSession(database: SecureLegionDatabase,
                                            roster: DeviceRosterStore,
                                            account: ByteArray,
                                            identity: LocalDeviceIdentity, chat: DeviceChatTransportRuntime,
                                            grant: ReceiveGrant) {
        val receiver = DelegatedGroupReceiver(database)
        val delivery = DelegatedGroupDeliveryStore(database)
        val messages = DelegatedGroupMessageOutbox(database)
        openListener(roster, account, identity)
        val chatJob = CoroutineScope(kotlin.coroutines.coroutineContext).launch(Dispatchers.IO) { chat.run(grant.inbox) }
        val groupWriters = GroupPacketWriters(CoroutineScope(kotlin.coroutines.coroutineContext))
        val cadence = GroupPollCadence()
        try {
            var nextSendMs = 0L
            var lastSequence = sourceSequence(database)
            while (kotlin.coroutines.coroutineContext.isActive &&
                SessionManager.isUnlocked(context) && networkReady() &&
                !roster.isLocalAuthorized(account, identity.deviceId, 2) &&
                (roster.isLocalAuthorized(account, identity.deviceId, 4) || roster.isLocalAuthorized(account, identity.deviceId, 1))) {
                if (!roster.isLocalAuthorized(account, identity.deviceId, 4)) { delay(250); continue }
                var handledGroup = false
                val queued = grant.inbox.next(ReceiveInbox.Lane.GROUP)
                    ?: grant.inbox.next(ReceiveInbox.Lane.CONTROL)
                val frame = queued?.wire ?: RustBridge.pollDeviceOnionFrame()
                if (frame != null && frame.isNotEmpty() &&
                    frame[0].toInt() and 255 == DeviceGroupFrame.TYPE)
                    try {
                        handleGroupFrame(groupWriters, frame, account, identity, roster,
                            receiver, delivery, database, cadence)
                        if (queued != null) grant.inbox.done(queued)
                        handledGroup = true
                    }
                    catch (error: Exception) {
                        Log.w(TAG, "Group frame rejected: ${error.message}")
                    }
                val now = System.currentTimeMillis()
                val sequence = sourceSequence(database)
                val changed = sequence != lastSequence
                lastSequence = sequence
                val routine = now >= nextSendMs || changed
                if ((routine || cadence.due(SystemClock.elapsedRealtime())) &&
                        SessionManager.isUnlocked(context) && networkReady() &&
                        (directArti || TorService.getTransportGate()?.isOpenNow() == true) &&
                        roster.isLocalAuthorized(account, identity.deviceId, 4)) {
                    cadence.pumped(SystemClock.elapsedRealtime())
                    pumpGroup(groupWriters, account, identity, roster, messages, delivery,
                        database, now)
                    if (routine) nextSendMs = now + 10_000L
                }
                val pause = cadence.pauseMillis(handledGroup)
                if (pause == 0L) kotlinx.coroutines.yield() else delay(pause)
            }
        } finally {
            withContext(NonCancellable) { groupWriters.stop(); chatJob.cancelAndJoin() }
        }
    }

    private fun openListener(roster: DeviceRosterStore, account: ByteArray, identity: LocalDeviceIdentity) {
        check(SessionManager.isUnlocked(context))
        val grant = roster.listAuthorizedDevices(account).firstOrNull {
            it.isSelf && it.deviceId == identity.deviceId && it.onion == identity.onionAddress &&
                it.expiresAtMs > System.currentTimeMillis()
        } ?: error("Installation has no current listener grant")
        listener.open(account, identity.onionAddress, grant.expiresAtMs) {
            val onion = identity.withTorServiceSeed { RustBridge.createDeviceOnionService(it) }
            check(onion == identity.onionAddress && RustBridge.startDeviceOnionListener())
        }
    }

    private fun writeName(writers: GroupPacketWriters, database: SecureLegionDatabase,
                          account: ByteArray, identity: LocalDeviceIdentity,
                          packet: GroupNameExchange.Packet) {
        writers.profile {
            if (!SessionManager.isUnlocked(context) ||
                !writers.groupNames.stillAuthorized(database, account, identity, packet)) return@profile
            if (kotlin.coroutines.coroutineContext.isActive && SessionManager.isUnlocked(context) &&
                networkReady() && (directArti || TorService.getTransportGate()?.isOpenNow() == true))
                RustBridge.sendDeviceOnionFrame(packet.onion, packet.wire)
        }
    }

    private fun handleGroupFrame(writers: GroupPacketWriters, wire: ByteArray, account: ByteArray,
                                 identity: LocalDeviceIdentity,
                                 roster: DeviceRosterStore,
                                 receiver: DelegatedGroupReceiver,
                                 delivery: DelegatedGroupDeliveryStore,
                                 database: SecureLegionDatabase, cadence: GroupPollCadence,
                                 transport: ReceiveTransport? = null,
                                 authorized: () -> Boolean = { SessionManager.isUnlocked(context) }) {
        check(authorized())
        val incoming = DeviceGroupFrame.parse(wire)
        if (incoming.kind.isName) {
            if (!SessionManager.isUnlocked(context)) return
            val packet = writers.groupNames.handle(database, account, identity, incoming) {
                val km = KeyManager.getInstance(context)
                if (SessionManager.isUnlocked(context) && km.isInitialized() &&
                    km.getSigningPublicKey().contentEquals(account)) km.getUsername()
                else null
            }
            if (packet != null) writeName(writers, database, account, identity, packet)
            return
        }
        if (incoming.kind == DeviceGroupFrame.Kind.PROOF_REQUEST) {
            DelegatedGroupProofExchange(database).respond(incoming, account,
                identity)?.let { (onion, reply) ->
                if (SessionManager.isUnlocked(context) &&
                    roster.isLocalAuthorized(account, identity.deviceId, 0x04))
                    RustBridge.sendDeviceOnionFrame(onion, reply)
            }
            return
        }
        if (incoming.isAcknowledgment) {
            if (!authorized() ||
                !roster.isLocalAuthorized(account, identity.deviceId, 0x04)) return
            if (delivery.acknowledge(wire, account, identity)) {
                cadence.committed()
                if (SessionManager.isUnlocked(context)) context.sendBroadcast(Intent("com.securelegion.NEW_GROUP_MESSAGE").apply {
                    setPackage(context.packageName)
                    putExtra("GROUP_ID", incoming.groupId.joinToString("") {
                        "%02x".format(it.toInt() and 255)
                    })
                })
            }
            return
        }
        require(incoming.kind == DeviceGroupFrame.Kind.DATA ||
            incoming.kind == DeviceGroupFrame.Kind.REINVITATION ||
            incoming.kind == DeviceGroupFrame.Kind.PROOF_RESPONSE)
        val result = receiver.receive(wire, account, identity, authorized = authorized)
        if (result.complete && !result.duplicate && authorized()) {
            ReceiveStats.count(ReceiveStats.Event.COMMITTED)
            runCatching { DirectMessageNotifications.drainGroups(context, database.openHelper.writableDatabase) }
        }
        if (result.complete && !result.duplicate && SessionManager.isUnlocked(context))
            context.sendBroadcast(Intent("com.securelegion.NEW_GROUP_MESSAGE").apply {
                setPackage(context.packageName)
                putExtra("GROUP_ID", incoming.groupId.joinToString("") {
                    "%02x".format(it.toInt() and 255)
                })
            })
        result.ack?.let { ack ->
            writers.reply {
                val receipt = DeviceGroupFrame.parse(ack)
                repeat(2) { attempt ->
                    if (attempt > 0) delay(1500)
                    if (!authorized() || transport == null && (!networkReady() ||
                        !directArti && TorService.getTransportGate()?.isOpenNow() != true) ||
                        !roster.isLocalAuthorized(account, identity.deviceId, receipt.requiredCapabilities))
                        return@reply
                    val onion = receiver.replyEndpoint(incoming, account, identity,
                        expectedReceipt = ack)
                    if (!kotlin.coroutines.coroutineContext.isActive ||
                        !authorized()) return@reply
                    if (transport?.send?.invoke(onion, ack) ?: RustBridge.sendDeviceOnionFrame(onion, ack)) {
                        ReceiveStats.count(ReceiveStats.Event.RECEIPT_WRITTEN)
                        if (receipt.kind == DeviceGroupFrame.Kind.ACCOUNT_STORAGE_ACK &&
                            kotlin.coroutines.coroutineContext.isActive &&
                            authorized()) {
                            // Skip only this exact redundant account-reply task.
                            // Never mark a group message delivered on socket success.
                            val id = com.securelegion.database.DelegatedGroupChunkStore(database)
                                .transferId(incoming, identity.deviceId)
                            com.securelegion.database.DelegatedGroupAccountAck(database)
                                .markSent(id, identity.deviceId, ack)
                        }
                        return@reply
                    }
                }
            }
        }
    }

    private fun pumpGroup(writers: GroupPacketWriters, account: ByteArray, identity: LocalDeviceIdentity,
                          roster: DeviceRosterStore,
                          messages: DelegatedGroupMessageOutbox,
                          delivery: DelegatedGroupDeliveryStore,
                          database: SecureLegionDatabase,
                          nowMs: Long) {
        if (!roster.isLocalAuthorized(account, identity.deviceId, 0x04, nowMs)) return
        if (GroupNameExchange.viewing != null && networkReady() && SessionManager.isUnlocked(context)) {
            runCatching { writers.groupNames.plan(database, account, identity, nowMs) }.getOrNull()?.forEach {
                writeName(writers, database, account, identity, it)
            }
        }
        if (nowMs >= nextAccountAckScanMs) {
            nextAccountAckScanMs = nowMs + 10_000L
            writers.promote {
                try {
                    val catchup = com.securelegion.database.DelegatedGroupAccountAck(database)
                    // Resolve again after each potentially slow network write.
                    val attempted = HashSet<String>()
                    repeat(4) {
                        if (!isActive || !SessionManager.isUnlocked(context) || !networkReady() ||
                            !directArti && TorService.getTransportGate()?.isOpenNow() != true ||
                            !roster.isLocalAuthorized(account, identity.deviceId, 0x06))
                            return@promote
                        val ack = catchup.due(account, identity)
                            .firstOrNull { attempted.add(it.id) } ?: return@promote
                        if (isActive && SessionManager.isUnlocked(context) &&
                            RustBridge.sendDeviceOnionFrame(ack.onion, ack.wire) &&
                            isActive && SessionManager.isUnlocked(context))
                            catchup.markSent(ack.id, identity.deviceId, ack.wire)
                    }
                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                    throw cancelled
                } catch (_: Exception) { Log.w(TAG, "Group account ACK deferred") }
            }
        }
        for (intent in messages.due(account, identity.deviceId, nowMs).take(4))
            try {
                messages.convert(intent.id, account, identity, nowMs)
                context.sendBroadcast(Intent("com.securelegion.NEW_GROUP_MESSAGE").apply {
                    setPackage(context.packageName)
                    putExtra("GROUP_ID", intent.groupId)
                })
            }
            catch (error: Exception) {
                Log.w(TAG, "Group intent deferred")
            }
        try { delivery.prepare(account, identity, nowMs) }
        catch (error: Exception) {
            Log.w(TAG, "Group delivery preparation deferred: ${error.message}")
        }
        val due = try { delivery.due(account, identity, nowMs) }
            catch (error: Exception) {
                Log.w(TAG, "Group delivery lookup deferred: ${error.message}")
                emptyList()
            }
        for (pending in due) {
            val destination = android.util.Base64.encodeToString(pending.account,
                android.util.Base64.NO_WRAP) + "/" + pending.deviceId
            writers.offer(destination) {
                try {
                    var sent = true
                    for ((index, wire) in pending.wires.withIndex()) {
                        if (!isActive || !SessionManager.isUnlocked(context) || !networkReady() ||
                            !directArti && TorService.getTransportGate()?.isOpenNow() != true ||
                            !roster.isLocalAuthorized(account, identity.deviceId, 0x04) ||
                            !delivery.stillDue(pending, identity.deviceId, index)) return@offer
                        if (!RustBridge.sendDeviceOnionFrame(pending.onion, wire)) {
                            sent = false
                            break
                        }
                    }
                    // Schedule from completion, not the time before a 35-second socket attempt.
                    if (isActive && SessionManager.isUnlocked(context))
                        delivery.defer(pending.id, System.currentTimeMillis() + if (sent) 0L else 10_000L)
                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    // Never settle or delete a packet on a socket result.
                    if (isActive && SessionManager.isUnlocked(context))
                        runCatching { delivery.defer(pending.id, System.currentTimeMillis() + 10_000L) }
                    Log.w(TAG, "Group device retry deferred")
                }
            }
        }
        if (nowMs >= nextProofScanMs) {
            nextProofScanMs = nowMs + 10_000L
            pumpProofRequests(database, account, identity, nowMs)
        }
    }

    private fun pumpProofRequests(database: SecureLegionDatabase,
                                  account: ByteArray,
                                  identity: LocalDeviceIdentity,
                                  nowMs: Long) {
        val groups = ArrayList<String>()
        database.openHelper.readableDatabase.query(SimpleSQLiteQuery(
            "SELECT group_id FROM delegated_group_states WHERE group_id>? " +
                "ORDER BY group_id LIMIT 2", arrayOf(proofScanCursor))).use { cursor ->
            while (cursor.moveToNext()) groups.add(cursor.getString(0))
        }
        if (groups.isEmpty()) {
            proofScanCursor = ""
            return
        }
        proofScanCursor = groups.last()
        val exchange = DelegatedGroupProofExchange(database)
        val states = com.securelegion.database.DelegatedGroupStateStore(database)
        for (group in groups) {
            val missing = try { states.missingHistoryAuthority(group, account, nowMs) }
                catch (error: Exception) {
                    Log.w(TAG, "Group proof scan deferred: ${error.message}")
                    continue
                }
            for ((encodedRoot, hashes) in missing) {
                val root = android.util.Base64.decode(encodedRoot,
                    android.util.Base64.DEFAULT)
                if (root.contentEquals(account)) {
                    try {
                        DelegatedGroupRootApproval(database).approveMissing(group,
                            account, identity, KeyManager.getInstance(context), nowMs)
                    } catch (error: Exception) {
                        Log.w(TAG, "Primary group approval deferred: ${error.message}")
                    }
                    continue
                }
                val key = "$group:$encodedRoot"
                if ((proofDue[key] ?: 0L) > nowMs) continue
                try {
                    val requests = exchange.request(group, root, hashes,
                        account, identity, nowMs)
                    for ((onion, wire) in requests)
                        RustBridge.sendDeviceOnionFrame(onion, wire)
                    if (requests.isNotEmpty()) {
                        if (proofDue.size >= 256)
                            proofDue.keys.firstOrNull()?.let(proofDue::remove)
                        proofDue[key] = nowMs + 30_000L
                    }
                } catch (error: Exception) {
                    Log.w(TAG, "Group proof request deferred: ${error.message}")
                }
            }
        }
        if (proofDue.size > 256) proofDue.entries.removeIf { it.value <= nowMs }
    }

    private fun cursorSnapshot(database: SecureLegionDatabase,
                               peerDeviceId: String): Map<String, Pair<Long, Long>> {
        require(peerDeviceId.length == 43)
        return database.openHelper.readableDatabase.query(SimpleSQLiteQuery(
            "SELECT topic,pushed_seq,received_seq FROM device_sync_cursors " +
                "WHERE peer_device_id=?", arrayOf(peerDeviceId)
        )).use { cursor ->
            buildMap {
                while (cursor.moveToNext()) put(cursor.getString(0),
                    cursor.getLong(1) to cursor.getLong(2))
            }
        }
    }

    private fun sourceSequence(database: SecureLegionDatabase): Long =
        database.openHelper.readableDatabase.query(SimpleSQLiteQuery(
            "SELECT COALESCE(MAX(seq),0) FROM device_sync_source_changes"
        )).use { cursor -> check(cursor.moveToFirst()); cursor.getLong(0) }

    private fun networkReady(): Boolean = directArti ||
        TorService.getCurrentTorState() == TorService.TorState.RUNNING

    private fun sendSyncApplication(host: DeviceSyncFsHost, roster: DeviceRosterStore,
                                    account: ByteArray, localId: String, peerId: String,
                                    onion: String, kind: DeviceSyncFrameV2.Kind,
                                    payload: org.json.JSONObject): Boolean {
        val capability = if (payload.optString("topic") == "group_links" ||
            payload.optString("topic") == "groups") 0x06 else 0x02
        if (!SessionManager.isUnlocked(context) ||
            !roster.isLocalAuthorized(account, localId, capability) ||
            roster.authorizedPeer(account, peerId, capability)?.onion != onion) return false
        val plaintext = DeviceSyncFrameV2.encode(kind, localId, peerId, payload)
        try {
            val sealed = host.seal(peerId, plaintext)
            if (!sealed.ready || sealed.outgoing.isEmpty()) return false
            for (wire in sealed.outgoing) {
                if (!SessionManager.isUnlocked(context) ||
                    !roster.isLocalAuthorized(account, localId, capability) ||
                    roster.authorizedPeer(account, peerId, capability)?.onion != onion) return false
                if (!RustBridge.sendDeviceOnionFrame(onion, wire)) return false
            }
            return true
        } finally { plaintext.fill(0) }
    }

    private companion object { const val TAG = "DeviceRosterRuntime" }
}
