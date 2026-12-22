package com.securelegion

import android.app.Notification
import android.app.NotificationManager
import android.content.Context
import android.content.ContextWrapper
import android.os.ParcelFileDescriptor
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.database.DeviceChatDeliveryStore
import com.securelegion.database.DeviceChatOutboundStore
import com.securelegion.database.DeviceLegacyTextRelay
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.LinkedChatStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.Contact
import com.securelegion.database.entities.Message
import com.securelegion.services.DeviceChatTransportRuntime
import com.securelegion.services.DirectMessageNotifications
import com.securelegion.sync.DeviceChatPayloadStore
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.sync.DeviceTransportFrame
import java.nio.ByteBuffer
import java.io.File
import java.util.Base64
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DeviceChatDeliveryDeviceTest {
    private val context
        get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val database
        get() = SecureLegionDatabase.getInstance(context, ByteArray(32) { 0x53 })

    private val db
        get() = database.openHelper.writableDatabase

    private val now = System.currentTimeMillis()
    private val a = DeviceTransportFrame.randomId()
    private val b = DeviceTransportFrame.randomId()
    private val body =
        ByteBuffer.allocate(19)
            .put(1.toByte())
            .putLong(now)
            .putInt(0)
            .put(0.toByte())
            .put("hello".toByteArray())
            .array()

    private fun enc(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    private fun register(id: LocalDeviceIdentity, account: ByteArray) {
        db.execSQL(
            """INSERT INTO authorized_devices (deviceId,accountEd,displayName,syncOnion,deviceEd,
            deviceX,mlKemPublic,certificate,capabilities,issuedAtMs,expiresAtMs,rosterEpoch,isSelf)
            VALUES (?,?,?,?,?,?,X'01',X'01',3,?,?,1,1)""",
            arrayOf(
                id.deviceId,
                enc(account),
                "test",
                id.onionAddress,
                id.signingPublicKey,
                id.encryptionPublicKey,
                now - 1_000,
                now + 86_400_000,
            ),
        )
    }

    private fun store() = DeviceTransportSessionStore(database, DeviceRosterStore(database))

    private fun establish(sender: LocalDeviceIdentity, receiver: LocalDeviceIdentity): ByteArray {
        val s = store()
        val req = s.request(a, b, receiver.deviceId, sender, now)
        val frame = DeviceTransportFrame.parse(req.wire)
        val prekey = DeviceTransportFrame.parse(s.acceptRequest(frame, receiver, now))
        assertTrue(frame.matchesReply(prekey))
        s.acceptPrekey(prekey, sender, now)
        return req.sessionId
    }

    @Test fun primaryReceivesOneSystemNotification() = checkIncomingNotification(primary = true)
    @Test fun linkedReceivesOneSystemNotification() = checkIncomingNotification(primary = false)
    @Test fun directAfterSilentHistoryReceivesOneSystemNotification() =
        checkIncomingNotification(primary = true, historyFirst = true)

    @Test fun fourMiBGifSurvivesRestartExactRetryAndStorageAck(): Unit = runBlocking {
        val image = sizedAnimatedGif(4_194_304)
        val files = DeviceSyncMediaFiles(context, { it.copyOf() }, { it.copyOf() })
        val paths = mutableListOf<String>()
        val contact = Contact(displayName = "Image recipient", solanaAddress = "test_" + enc(b),
            publicKeyBase64 = enc(b), x25519PublicKeyBase64 = enc(b), addedTimestamp = now, friendshipStatus = "CONFIRMED")
        val contactId = database.contactDao().insertContact(contact)
        try {
            LocalDeviceIdentity.loadOrCreate(context).use { sender ->
                LocalDeviceIdentity.createEphemeral().use { recipient ->
                    register(sender, a)
                    register(recipient, b)
                    establish(sender, recipient)
                    db.execSQL("INSERT INTO device_rosters (accountEd,epoch,issuedAtMs,primaryDeviceId,signedRoster,acceptedAtMs) VALUES (?,?,?,?,?,?)",
                        arrayOf(enc(b), 1, now, recipient.deviceId, byteArrayOf(1), now))
                    val outbound = DeviceChatOutboundStore(context, database, DeviceRosterStore(database), a, { it })
                    val logical = files.queueOutgoing("IMAGE", image.copyOf()) { path ->
                        paths.add(path)
                        outbound.queueApplication(contact.copy(id = contactId), "", image, 2, null, false, mediaPath = path, nowMs = now)
                    }
                    SecureLegionDatabase.closeDatabase()
                    val wire = checkNotNull(store().nextDataWire(a, sender, draftOnly = true))
                    assertArrayEquals(wire, store().dueSends(sender).single().wire)
                    store().recordSendAttempt(wire, now)
                    assertTrue(store().dueSends(sender, now).isEmpty())
                    SecureLegionDatabase.closeDatabase()
                    val session = store()
                    val retry = session.dueSends(sender, now + 180_000).single().wire
                    assertArrayEquals(wire, retry)
                    assertArrayEquals(wire, session.nextDataWire(a, sender))
                    val linked = LinkedChatStore(database, DeviceRosterStore(database), { it }, files)
                    linked.ensureSchema()
                    db.execSQL("INSERT INTO linked_chat_contacts (account_ed,x25519,display_name,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?)",
                        arrayOf(enc(a), a, "Sender", now, now))
                    val inbox = DeviceChatPayloadStore({ it }, { type, id, data ->
                        files.storeRaw(type, id, data).also { paths.add(it) }
                    }, linked)
                    val frame = DeviceTransportFrame.parse(retry)
                    val ack = session.acceptData(frame, recipient, { tx, id, bytes -> inbox.apply(tx, a, id, bytes, now) }, now)
                    val receipt = DeviceTransportFrame.parse(ack)
                    assertTrue(frame.matchesReply(receipt))
                    assertEquals(DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK, receipt.kind)
                    assertArrayEquals(ack, session.acceptData(frame, recipient, { _, _, _ -> error("Duplicate image inserted") }, now))
                    db.query(SimpleSQLiteQuery("SELECT media_path FROM linked_chat_messages WHERE message_id=?", arrayOf(logical))).use {
                        assertTrue(it.moveToFirst())
                        assertArrayEquals(image, File(it.getString(0)).readBytes())
                        assertFalse(it.moveToNext())
                    }
                    assertFalse(database.messageDao().getMessageByMessageId(logical)!!.messageDelivered)
                    session.acceptAcknowledgment(receipt, sender, now)
                    assertTrue(database.messageDao().getMessageByMessageId(logical)!!.messageDelivered)
                    assertTrue(session.dueSends(sender, now + 180_000).isEmpty())
                    android.util.Log.i("ChatMediaSizeTest", "4 MiB image delivered byte-for-byte after database reopen, retry and duplicate ACK")
                }
            }
        } finally {
            paths.forEach { File(it).delete() }
            db.execSQL("DELETE FROM contacts WHERE id=?", arrayOf(contactId))
            if (db.query("SELECT 1 FROM sqlite_master WHERE name='linked_chat_contacts'").use { it.moveToFirst() }) {
                db.execSQL("DELETE FROM linked_chat_messages WHERE account_ed=?", arrayOf(enc(a)))
                db.execSQL("DELETE FROM linked_chat_contacts WHERE account_ed=?", arrayOf(enc(a)))
            }
            for (owner in listOf(enc(a), enc(b))) {
                for (table in listOf("device_chat_requests", "device_chat_responses", "device_chat_settled",
                    "device_transport_sessions", "device_transport_jobs", "device_transport_receipts", "device_transport_epochs")) {
                    db.execSQL("DELETE FROM $table WHERE account_ed=?", arrayOf(owner))
                }
                db.execSQL("DELETE FROM device_rosters WHERE accountEd=?", arrayOf(owner))
                db.execSQL("DELETE FROM authorized_devices WHERE accountEd=?", arrayOf(owner))
            }
        }
    }

    @Test fun legacyFourMiBImageCiphertextSurvivesDatabaseReopen(): Unit = runBlocking {
        val contactId = database.contactDao().insertContact(Contact(displayName = "Legacy image",
            solanaAddress = "test_" + enc(a), publicKeyBase64 = enc(a), x25519PublicKeyBase64 = enc(a),
            addedTimestamp = now, friendshipStatus = "CONFIRMED"))
        try {
            val image = sizedAnimatedGif(4_194_304)
            val cipher = RustBridge.encryptMessageWithEvolution(String(byteArrayOf(2) + image, Charsets.ISO_8859_1), a, 0).ciphertext
            val encoded = enc(cipher)
            val message = Message(contactId = contactId, messageId = "legacy_" + enc(b), encryptedContent = "",
                isSentByMe = true, timestamp = now, signatureBase64 = "", nonceBase64 = "", messageNonce = 1L,
                messageType = "IMAGE", encryptedPayload = encoded, attachmentData = enc(image))
            val id = database.messageDao().insertMessage(message)
            SecureLegionDatabase.closeDatabase()
            val dao = database.messageDao()
            assertArrayEquals(cipher, Base64.getDecoder().decode(dao.getEncryptedPayload(id)))
            assertArrayEquals(image, Base64.getDecoder().decode(dao.getAttachmentData(id)))
            assertEquals(id, dao.getBlobLookupRows(contactId).single().id)
        } finally { db.execSQL("DELETE FROM contacts WHERE id=?", arrayOf(contactId)) }
    }

    private fun checkIncomingNotification(primary: Boolean, historyFirst: Boolean = false) = runBlocking {
        val manager = context.getSystemService(NotificationManager::class.java)
        org.junit.Assume.assumeTrue("Requires notification permission on the test profile", manager.areNotificationsEnabled())
        val testPrefs = "banner-test-" + enc(a).replace('/', '_')
        val testContext = object : ContextWrapper(context) {
            override fun getSharedPreferences(name: String, mode: Int) =
                super.getSharedPreferences(if (name == "notifications_prefs") testPrefs else name, mode)
        }
        val roster = DeviceRosterStore(database)
        val linked = if (primary) null else LinkedChatStore(database, roster, { it },
            DeviceSyncMediaFiles(context, { it }, { it })).also { it.ensureSchema() }
        val contact = if (primary) database.contactDao().insertContact(Contact(
            displayName = "Banner fixture", solanaAddress = "test_" + enc(a),
            publicKeyBase64 = enc(a), x25519PublicKeyBase64 = enc(a), addedTimestamp = now,
            friendshipStatus = "CONFIRMED")) else null
        if (!primary) db.execSQL("""INSERT INTO linked_chat_contacts
            (account_ed,x25519,display_name,created_at_ms,updated_at_ms) VALUES (?,?,?,?,?)""",
            arrayOf(enc(a), a, "Banner fixture", now, now))
        val postedIds = mutableListOf<String>()
        try {
            LocalDeviceIdentity.createEphemeral().use { sender ->
                LocalDeviceIdentity.createEphemeral().use { phone ->
                    register(sender, a)
                    register(phone, b)
                    establish(sender, phone)
                    val transport = store()
                    val runtime = DeviceChatTransportRuntime(testContext, database, roster, transport,
                        DeviceChatPayloadStore({ it }, linked = linked), b, phone, primary, { it },
                        { _, _ -> error("Unexpected media") }, { true })
                    fun next(payload: ByteArray): Pair<String, DeviceTransportFrame> {
                        val job = transport.queuePayload(a, b, phone.deviceId, payload, sender, now)
                        val id = DeviceTransportFrame.logicalId(a, sender.deviceId, job)
                        postedIds.add(id)
                        return id to DeviceTransportFrame.parse(requireNotNull(transport.nextDataWire(a, sender, true)))
                    }
                    suspend fun receive(frame: DeviceTransportFrame): ByteArray = coroutineScope {
                        requireNotNull(runtime.process(this, frame, true))
                    }
                    fun posted(id: String) = manager.activeNotifications.firstOrNull { it.tag == id }
                    suspend fun waitFor(id: String, present: Boolean) = withTimeout(5_000) {
                        while ((posted(id) != null) != present) delay(40)
                    }
                    val (id, frame) = next(body)
                    if (historyFirst) {
                        val sql = db
                        sql.beginTransaction()
                        try {
                            DeviceChatPayloadStore({ it }, linked = linked).apply(sql, a, id, body, now)
                            sql.execSQL("UPDATE messages SET isDeviceSyncImported=1 WHERE messageId=?", arrayOf(id))
                            sql.setTransactionSuccessful()
                        } finally { sql.endTransaction() }
                        assertNull(posted(id))
                    }
                    val ack = receive(frame)
                    transport.acceptAcknowledgment(DeviceTransportFrame.parse(ack), sender)
                    waitFor(id, true)
                    val notice = requireNotNull(posted(id)).notification
                    assertEquals(DirectMessageNotifications.CHANNEL_ID, notice.channelId)
                    assertEquals(NotificationManager.IMPORTANCE_HIGH, manager.getNotificationChannel(notice.channelId).importance)
                    val locked = com.securelegion.utils.SessionManager.isLocked(context) ||
                        context.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked ||
                        !context.getSystemService(android.os.PowerManager::class.java).isInteractive
                    assertEquals(if (locked) "Secure" else "Banner fixture",
                        notice.extras.getCharSequence(Notification.EXTRA_TITLE))
                    assertEquals("New message", notice.extras.getCharSequence(Notification.EXTRA_TEXT))
                    if (InstrumentationRegistry.getArguments().getString("verifySystemBanner") == "yes") {
                        // SystemUI records the exact notification key when it displays the banner.
                        val ui = InstrumentationRegistry.getInstrumentation().uiAutomation
                        val key = requireNotNull(posted(id)).key
                        withTimeout(8_000) {
                            while (true) {
                                val events = ui.executeShellCommand("logcat -b events -d -s sysui_heads_up_status:I")
                                val shown = ParcelFileDescriptor.AutoCloseInputStream(events).bufferedReader().useLines { lines ->
                                    lines.any { it.contains("[$key,1]") }
                                }
                                if (shown) break
                                delay(100)
                            }
                        }
                    }
                    manager.cancel(id, requireNotNull(posted(id)).id)
                    waitFor(id, false)
                    assertArrayEquals(ack, receive(frame))
                    val edit = JSONObject().put("target_message_id", id).put("new_text", "edited").toString().toByteArray()
                    val controlBody = ByteBuffer.allocate(14 + edit.size)
                        .put(1.toByte()).putLong(now).putInt(0).put(0x12.toByte()).put(edit).array()
                    val (editId, editFrame) = next(controlBody)
                    transport.acceptAcknowledgment(DeviceTransportFrame.parse(receive(editFrame)), sender)
                    val prefs = testContext.getSharedPreferences("notifications_prefs", Context.MODE_PRIVATE)
                    prefs.edit().putBoolean("message_content_enabled", true).commit()
                    val (previewId, previewFrame) = next(body)
                    transport.acceptAcknowledgment(DeviceTransportFrame.parse(receive(previewFrame)), sender)
                    waitFor(previewId, true)
                    assertEquals(if (locked) "New message" else "hello",
                        posted(previewId)?.notification?.extras?.getCharSequence(Notification.EXTRA_TEXT))
                    prefs.edit().putBoolean("notifications_enabled", false).commit()
                    val (silentId, silentFrame) = next(body)
                    transport.acceptAcknowledgment(DeviceTransportFrame.parse(receive(silentFrame)), sender)
                    assertNull(posted(id))
                    assertNull(posted(editId))
                    assertNull(posted(silentId))
                }
            }
        } finally {
            for (id in postedIds) manager.cancel(id, 1)
            context.deleteSharedPreferences(testPrefs)
            if (contact != null) db.execSQL("DELETE FROM contacts WHERE id=?", arrayOf(contact))
            if (!primary) {
                db.execSQL("DELETE FROM linked_chat_messages WHERE account_ed=?", arrayOf(enc(a)))
                db.execSQL("DELETE FROM linked_chat_contacts WHERE account_ed=?", arrayOf(enc(a)))
            }
            for (owner in listOf(enc(a), enc(b))) {
                for (table in listOf("device_chat_requests", "device_chat_responses", "device_chat_settled",
                    "device_transport_sessions", "device_transport_jobs", "device_transport_receipts", "device_transport_epochs"))
                    db.execSQL("DELETE FROM $table WHERE account_ed=?", arrayOf(owner))
                db.execSQL("DELETE FROM authorized_devices WHERE accountEd=?", arrayOf(owner))
            }
        }
    }

    @Test
    fun firstAccountAckRetainsSiblingsColdSession() {
        LocalDeviceIdentity.createEphemeral().use { sender ->
            LocalDeviceIdentity.createEphemeral().use { phone ->
                LocalDeviceIdentity.createEphemeral().use { desktop ->
                    db.beginTransaction()
                    try {
                        register(sender, a)
                        register(phone, b)
                        register(desktop, b)
                        val transport = store()
                        val ready = establish(sender, desktop)
                        val cold = transport.request(a, b, phone.deviceId, sender, now)
                        val job = DeviceTransportFrame.randomId()
                        val logical = DeviceTransportFrame.logicalId(a, sender.deviceId, job)
                        DeviceChatDeliveryStore.stageTargets(db, enc(b), sender.deviceId,
                            mapOf(desktop.deviceId to ready, phone.deviceId to cold.sessionId), job, logical, body, now)

                        val first = DeviceTransportFrame.parse(transport.nextDataWire(a, sender, true)!!)
                        assertEquals(desktop.deviceId, first.recipientDeviceId)
                        val ack = DeviceTransportFrame.parse(transport.acceptData(first, desktop, { _, _, _ -> true }, now))
                        assertEquals(DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK, ack.kind)
                        transport.acceptAcknowledgment(ack, sender, now)
                        assertNull(transport.nextDataWire(a, sender, true))

                        val prekey = transport.acceptRequest(DeviceTransportFrame.parse(cold.wire), phone, now)
                        transport.acceptPrekey(DeviceTransportFrame.parse(prekey), sender, now)
                        val second = DeviceTransportFrame.parse(transport.nextDataWire(a, sender, true)!!)
                        assertEquals(phone.deviceId, second.recipientDeviceId)
                        assertArrayEquals(first.jobId, second.jobId)
                        val phoneAck = DeviceTransportFrame.parse(transport.acceptData(second, phone, { _, id, bytes ->
                            assertEquals(logical, id)
                            assertArrayEquals(body, bytes)
                            false
                        }, now))
                        assertEquals(DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK, phoneAck.kind)
                        transport.acceptAcknowledgment(phoneAck, sender, now)
                        assertNull(transport.nextDataWire(a, sender))
                    } finally { db.endTransaction() }
                }
            }
        }
    }

    @Test
    fun siblingReceiptPreservesBootstrapAndBoundedWindow() {
        LocalDeviceIdentity.createEphemeral().use { sender ->
            LocalDeviceIdentity.createEphemeral().use { phone ->
                LocalDeviceIdentity.createEphemeral().use { desktop ->
                    db.beginTransaction()
                    try {
                        register(sender, a)
                        register(phone, b)
                        register(desktop, b)
                        val s = store()
                        val phoneSession = establish(sender, phone)
                        val desktopSession = establish(sender, desktop)
                        val job = s.queuePayload(a, b, phone.deviceId, body, sender, now)
                        db.execSQL(
                            """INSERT INTO device_transport_jobs (account_ed,peer_device_id,local_device_id,
                            job_id,logical_id,session_id,plaintext,created_at_ms)
                            SELECT account_ed,?,local_device_id,job_id,logical_id,?,plaintext,created_at_ms
                            FROM device_transport_jobs WHERE job_id=? AND peer_device_id=?""",
                            arrayOf(desktop.deviceId, desktopSession, job, phone.deviceId),
                        )
                        val frames =
                            List(2) {
                                DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                            }
                        val desktopData = frames.single { it.recipientDeviceId == desktop.deviceId }
                        val phoneData = frames.single { it.recipientDeviceId == phone.deviceId }
                        val ack =
                            DeviceTransportFrame.parse(
                                s.acceptData(desktopData, desktop, { _, _, _ -> true }, now)
                            )
                        assertEquals(DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK, ack.kind)
                        s.acceptAcknowledgment(ack, sender, now)
                        s.acceptAcknowledgment(ack, sender, now)
                        assertArrayEquals(phoneData.wire, s.nextDataWire(a, sender))
                        assertTrue(s.request(a, b, phone.deviceId, sender, now).wire.isEmpty())
                        repeat(16) {
                            s.queuePayload(a, b, phone.deviceId, body, sender, now + it + 1)
                        }
                        repeat(15) {
                            assertEquals(
                                1,
                                DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                                    .payload[0]
                                    .toInt(),
                            )
                        }
                        assertNull(s.nextDataWire(a, sender, true))
                        s.queuePayload(a, b, desktop.deviceId, body, sender, now + 20)
                        assertEquals(
                            desktop.deviceId,
                            DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                                .recipientDeviceId,
                        )
                        val phoneAck =
                            DeviceTransportFrame.parse(
                                s.acceptData(phoneData, phone, { _, _, _ -> true }, now)
                            )
                        s.acceptAcknowledgment(phoneAck, sender, now)
                        val resumed = DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                        assertArrayEquals(phoneSession, resumed.sessionId)
                        assertEquals(16L, resumed.counter)
                        assertEquals(0, resumed.payload[0].toInt())
                    } finally {
                        db.endTransaction()
                    }
                }
            }
        }
    }

    @Test
    fun authenticatedRepairRetainsOriginalMessageAndDurableReceipt() {
        LocalDeviceIdentity.createEphemeral().use { sender ->
            LocalDeviceIdentity.createEphemeral().use { phone ->
                db.beginTransaction()
                try {
                    register(sender, a)
                    register(phone, b)
                    val s = store()
                    val old = establish(sender, phone)
                    // Reproduce an old TX whose only bootstrap was lost before delivery.
                    db.execSQL(
                        "UPDATE device_transport_sessions SET initial_cipher=NULL WHERE direction='tx' AND session_id=?",
                        arrayOf(old),
                    )
                    val job = s.queuePayload(a, b, phone.deviceId, body, sender, now)
                    val original = DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                    val offer = sender.sign(original.replyOffer())
                    assertTrue(
                        RustBridge.verifySignature(
                            original.replyOffer(),
                            offer,
                            sender.signingPublicKey,
                        )
                    )
                    val negative =
                        DeviceTransportFrame.parse(
                            s.acceptData(
                                original,
                                phone,
                                { _, _, _ -> error("unreadable") },
                                now,
                                true,
                            )
                        )
                    assertEquals(DeviceTransportFrame.Kind.BOOTSTRAP_NEEDED, negative.kind)
                    assertTrue(original.matchesReply(negative))
                    s.acceptBootstrapNeeded(negative, sender, { _, _, _, _ -> body.copyOf() }, now)
                    s.acceptBootstrapNeeded(
                        negative,
                        sender,
                        { _, _, _, _ -> error("duplicate recovery") },
                        now,
                    )
                    val next = establish(sender, phone)
                    assertFalse(next.contentEquals(old))
                    val replacement = DeviceTransportFrame.parse(s.nextDataWire(a, sender, true)!!)
                    assertFalse(replacement.jobId.contentEquals(job))
                    var commits = 0
                    val received =
                        DeviceTransportFrame.parse(
                            s.acceptData(
                                replacement,
                                phone,
                                { _, logical, bytes ->
                                    assertEquals(
                                        DeviceTransportFrame.logicalId(a, sender.deviceId, job),
                                        logical,
                                    )
                                    assertArrayEquals(body, bytes)
                                    commits++
                                    true
                                },
                                now,
                            )
                        )
                    assertTrue(replacement.matchesReply(received))
                    assertFalse(original.matchesReply(received))
                    assertFalse(
                        RustBridge.verifySignature(
                            replacement.replyOffer(),
                            offer,
                            sender.signingPublicKey,
                        )
                    )
                    if (
                        InstrumentationRegistry.getArguments().getString("exportVectors") == "yes"
                    ) {
                        val vector =
                            JSONObject()
                                .put("encoding", "standard base64")
                                .put("sender_device_ed25519", enc(sender.signingPublicKey))
                                .put("receiver_device_ed25519", enc(phone.signingPublicKey))
                                .put("original_data", enc(original.wire))
                                .put("original_offer_signature", enc(offer))
                                .put("bootstrap_needed", enc(negative.wire))
                                .put("repair_data", enc(replacement.wire))
                                .put(
                                    "repair_application_plaintext",
                                    enc(
                                        com.securelegion.database.DeviceChatRepairStore.wrap(
                                            original,
                                            body,
                                        )
                                    ),
                                )
                                .put("original_application_plaintext", enc(body))
                                .put("repair_ack", enc(received.wire))
                                .put(
                                    "visible_message_id",
                                    DeviceTransportFrame.logicalId(a, sender.deviceId, job),
                                )
                        java.io
                            .File(context.cacheDir, "chat-delivery-public-vector.json")
                            .writeText(vector.toString(2))
                    }
                    val restarted = store()
                    assertArrayEquals(
                        received.wire,
                        restarted.acceptData(
                            replacement,
                            phone,
                            { _, _, _ -> error("duplicate commit") },
                            now,
                        ),
                    )
                    assertEquals(1, commits)
                    assertTrue(
                        DeviceChatDeliveryStore.responses(db, phone.deviceId, now + 2_000).any {
                            it.contentEquals(received.wire)
                        }
                    )
                    DeviceChatDeliveryStore.responseAttempt(db, received, false, now + 2_000)
                    fun receiptDeadline() = db.query(SimpleSQLiteQuery(
                        "SELECT next_try_at_ms FROM device_chat_responses WHERE local_device_id=? AND wire_hash=?",
                        arrayOf(phone.deviceId, received.exactWireHash))).use {
                        check(it.moveToFirst())
                        it.getLong(0)
                    }
                    val retryAt = receiptDeadline()
                    assertTrue(retryAt > now + 2_001)
                    DeviceChatDeliveryStore.wakeAfterReconnect(db, sender.deviceId, now + 2_001)
                    assertEquals(retryAt, receiptDeadline())
                    DeviceChatDeliveryStore.wakeAfterReconnect(db, phone.deviceId, now + 2_001)
                    assertEquals(now + 2_001, receiptDeadline())
                    assertTrue(
                        DeviceChatDeliveryStore.responses(db, phone.deviceId, now + 6_000).any {
                            it.contentEquals(received.wire)
                        }
                    )
                    DeviceChatDeliveryStore.responseAttempt(db, received, true, now + 6_000)
                    assertFalse(
                        DeviceChatDeliveryStore.responses(db, phone.deviceId, now + 9_000).any {
                            it.contentEquals(received.wire)
                        }
                    )
                    val expectedMessageId = DeviceTransportFrame.logicalId(a, sender.deviceId, original.jobId)
                    assertEquals(expectedMessageId, restarted.acceptAcknowledgment(received, sender, now))
                    assertEquals(expectedMessageId, restarted.acceptAcknowledgment(received, sender, now))
                    db.query(
                            SimpleSQLiteQuery(
                                "SELECT COUNT(*) FROM device_transport_jobs WHERE local_device_id=?",
                                arrayOf(sender.deviceId),
                            )
                        )
                        .use {
                            it.moveToFirst()
                            assertEquals(0, it.getInt(0))
                        }
                } finally {
                    db.endTransaction()
                }
            }
        }
    }

    @Test
    fun legacyTextWaitsForItsOwnPrimaryAndOnlyAnAuthenticatedReceiptMarksDelivered() {
        LocalDeviceIdentity.createEphemeral().use { linked ->
            LocalDeviceIdentity.createEphemeral().use { primary ->
                db.beginTransaction()
                try {
                    register(linked, a)
                    register(primary, a)
                    val roster = DeviceRosterStore(database)
                    LinkedChatStore(
                            database,
                            roster,
                            { it },
                            DeviceSyncMediaFiles(context, { it }, { it }),
                        )
                        .ensureSchema()
                    db.execSQL(
                        """INSERT INTO device_rosters (accountEd,epoch,issuedAtMs,primaryDeviceId,signedRoster,acceptedAtMs)
                        VALUES (?,1,?,?,X'01',?)""",
                        arrayOf(enc(a), now, primary.deviceId, now),
                    )
                    db.execSQL(
                        """INSERT INTO linked_chat_contacts(account_ed,x25519,display_name,created_at_ms,updated_at_ms,blocked)
                        VALUES (?,?,'legacy peer',?,?,0)""",
                        arrayOf(enc(b), DeviceTransportFrame.randomId(), now, now),
                    )
                    val id =
                        DeviceLegacyTextRelay.queue(
                            db,
                            roster,
                            a,
                            linked.deviceId,
                            b,
                            "hello",
                            { it },
                            now,
                        )
                    val first =
                        DeviceLegacyTextRelay.due(
                                db,
                                a,
                                linked.deviceId,
                                primary.deviceId,
                                { it },
                                now,
                            )
                            .single()
                    assertEquals(id, first.getString("message_id"))
                    assertEquals("hello", first.getString("text"))
                    assertTrue(
                        DeviceLegacyTextRelay.due(
                                db,
                                a,
                                linked.deviceId,
                                linked.deviceId,
                                { it },
                                now,
                            )
                            .isEmpty()
                    )
                    fun state(status: Int) =
                        JSONObject().put("op", "state").put("message_id", id).put("status", status)
                    fun status() =
                        db.query(
                                SimpleSQLiteQuery(
                                    "SELECT status FROM linked_chat_messages WHERE message_id=?",
                                    arrayOf(id),
                                )
                            )
                            .use {
                                it.moveToFirst()
                                it.getInt(0)
                            }
                    runBlocking {
                        DeviceLegacyTextRelay.receive(
                            context,
                            database,
                            roster,
                            a,
                            linked.deviceId,
                            primary.deviceId,
                            state(1),
                            now,
                        )
                    }
                    assertEquals(1, status())
                    val retry =
                        DeviceLegacyTextRelay.due(
                                db,
                                a,
                                linked.deviceId,
                                primary.deviceId,
                                { it },
                                now,
                            )
                            .single()
                    assertEquals(first.toString(), retry.toString())
                    runBlocking {
                        DeviceLegacyTextRelay.receive(
                            context,
                            database,
                            roster,
                            a,
                            linked.deviceId,
                            primary.deviceId,
                            state(2),
                            now,
                        )
                    }
                    assertEquals(2, status())
                    assertTrue(
                        DeviceLegacyTextRelay.due(
                                db,
                                a,
                                linked.deviceId,
                                primary.deviceId,
                                { it },
                                now,
                            )
                            .isEmpty()
                    )
                } finally {
                    db.endTransaction()
                }
            }
        }
    }
}
