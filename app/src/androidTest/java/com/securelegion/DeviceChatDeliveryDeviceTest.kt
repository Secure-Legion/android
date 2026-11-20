package com.securelegion

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.database.DeviceChatDeliveryStore
import com.securelegion.database.DeviceLegacyTextRelay
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.LinkedChatStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.sync.DeviceTransportFrame
import java.nio.ByteBuffer
import java.util.Base64
import kotlinx.coroutines.runBlocking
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
                    restarted.acceptAcknowledgment(received, sender, now)
                    restarted.acceptAcknowledgment(received, sender, now)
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
