package com.securelegion

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.Contact
import com.securelegion.services.DeviceChatTransportRuntime
import com.securelegion.sync.DeviceChatPayloadStore
import com.securelegion.sync.DeviceTransportFrame
import java.nio.ByteBuffer
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Opt-in on an isolated test profile. Both endpoints and the Tor onion belong to this test. */
@RunWith(AndroidJUnit4::class)
class DeviceChatOnionRoundTripDeviceTest {
    @Test(timeout = 300_000)
    fun signedReceiptOnSameOnionStream() = runBlocking {
        assumeTrue(InstrumentationRegistry.getArguments().getString("testC0Onion") == "yes")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val database = SecureLegionDatabase.getInstance(context, ByteArray(32) { 0x53 })
        val db = database.openHelper.writableDatabase
        val roster = DeviceRosterStore(database)
        val session = DeviceTransportSessionStore(database, roster)
        val a = DeviceTransportFrame.randomId()
        val b = DeviceTransportFrame.randomId()
        val now = System.currentTimeMillis()
        val account = Base64.getEncoder().encodeToString(a)
        val contactId =
            database
                .contactDao()
                .insertContact(
                    Contact(
                        displayName = "Isolated delivery test",
                        solanaAddress = "test_$now",
                        publicKeyBase64 = account,
                        x25519PublicKeyBase64 = account,
                        addedTimestamp = now,
                        friendshipStatus = "CONFIRMED",
                    )
                )
        try {
            assertEquals("Arti bootstrapped", RustBridge.initializeTor())
            LocalDeviceIdentity.createEphemeral().use { sender ->
                LocalDeviceIdentity.createEphemeral().use { receiver ->
                    for ((id, owner) in listOf(sender to a, receiver to b)) {
                        db.execSQL(
                            """INSERT INTO authorized_devices(deviceId,accountEd,displayName,syncOnion,deviceEd,
                            deviceX,mlKemPublic,certificate,capabilities,issuedAtMs,expiresAtMs,rosterEpoch,isSelf)
                            VALUES (?,?,?,?,?,?,X'01',X'01',3,?,?,1,1)""",
                            arrayOf(
                                id.deviceId,
                                Base64.getEncoder().encodeToString(owner),
                                "fixture",
                                id.onionAddress,
                                id.signingPublicKey,
                                id.encryptionPublicKey,
                                now - 1_000,
                                now + 600_000,
                            ),
                        )
                    }
                    val onion =
                        receiver.withTorServiceSeed { RustBridge.createDeviceOnionService(it) }
                    assertEquals(receiver.onionAddress, onion)
                    assertTrue(RustBridge.startDeviceOnionListener())
                    val worker =
                        launch(Dispatchers.IO) {
                            DeviceChatTransportRuntime(
                                    context,
                                    database,
                                    roster,
                                    session,
                                    DeviceChatPayloadStore({ it }),
                                    b,
                                    receiver,
                                    false,
                                    { it },
                                    { _, _ -> error("unexpected media") },
                                    { true },
                                )
                                .run()
                        }
                    suspend fun exchange(wire: ByteArray): DeviceTransportFrame {
                        val frame = DeviceTransportFrame.parse(wire)
                        for (attempt in 1..4) {
                            val response =
                                RustBridge.sendDeviceChatFrame(
                                    receiver.onionAddress,
                                    wire,
                                    sender.sign(frame.replyOffer()),
                                )
                            if (response != null && response.isNotEmpty()) {
                                val parsed = DeviceTransportFrame.parse(response)
                                assertTrue(frame.matchesReply(parsed))
                                assertTrue(parsed.verify(receiver.signingPublicKey))
                                return parsed
                            }
                            delay(2_000)
                        }
                        error("No signed same-stream reply to ${frame.kind} on the test onion")
                    }
                    try {
                        val request = session.request(a, b, receiver.deviceId, sender)
                        session.acceptPrekey(exchange(request.wire), sender)
                        val body =
                            ByteBuffer.allocate(19)
                                .put(1.toByte())
                                .putLong(now)
                                .putInt(0)
                                .put(0.toByte())
                                .put("hello".toByteArray())
                                .array()
                        val job = session.queuePayload(a, b, receiver.deviceId, body, sender)
                        val data = requireNotNull(session.nextDataWire(a, sender, true))
                        val ack = exchange(data)
                        session.acceptAcknowledgment(ack, sender)
                        assertArrayEquals(ack.wire, exchange(data).wire)
                        val id = DeviceTransportFrame.logicalId(a, sender.deviceId, job)
                        db.query(
                                SimpleSQLiteQuery(
                                    "SELECT COUNT(*) FROM messages WHERE contactId=? AND messageId=?",
                                    arrayOf(contactId, id),
                                )
                            )
                            .use {
                                it.moveToFirst()
                                assertEquals(1, it.getInt(0))
                            }
                    } finally {
                        worker.cancelAndJoin()
                        RustBridge.stopDeviceOnionListener()
                    }
                }
            }
        } finally {
            RustBridge.shutdownArti()
            db.execSQL("DELETE FROM contacts WHERE id=?", arrayOf(contactId))
            for (owner in listOf(a, b)) {
                val encoded = Base64.getEncoder().encodeToString(owner)
                for (table in
                    listOf(
                        "device_chat_requests",
                        "device_chat_responses",
                        "device_chat_settled",
                        "device_transport_sessions",
                        "device_transport_jobs",
                        "device_transport_receipts",
                        "device_transport_epochs",
                    )) db.execSQL("DELETE FROM $table WHERE account_ed=?", arrayOf(encoded))
                db.execSQL("DELETE FROM authorized_devices WHERE accountEd=?", arrayOf(encoded))
            }
        }
    }
}
