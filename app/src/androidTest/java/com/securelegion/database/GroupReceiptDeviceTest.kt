package com.securelegion.database

import android.util.Base64
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.sync.DeviceGroupFrame
import com.securelegion.sync.DeviceGroupFrame.Kind
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.Closeable

/** No sockets or enrolled devices. Each side has a separate database and a native signed roster. */
@RunWith(AndroidJUnit4::class)
class GroupReceiptDeviceTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private inner class Peer(
        val device: LocalDeviceIdentity = LocalDeviceIdentity.createEphemeral(),
        extra: LocalDeviceIdentity? = null,
        primary: Peer? = null
    ) : Closeable {
        val db = Room.inMemoryDatabaseBuilder(app, SecureLegionDatabase::class.java).build()
        val sql = db.openHelper.writableDatabase
        val account: ByteArray
        val roster: ByteArray
        val rosters = DeviceRosterStore(db)
        val groups = DelegatedGroupStateStore(db)
        val receiver = DelegatedGroupReceiver(db)
        val delivery = DelegatedGroupDeliveryStore(db)

        init {
            SecureLegionDatabase.createDeviceSyncTables(sql)
            DeviceChatDeliveryStore.createTables(sql)
            if (primary == null) {
                LocalDeviceIdentity.createEphemeral().use { root ->
                    account = root.signingPublicKey.copyOf()
                    roster = signRoster(root, extra)
                }
            } else {
                account = primary.account
                roster = primary.roster
            }
            rosters.acceptSignedRoster(roster, account, device.deviceId)
        }

        private fun signRoster(root: LocalDeviceIdentity, extra: LocalDeviceIdentity?): ByteArray {
            val now = System.currentTimeMillis()
            return root.withSyncKeys { seed, _ ->
                fun issue(data: JSONObject, field: String): ByteArray {
                    val output = RustBridge.deviceAuthorization(data.toString().toByteArray(), seed)
                    return Base64.decode(JSONObject(String(output)).getString(field), Base64.DEFAULT)
                }
                fun entry(member: LocalDeviceIdentity, caps: Int): JSONObject {
                    val kem = member.mlKemPublicKey()
                    val claims = JSONObject()
                        .put("account_ed", b64(account)).put("device_ed", b64(member.signingPublicKey))
                        .put("device_x", b64(member.encryptionPublicKey))
                        .put("ml_kem_public_hash", b64(DeviceGroupFrame.hash(kem)))
                        .put("onion", member.onionAddress.removeSuffix(".onion"))
                        .put("issued_at_ms", now).put("expires_at_ms", now + 86_400_000L)
                        .put("capabilities", caps)
                    val cert = issue(JSONObject().put("operation", "issue_certificate")
                        .put("claims", claims), "certificate")
                    return JSONObject().put("certificate", b64(cert))
                        .put("ml_kem_public", b64(kem)).put("name", "Test")
                }
                val entries = JSONArray().put(entry(device, 7))
                if (extra != null) entries.put(entry(extra, 4))
                issue(JSONObject().put("operation", "issue_roster")
                    .put("epoch", 1).put("issued_at_ms", now)
                    .put("primary_device_id", device.deviceId)
                    .put("entries", entries), "roster")
            }
        }

        fun send(group: String, body: String) {
            val outbox = DelegatedGroupMessageOutbox(db)
            outbox.convert(outbox.enqueue(group, account, device.deviceId, body).id, account, device)
        }

        fun next(): DelegatedGroupDeliveryStore.Due {
            delivery.prepare(account, device)
            return delivery.due(account, device).single()
        }

        fun receive(batch: DelegatedGroupDeliveryStore.Due): ByteArray {
            val results = batch.wires.map { receiver.receive(it, account, device) }
            assertEquals(1, results.count { it.complete && !it.duplicate })
            return checkNotNull(results.last().ack)
        }

        fun settle(ack: ByteArray) = assertTrue(delivery.acknowledge(ack, account, device))
        override fun close() {
            device.close()
            db.close()
        }
    }

    private fun isolated(extra: LocalDeviceIdentity? = null, test: (Peer, Peer) -> Unit) {
        assumeTrue(app.packageName.endsWith(".pqtest") && android.os.Build.MODEL.contains("sdk_gphone"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        Peer().use { a -> Peer(extra = extra).use { b ->
            a.rosters.acceptSignedRoster(b.roster, b.account, null)
            b.rosters.acceptSignedRoster(a.roster, a.account, null)
            test(a, b)
        } }
    }

    @Test fun droppedReplyReturnsExactReceiptAndClearsOnlyAfterVerification() = isolated { a, b ->
        val group = a.groups.createGroup("Fixture", a.account, a.device)
        a.groups.inviteMember(group, a.account, b.account, a.device)
        a.settle(b.receive(a.next()))
        assertTrue(b.groups.acceptInvite(group, b.account, b.device))
        b.settle(a.receive(b.next()))
        a.send(group, "fixture")
        val packet = a.next()
        val wire = packet.wires.first()
        val frame = DeviceGroupFrame.parse(wire)
        val ack = b.receive(packet)
        assertEquals(Kind.ACCOUNT_STORAGE_ACK, DeviceGroupFrame.parse(ack).kind)
        assertEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
        assertTrue(b.receiver.replyEndpoint(frame, b.account, b.device,
            expectedReceipt = ack) == a.device.onionAddress)
        val replay = b.receiver.receive(wire, b.account, b.device)
        assertTrue(replay.duplicate)
        assertArrayEquals(ack, replay.ack)
        assertEquals("fixture", b.groups.display(group, b.account).messages.single().text)

        val invalid = ack.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertTrue(runCatching { a.delivery.acknowledge(invalid, a.account, a.device) }.isFailure)
        assertTrue(runCatching { b.receiver.replyEndpoint(frame, b.account, b.device,
            expectedReceipt = invalid) }.isFailure)
        val id = DelegatedGroupChunkStore(b.db).transferId(frame, b.device.deviceId)
        val replies = DelegatedGroupAccountAck(b.db)
        replies.markSent(id, b.device.deviceId, invalid)
        assertTrue(replies.due(b.account, b.device).any { it.id == id })
        replies.markSent(id, b.device.deviceId, ack)
        assertFalse(replies.due(b.account, b.device).any { it.id == id })
        b.sql.execSQL("UPDATE authorized_devices SET capabilities=4 WHERE isSelf=1")
        assertTrue(runCatching { b.receiver.receive(wire, b.account, b.device) }.isFailure)
        b.sql.execSQL("UPDATE authorized_devices SET capabilities=7, expiresAtMs=1 WHERE isSelf=1")
        assertTrue(runCatching { b.receiver.receive(wire, b.account, b.device) }.isFailure)

        a.sql.beginTransaction()
        try {
            a.sql.execSQL("UPDATE delegated_group_delivery_batches SET operation_hashes='[]' WHERE id=?",
                arrayOf(packet.id))
            assertTrue(runCatching { a.delivery.acknowledge(ack, a.account, a.device) }.isFailure)
        } finally { a.sql.endTransaction() }
        assertEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
        a.settle(ack)
        assertNotEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
    }

    @Test fun firstDeviceReceiptClearsPendingAndKeepsTheOfflineCopyDue() {
        LocalDeviceIdentity.createEphemeral().use { extra ->
            isolated(extra) { a, b ->
                Peer(extra, primary = b).use { secondary ->
                    secondary.rosters.acceptSignedRoster(a.roster, a.account, null)
                    val group = a.groups.createGroup("Fixture", a.account, a.device)
                    fun sendToBoth(): Map<String, DelegatedGroupDeliveryStore.Due> {
                        a.delivery.prepare(a.account, a.device)
                        val packets = a.delivery.due(a.account, a.device).associateBy { it.deviceId }
                        assertEquals(setOf(b.device.deviceId, extra.deviceId), packets.keys)
                        return packets
                    }
                    fun confirm(peer: Peer, packet: DelegatedGroupDeliveryStore.Due) {
                        val ack = peer.receive(packet)
                        assertEquals(Kind.DEVICE_STORAGE_ACK, DeviceGroupFrame.parse(ack).kind)
                        val replay = peer.receiver.receive(packet.wires.first(), peer.account, peer.device)
                        assertTrue(replay.duplicate)
                        assertArrayEquals(ack, replay.ack)
                        a.settle(ack)
                    }
                    a.groups.inviteMember(group, a.account, b.account, a.device)
                    val invites = sendToBoth()
                    confirm(b, invites.getValue(b.device.deviceId))
                    confirm(secondary, invites.getValue(extra.deviceId))
                    assertTrue(b.groups.acceptInvite(group, b.account, b.device))
                    b.settle(a.receive(b.next()))
                    a.send(group, "delayed")
                    val packets = sendToBoth()
                    assertEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
                    confirm(b, packets.getValue(b.device.deviceId))
                    assertNotEquals("Pending", DelegatedGroupStateStore(a.db)
                        .display(group, a.account).messages.single().deliveryStatus)
                    val queued = DelegatedGroupDeliveryStore(a.db).due(a.account, a.device).single()
                    assertEquals(packets.getValue(extra.deviceId).id, queued.id)
                    confirm(secondary, queued)
                    assertTrue(a.delivery.due(a.account, a.device).isEmpty())
                    assertTrue(DelegatedGroupAccountAck(secondary.db)
                        .due(secondary.account, secondary.device).isEmpty())
                    for (peer in listOf(b, secondary)) {
                        assertEquals("delayed", peer.groups.display(group, peer.account).messages.single().text)
                    }
                }
            }
        }
    }

    @Test fun reorderedEncryptedChunksAssembleOnce() = isolated { a, b ->
        val store = DelegatedGroupChunkStore(b.db)
        val size = DeviceGroupFrame.CHUNK_BYTES
        val body = ByteArray(size * 2 + 7) { (it % 251).toByte() }
        val frames = (0..2).map { i ->
            DeviceGroupFrame.sealChunk(Kind.DATA, a.account, b.account, b.device.deviceId,
                b.device.encryptionPublicKey, b.device.mlKemPublicKey(), a.device, a.roster,
                ByteArray(32) { 1 }, ByteArray(32) { 2 }, DeviceGroupFrame.hash(body), body.size,
                i, body.copyOfRange(i * size, minOf((i + 1) * size, body.size)))
        }
        fun stage(i: Int): DelegatedGroupChunkStore.Complete? {
            val frame = frames[i]
            assertTrue(frame.verify(a.device.signingPublicKey, 4))
            return store.stage(frame, b.device.deviceId, frame.openChunk(b.device))
        }
        for (i in listOf(2, 0, 2)) assertNull(stage(i))
        assertArrayEquals(body, checkNotNull(stage(1)).bundle)
    }
}
