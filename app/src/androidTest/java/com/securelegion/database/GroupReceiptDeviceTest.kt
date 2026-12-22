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

    internal inner class Peer(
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

    private fun pairedGroup(test: (Peer, Peer, String) -> Unit) = isolated { a, b ->
        val group = a.groups.createGroup("Test", a.account, a.device)
        a.groups.inviteMember(group, a.account, b.account, a.device)
        a.settle(b.receive(a.next()))
        val exchange = GroupNameExchange()
        GroupNameExchange.viewing = group
        try {
            assertTrue(exchange.plan(a.db, a.account, a.device).isEmpty())
            assertTrue(b.groups.acceptInvite(group, b.account, b.device))
            b.settle(a.receive(b.next()))
            test(a, b, group)
        } finally {
            GroupNameExchange.viewing = null
        }
    }

    private fun Peer.profileCounts(): List<Int> = listOf("crdt_op_log", "delegated_group_inbound_receipts",
        "delegated_group_delivery_batches", "delegated_group_message_outbox", "delegated_group_inbox",
        "delegated_group_delivery_progress").map { table ->
        sql.query("SELECT count(*) FROM $table").use { it.moveToFirst(); it.getInt(0) }
    }

    private fun Peer.labels(group: String) = kotlinx.coroutines.runBlocking {
        GroupMemberLabels.resolve(db, group, account, groups.read(group, account), "Group member")
    }

    private fun Peer.control(exchange: GroupNameExchange, packet: GroupNameExchange.Packet,
                             username: () -> String? = { error("unexpected local name lookup") }) =
        exchange.handle(db, account, device, DeviceGroupFrame.parse(packet.wire), username)

    @Test fun nonContactsRenameAndClearWithoutRewritingHistory() = pairedGroup { a, b, group ->
        b.send(group, "original")
        b.settle(a.receive(b.next()))
        val message = a.groups.display(group, a.account).messages.single()
        fun label() = a.labels(group).getValue(message.author).name
        assertEquals("Group member", label())
        val beforeA = a.profileCounts()
        val beforeB = b.profileCounts()
        var now = System.currentTimeMillis()
        val requester = GroupNameExchange { now }
        val responder = GroupNameExchange { now }
        fun update(name: String) {
            GroupNameExchange.viewing = group
            val request = requester.plan(a.db, a.account, a.device).single()
            assertTrue(requester.stillAuthorized(a.db, a.account, a.device, request))
            val query = DeviceGroupFrame.parse(request.wire)
            assertEquals(Kind.NAME_REQUEST, query.kind)
            assertEquals(70, query.openChunk(b.device).size)
            assertTrue(runCatching { DeviceGroupFrame.committedAck(query, b.account, b.device, b.roster) }.isFailure)
            GroupNameExchange.viewing = null
            val response = checkNotNull(b.control(responder, request) { name })
            assertTrue(responder.stillAuthorized(b.db, b.account, b.device, response))
            val answer = DeviceGroupFrame.parse(response.wire)
            assertEquals(Kind.NAME_REPLY, answer.kind)
            assertEquals(135, answer.openChunk(a.device).size)
            assertNull(a.control(requester, response))
            assertTrue(runCatching { a.control(requester, response) }.isFailure)
            now += 61_000L
            assertNull(b.control(GroupNameExchange { now }, request))
            GroupNameExchange.viewing = group
            assertTrue(requester.plan(a.db, a.account, a.device).isEmpty())
        }
        update("Luna")
        assertEquals("Luna", label())
        now += 15 * 60_000L
        update("Nova")
        fun cached(time: Long) = GroupNameExchange.names(a.db, group, a.account,
            a.groups.read(group, a.account), now = time)
        assertEquals("Nova", cached(now).values.single())
        assertTrue(cached(now + 86_400_000).isEmpty())
        now += 16 * 60_000L
        assertTrue(GroupNameExchange { now }.plan(a.db, a.account, a.device).isEmpty())
        now += 45 * 60_000L
        update("")
        assertEquals("", cached(now).values.single())
        assertEquals(beforeA, a.profileCounts())
        assertEquals(beforeB, b.profileCounts())
        assertEquals(message, a.groups.display(group, a.account).messages.single())
    }

    @Test fun privateAliasAndBlockOverrideSharedName() = pairedGroup { a, b, group ->
        b.send(group, "before")
        b.settle(a.receive(b.next()))
        val author = a.groups.display(group, a.account).messages.single().author
        fun label() = a.labels(group).getValue(author).name
        val requester = GroupNameExchange()
        val responder = GroupNameExchange()
        val query = requester.plan(a.db, a.account, a.device).single()
        val reply = checkNotNull(b.control(responder, query) { "Chosen" })
        a.control(requester, reply)
        assertEquals("Chosen", label())
        kotlinx.coroutines.runBlocking {
            a.db.contactDao().insertContact(com.securelegion.database.entities.Contact(
                publicKeyBase64 = b64(b.account).trimEnd('='), displayName = "Saved", nickname = "Private",
                solanaAddress = "local", x25519PublicKeyBase64 = b64(b.device.encryptionPublicKey),
                addedTimestamp = System.currentTimeMillis()))
        }
        assertEquals("Private", label())
        val reverse = responder.plan(b.db, b.account, b.device).single()
        val own = checkNotNull(a.control(requester, reverse) { "Owner" })
        b.control(responder, own)
        assertEquals("Owner", GroupNameExchange.names(b.db, group, b.account,
            b.groups.read(group, b.account)).values.single())
        a.sql.execSQL("UPDATE contacts SET isBlocked=1")
        assertEquals("Group member", label())
        assertFalse(requester.stillAuthorized(a.db, a.account, a.device, own))
        assertTrue(runCatching { a.control(requester, reverse) { "Owner" } }.isFailure)
        assertTrue(GroupNameExchange.names(a.db, group, a.account,
            a.groups.read(group, a.account)).isEmpty())
    }

    @Test fun refusedAndStaleProfilesCannotBlockOrdinaryMessages() = pairedGroup { a, b, group ->
        var now = System.currentTimeMillis()
        val requester = GroupNameExchange { now }
        val responder = GroupNameExchange { now }
        val packet = requester.plan(a.db, a.account, a.device).single()
        val reply = checkNotNull(b.control(responder, packet) { "Account" })
        val bad = reply.wire.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertTrue(runCatching { a.control(requester, reply.copy(wire = bad)) }.isFailure)
        assertFalse(responder.stillAuthorized(b.db, b.account, b.device, reply.copy(membership = "old")))
        assertFalse(responder.stillAuthorized(b.db, b.account, b.device, reply.copy(recipientRosterHash = ByteArray(32))))
        now += 121_000L
        val retry = requester.plan(a.db, a.account, a.device).single()
        assertTrue(runCatching { a.control(requester, reply) }.isFailure)
        assertFalse(requester.stillAuthorized(a.db, a.account, a.device, packet))
        val updated = checkNotNull(b.control(responder, retry) { "New name" })
        b.sql.execSQL("UPDATE authorized_devices SET expiresAtMs=1 WHERE isSelf=1")
        assertFalse(responder.stillAuthorized(b.db, b.account, b.device, updated))
        b.sql.execSQL("UPDATE authorized_devices SET expiresAtMs=? WHERE isSelf=1", arrayOf(now + 86_400_000))
        now += 301_000L
        assertTrue(runCatching { a.control(requester, updated) }.isFailure)
        assertTrue(GroupNameExchange.names(a.db, group, a.account, a.groups.read(group, a.account)).isEmpty())
        a.send(group, "after")
        a.settle(b.receive(a.next()))
        assertEquals("after", b.groups.display(group, b.account).messages.single().text)
        assertNotEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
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

    /** Hold the first sealed batch across a scheduler restart and add more work behind it. */
    @Test fun delayedBurstPreservesRoleOrderAndExactReceiptCoverage() = pairedGroup { a, b, group ->
        val count = InstrumentationRegistry.getArguments().getString("burstCount")?.toInt() ?: 48
        require(count in setOf(48, 120))
        val barrier = if (count == 120) 48 else 35
        val bodies = (1..count).map { "burst-$it" }
        bodies.take(barrier).forEach { a.send(group, it) }
        val first = a.next()
        val now = System.currentTimeMillis()
        a.delivery.defer(first.id, now)
        val restarted = DelegatedGroupDeliveryStore(a.db)
        assertTrue(restarted.due(a.account, a.device, now + 9999).isEmpty())
        val retry = restarted.due(a.account, a.device, now + 10000).single()
        assertTrue(first.id == retry.id && first.wires.size == retry.wires.size &&
            first.wires.indices.all { first.wires[it].contentEquals(retry.wires[it]) })
        val rights = JSONObject().put("can_invite", true).put("can_remove", false)
            .put("can_change_info", false).put("can_delete_messages", false)
            .put("can_pin_messages", false).put("can_add_admins", false)
        a.groups.setRole(group, a.account, b.account, "Admin", rights, null, a.device)
        bodies.drop(barrier).forEach { a.send(group, it) }
        assertEquals(0, restarted.prepare(a.account, a.device))
        assertTrue(b.groups.display(group, b.account).messages.isEmpty())
        var batch = retry
        var countAtReceiver = 0
        var promoted = false
        var batches = 0
        while (true) {
            assertTrue("Repeated completed origins", ++batches <= 12)
            val ack = b.receive(batch)
            if (batches == 1) {
                val duplicate = b.receiver.receive(batch.wires.first(), b.account, b.device)
                assertTrue(duplicate.duplicate)
                assertArrayEquals(ack, duplicate.ack)
            }
            assertTrue(restarted.acknowledge(ack, a.account, a.device))
            assertFalse(restarted.acknowledge(ack, a.account, a.device))
            val incoming = b.groups.display(group, b.account, limit = 200)
            val n = incoming.messages.size
            assertTrue(n in countAtReceiver..(countAtReceiver + 32))
            assertTrue(incoming.messages.map { it.text }.toSet() == bodies.take(n).toSet())
            if (incoming.roleEvents.isEmpty()) {
                assertFalse(promoted)
                assertTrue(n <= barrier)
            } else {
                assertTrue(incoming.roleEvents.single().promoted)
                if (!promoted) assertEquals(barrier, n)
                promoted = true
            }
            countAtReceiver = n
            val sender = a.groups.display(group, a.account, limit = 200)
            assertEquals(count - n, sender.messages.count { it.deliveryStatus == "Pending" })
            if (restarted.prepare(a.account, a.device) == 0) break
            batch = restarted.due(a.account, a.device).single()
        }
        assertEquals(count, countAtReceiver)
        assertTrue(promoted)
        assertTrue(restarted.due(a.account, a.device).isEmpty())
        val sent = a.groups.display(group, a.account, limit = 200).messages
        val received = b.groups.display(group, b.account, limit = 200).messages
        assertEquals(count, received.map { it.id }.distinct().size)
        assertTrue(received.associate { it.id to it.text } == sent.associate { it.id to it.text })
    }

    @Test fun deferredGroupDoesNotBlockAnotherGroupOnTheSameDevice() = pairedGroup { a, b, first ->
        val second = a.groups.createGroup("Second", a.account, a.device)
        a.groups.inviteMember(second, a.account, b.account, a.device)
        a.settle(b.receive(a.next()))
        assertTrue(b.groups.acceptInvite(second, b.account, b.device))
        b.settle(a.receive(b.next()))

        a.send(first, "first")
        val waiting = a.next()
        val later = System.currentTimeMillis() + 60_000L
        a.delivery.defer(waiting.id, later)
        a.send(second, "second")
        val ready = a.next()
        assertNotEquals(waiting.id, ready.id)
        val receipt = b.receive(ready)
        a.settle(receipt)
        assertFalse(a.delivery.acknowledge(receipt, a.account, a.device))
        assertEquals("Pending", a.groups.display(first, a.account).messages.single().deliveryStatus)
        assertNull(a.groups.display(second, a.account).messages.single().deliveryStatus)
        assertTrue(b.groups.display(first, b.account).messages.isEmpty())
        assertEquals(0, a.delivery.prepare(a.account, a.device))
        assertTrue(a.delivery.due(a.account, a.device, later + 9999).isEmpty())
        val retry = a.delivery.due(a.account, a.device, later + 10000).single()
        assertTrue(waiting.id == retry.id)
        a.settle(b.receive(retry))
        assertEquals(0, a.delivery.prepare(a.account, a.device))
        assertTrue(a.delivery.due(a.account, a.device, later + 10000).isEmpty())
        assertNull(a.groups.display(first, a.account).messages.single().deliveryStatus)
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

    /** Real encrypted packets, but no network or account enrollment. Hold back two
     * destinations, then deliver in a different order and rotate the sender. */
    @Test fun fourAccountsCatchUpIndependently() = isolated { a, b ->
        Peer().use { c ->
            Peer().use { d ->
                val peers = listOf(a, b, c, d)
                for (owner in peers) for (peer in peers) {
                    if (owner !== peer && (owner == c || owner == d || peer == c || peer == d)) {
                        owner.rosters.acceptSignedRoster(peer.roster, peer.account, null)
                    }
                }
                val group = a.groups.createGroup("Offline group", a.account, a.device)
                fun pending(sender: Peer): Map<String, DelegatedGroupDeliveryStore.Due> {
                    sender.delivery.prepare(sender.account, sender.device)
                    return sender.delivery.due(sender.account, sender.device).associateBy { it.deviceId }
                }
                fun deliver(sender: Peer, packets: Map<String, DelegatedGroupDeliveryStore.Due>,
                            recipients: List<Peer>) {
                    for (peer in recipients) {
                        val packet = packets.getValue(peer.device.deviceId)
                        val ack = peer.receive(packet)
                        sender.settle(ack)
                    }
                }
                for (index in 1..3) {
                    val joining = peers[index]
                    a.groups.inviteMember(group, a.account, joining.account, a.device)
                    deliver(a, pending(a), peers.subList(1, index + 1))
                    assertTrue(joining.groups.acceptInvite(group, joining.account, joining.device))
                    deliver(joining, pending(joining), peers.take(index))
                }
                val expected = (1..120).map { "sequence-$it" }
                a.send(group, expected.first())
                val initial = pending(a)
                assertEquals(3, initial.size)
                val ack = b.receive(initial.getValue(b.device.deviceId))
                assertEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
                a.settle(ack)
                assertFalse(a.delivery.acknowledge(ack, a.account, a.device))
                assertNotEquals("Pending", a.groups.display(group, a.account).messages.single().deliveryStatus)
                val remaining = a.delivery.due(a.account, a.device)
                assertEquals(setOf(c.device.deviceId, d.device.deviceId), remaining.map { it.deviceId }.toSet())
                deliver(a, initial, listOf(d, c))
                // Keep A offline while the other installations exchange the second message.
                b.send(group, expected[1])
                val second = pending(b)
                deliver(b, second, listOf(d, c))
                assertEquals(a.device.deviceId, b.delivery.due(b.account, b.device).single().deviceId)
                deliver(b, second, listOf(a))
                for (index in 2 until expected.size) {
                    val sender = peers[index % peers.size]
                    sender.send(group, expected[index])
                    deliver(sender, pending(sender), peers.reversed().filter { it !== sender })
                }
                fun history(peer: Peer) = peer.groups.display(group, peer.account, limit = 200).messages
                val reference = history(a).associate { it.id to it.text }
                assertEquals(expected.size, reference.size)
                assertTrue(reference.values.toSet() == expected.toSet())
                for (peer in peers) {
                    assertTrue(peer.delivery.due(peer.account, peer.device).isEmpty())
                    val latest = peer.groups.display(group, peer.account)
                    assertEquals(100, latest.messages.size)
                    assertTrue(latest.hasOlder)
                    val full = history(peer)
                    assertEquals(120, full.size)
                    assertTrue(full.associate { it.id to it.text } == reference)
                    assertTrue(full.none { it.deliveryStatus == "Pending" })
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
