package com.securelegion

import android.app.Activity
import android.content.Intent
import android.os.SystemClock
import android.util.Base64
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import android.widget.TextView
import androidx.core.view.descendants
import androidx.lifecycle.Lifecycle
import androidx.room.withTransaction
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.*
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.DeviceTransportSessionStore
import com.securelegion.database.LinkedChatStore
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.services.DeviceChatTransportRuntime
import com.securelegion.sync.DeviceChatPayloadStore
import com.securelegion.sync.DeviceTransportFrame
import com.securelegion.database.dao.*
import com.securelegion.database.entities.*
import com.securelegion.models.ContactCard
import com.securelegion.services.MessageService
import com.securelegion.utils.SessionManager
import com.securelegion.utils.SupportChatRepository
import com.securelegion.views.EncryptionBadge
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.web3j.crypto.MnemonicUtils
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class SessionBadgeDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext

    private fun freshAccount(): KeyManager {
        assumeTrue(app.packageName.endsWith(".pqtest"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        val keys = KeyManager.getInstance(app)
        check(!keys.isInitialized())
        val mnemonic = MnemonicUtils.generateMnemonic(SecureRandom().generateSeed(32))
        keys.initializeFromSeed(mnemonic)
        keys.setupAccountPassword(keys.generateSystemPasswordPublic(), false)
        keys.storeMainWalletSeed(mnemonic)
        keys.precomputeAllOnionAddresses()
        keys.storeUsernameFromDeviceSync("LocalFixture")
        keys.storeIPFSCID("local-test")
        keys.storeContactPin("012345")
        SessionManager.setUnlocked(app)
        return keys
    }

    private fun b64(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun activity(type: Class<*>, id: Long) = Intent(app, type)
        .putExtra("CONTACT_ID", id).putExtra("CONTACT_NAME", "Alex")
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private fun <T : Activity> ActivityScenario<T>.waitFor(label: String, test: (T) -> Boolean) {
        val until = SystemClock.uptimeMillis() + 12000
        do {
            var ready = false
            onActivity { ready = test(it) }
            if (ready) return
            SystemClock.sleep(75)
        } while (SystemClock.uptimeMillis() < until)
        fail("Timed out waiting for $label")
    }

    private fun visibleText(text: Int): TextView? = WindowInspector.getGlobalWindowViews()
        .filterIsInstance<ViewGroup>().asSequence().flatMap { it.descendants }
        .filterIsInstance<TextView>().firstOrNull { it.isShown && it.text.toString() == app.getString(text) }

    private fun Activity.badge() = findViewById<EncryptionBadge>(R.id.encryptionBadge)
    private fun Activity.matches(title: Int) = badge().isShown && badge().isClickable &&
        badge().contentDescription == getString(R.string.pqe_accessibility, getString(title))

    @Test fun signedReceiveAndLocalSurfaces() = runBlocking {
        val keys = freshAccount()
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val dao = db.contactKeyChainDao()
        val (ed, signing) = RustBridge.generateKeypair().map { it as ByteArray }
        val pair = RustBridge.generateHybridKEMKeypairFromSeed(SecureRandom().generateSeed(32))
        val card = ContactCard("Alex", ed, pair.copyOfRange(0, 32), pair.copyOfRange(64, 1632),
            "fixture1", "fr1.onion", "msg1.onion", contactPin = "012345",
            inviteToken = "1".repeat(32), timestamp = 12L)
        val template = Contact(displayName = card.displayName, solanaAddress = card.solanaAddress,
            publicKeyBase64 = b64(ed), x25519PublicKeyBase64 = b64(card.x25519PublicKey),
            kyberPublicKeyBase64 = b64(card.kyberPublicKey), friendRequestOnion = card.friendRequestOnion,
            messagingOnion = card.messagingOnion, addedTimestamp = 1, friendshipStatus = Contact.FRIENDSHIP_CONFIRMED)
        val incoming = RustBridge.hybridEncapsulate(keys.getEncryptionPublicKey(), keys.getKyberPublicKey())
        val id = db.withTransaction {
            val saved = db.contactDao().insertContact(template)
            assertEquals(SessionDecision.HybridPending, KeyChainManager.initializeKeyChain(db, keys,
                saved, card, "local", "exchange1", ciphertext = incoming.copyOfRange(64, 1664)))
            saved
        }
        incoming.fill(0)
        pair.fill(0)
        suspend fun savedChain() = checkNotNull(dao.getKeyChainByContactId(id))
        val original = savedChain()
        val other = db.contactDao().insertContact(template.copy(solanaAddress = "fixture2",
            displayName = "Alex", messagingOnion = "msg2.onion", publicKeyBase64 = "other",
            x25519PublicKeyBase64 = "other", friendRequestOnion = "fr2.onion"))
        val support = db.contactDao().insertContact(template.copy(solanaAddress = SupportChatRepository.SUPPORT_CONTACT_ID,
            messagingOnion = SupportChatRepository.SUPPORT_CONTACT_ID, publicKeyBase64 = "support",
            x25519PublicKeyBase64 = "support", friendRequestOnion = "support"))
        val invitation = db.contactDao().insertContact(template.copy(solanaAddress = "fixture3",
            messagingOnion = "msg3.onion", publicKeyBase64 = "pending", x25519PublicKeyBase64 = "pending",
            friendRequestOnion = "fr3.onion", friendshipStatus = Contact.FRIENDSHIP_PENDING_SENT))
        suspend fun projection() = DirectReport(dao.observeDirectSessions(null).first(), "Unnamed contact")
        assertEquals(listOf(id, other), projection().contacts.map { it.contactId })
        for (excluded in listOf(0L, -1L, support, invitation)) {
            assertTrue(dao.observeDirectSessions(excluded).first().isEmpty())
        }
        assertEquals(1, projection().awaiting)
        assertEquals(DirectStatus.MISSING, projection().contacts.last().status)
        db.contactDao().updateDistressContactStatus(id, true)
        assertEquals(1, projection().awaiting)
        assertTrue(runCatching {
            db.withTransaction {
                dao.updateReceiveChainKey(original, original.receiveChainKeyBase64, 1L, 10L, true)
                check(savedChain().hybridState == HybridSession.CONFIRMED)
                error("rollback")
            }
        }.isFailure)
        assertTrue(savedChain() == original)
        val encrypted = RustBridge.encryptMessageWithEvolution(0.toChar() + "sample", original.receiveChainKeyBytes, 0)
        val service = MessageService(app)
        suspend fun deliver(bytes: ByteArray) = service.receiveMessage(b64(bytes), ed, card.messagingOnion,
            senderSignature = RustBridge.signData(bytes, signing))
        val damaged = encrypted.ciphertext.copyOf().apply { this[lastIndex] = (last().toInt() xor 1).toByte() }
        assertTrue(deliver(damaged).isFailure)
        assertTrue(savedChain() == original)
        ActivityScenario.launch<ContactOptionsActivity>(activity(ContactOptionsActivity::class.java, id)).use { screen ->
            screen.waitFor("blue avatar") { it.matches(R.string.pqe_awaiting) }
            screen.onActivity {
                val badge = it.badge()
                assertTrue(badge.width >= 48 * it.resources.displayMetrics.density - 1)
                assertTrue(badge.height >= 48 * it.resources.displayMetrics.density - 1)
                assertTrue(badge.performClick())
            }
            screen.waitFor("awaiting panel") { visibleText(R.string.pqe_awaiting_detail) != null }
            screen.onActivity { assertTrue(visibleText(R.string.pqe_done)!!.performClick()) }
            screen.moveToState(Lifecycle.State.CREATED)
            assertTrue(deliver(encrypted.ciphertext).isSuccess)
            assertEquals(1, projection().verified)
            screen.moveToState(Lifecycle.State.RESUMED)
            screen.waitFor("background receive") { it.matches(R.string.pqe_verified) }
            screen.onActivity { it.badge().performClick() }
            screen.waitFor("verified panel") { visibleText(R.string.pqe_verified_detail) != null }
            SessionManager.setLocked(app, promptForSignIn = false)
            screen.waitFor("dismiss on lock") { !it.badge().isShown && visibleText(R.string.pqe_verified_detail) == null }
            SessionManager.setUnlocked(app)
            screen.waitFor("unlock") { it.matches(R.string.pqe_verified) }
            screen.recreate()
            screen.waitFor("recreation") { it.matches(R.string.pqe_verified) }
            screen.onActivity {
                it.badge().performClick()
                it.badge().bind(it, other, R.color.surface_black)
            }
            screen.waitFor("same name, different contact") {
                it.matches(R.string.pqe_missing) && visibleText(R.string.pqe_verified_detail) == null
            }
        }
        assertTrue(deliver(encrypted.ciphertext).isFailure)
        assertTrue(runCatching { dao.updateReceiveChainKey(original, original.receiveChainKeyBase64, 2, 20, true) }.isFailure)
        assertEquals(1L, savedChain().receiveCounter)
        ActivityScenario.launch<ChatActivity>(activity(ChatActivity::class.java, id)).use { screen ->
            screen.waitFor("chat header") { it.matches(R.string.pqe_verified) }
            screen.onActivity {
                assertTrue(it.badge().left >= it.findViewById<View>(R.id.chatName).right)
                it.badge().performClick()
            }
            screen.waitFor("chat panel") { visibleText(R.string.pqe_verified_detail) != null }
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            screen.waitFor("Back") { visibleText(R.string.pqe_verified_detail) == null && it.matches(R.string.pqe_verified) }
            dao.deleteKeyChain(savedChain())
            screen.waitFor("removed session") { it.matches(R.string.pqe_missing) }
            val nextExchange = RustBridge.hybridEncapsulate(keys.getEncryptionPublicKey(), keys.getKyberPublicKey())
            db.withTransaction {
                assertEquals(SessionDecision.HybridPending, KeyChainManager.initializeKeyChain(db, keys,
                    id, card, "local", "exchange2", ciphertext = nextExchange.copyOfRange(64, 1664)))
            }
            nextExchange.fill(0)
            val second = savedChain()
            val newId = second.id
            assertTrue(newId != original.id)
            assertTrue(runCatching { dao.updateReceiveChainKey(original, original.receiveChainKeyBase64, 1, 20, true) }.isFailure)
            screen.waitFor("independent generation") { it.matches(R.string.pqe_awaiting) }
            // A signed profile change is not a chat message. Only the earlier
            // signed message can close the lock, consuming its generation-bound skipped key.
            val delayed = RustBridge.encryptMessageWithEvolution(0.toChar() + "late", second.receiveChainKeyBytes, 0)
            val future = RustBridge.encryptMessageWithEvolution(15.toChar().toString(), delayed.evolvedChainKey, 1)
            service.receiveMessage(b64(future.ciphertext), ed, card.messagingOnion,
                messageType = Message.MESSAGE_TYPE_PROFILE_UPDATE,
                senderSignature = RustBridge.signData(future.ciphertext, signing))
            assertEquals(2L, savedChain().receiveCounter)
            assertEquals(1, projection().awaiting)
            assertEquals(1, db.skippedMessageKeyDao().getKeyCount(id))
            assertTrue(deliver(delayed.ciphertext).isSuccess)
            assertEquals(0, db.skippedMessageKeyDao().getKeyCount(id))
            assertEquals(2L, savedChain().receiveCounter)
            assertTrue(deliver(delayed.ciphertext).isFailure)
            screen.waitFor("live chat refresh") { it.matches(R.string.pqe_verified) }
        }
        signing.fill(0)
        SecureLegionDatabase.closeDatabase()
        val reopened = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val chains = reopened.contactKeyChainDao()
        assertEquals(2, chains.getKeyChainByContactId(id)!!.hybridState)
        ActivityScenario.launch(SecurityModeActivity::class.java).use { screen ->
            screen.onActivity { assertTrue(it.findViewById<View>(R.id.messageEncryptionItem).performClick()) }
            instrumentation.waitForIdleSync()
            val end = SystemClock.uptimeMillis() + 12000
            var opened = false
            while (!opened && SystemClock.uptimeMillis() < end) {
                instrumentation.runOnMainSync { opened = visibleText(R.string.pqe_direct) != null }
                if (!opened) SystemClock.sleep(75)
            }
            assertTrue("Settings should open the local report", opened)
            instrumentation.sendKeyDownUpSync(android.view.KeyEvent.KEYCODE_BACK)
            instrumentation.waitForIdleSync()
        }
        ActivityScenario.launch(MessageEncryptionActivity::class.java).use { screen ->
            screen.waitFor("verified settings") { visibleText(R.string.pqe_row_verified) != null }
            screen.onActivity { it.findViewById<View>(R.id.refreshEncryption).performClick() }
            screen.waitFor("refreshed") { visibleText(R.string.pqe_row_verified) != null }
            chains.deleteKeyChain(chains.getKeyChainByContactId(id)!!)
            screen.waitFor("live settings refresh") {
                visibleText(R.string.pqe_missing) != null && visibleText(R.string.pqe_row_verified) == null
            }
            SecureLegionDatabase.clearInstance()
            screen.waitFor("account closed") { visibleText(R.string.pqe_direct) == null }
        }
    }

    /** Exercise both directional chains in a single disposable DB without a network peer. */
    @Test fun pairedHybridChains() = runBlocking {
        val keys = freshAccount()
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val dao = db.contactKeyChainDao()
        val (peerPublic, peerPrivate) = RustBridge.generateKeypair().map { it as ByteArray }
        val peer = RustBridge.generateHybridKEMKeypairFromSeed(SecureRandom().generateSeed(32))
        val a = ContactCard("A", keys.getSigningPublicKey(), keys.getEncryptionPublicKey(),
            keys.getKyberPublicKey(), "fixture-a", "af.onion", "a.onion", contactPin = "012345",
            inviteToken = "1".repeat(32), timestamp = 12L)
        val b = ContactCard("B", peerPublic, peer.copyOfRange(0, 32), peer.copyOfRange(64, 1632),
            "fixture-b", "bf.onion", "b.onion", contactPin = "012345",
            inviteToken = "2".repeat(32), timestamp = 12L)
        val exchange = RustBridge.hybridEncapsulate(a.x25519PublicKey, a.kyberPublicKey)
        suspend fun install(local: ContactCard, remote: ContactCard) = db.withTransaction {
            val id = db.contactDao().insertContact(Contact(displayName = remote.displayName,
                solanaAddress = remote.solanaAddress, publicKeyBase64 = b64(remote.solanaPublicKey),
                x25519PublicKeyBase64 = b64(remote.x25519PublicKey), kyberPublicKeyBase64 = b64(remote.kyberPublicKey),
                messagingOnion = remote.messagingOnion, friendRequestOnion = remote.friendRequestOnion,
                addedTimestamp = 1, friendshipStatus = Contact.FRIENDSHIP_CONFIRMED))
            val decision = KeyChainManager.initializeKeyChain(db, keys, id, remote, local.messagingOnion, "fixture",
                ciphertext = if (local === a) exchange.copyOfRange(64, 1664) else null,
                cached = if (local === b) exchange.copyOfRange(0, 64) else null)
            assertEquals(SessionDecision.HybridPending, decision)
            id
        }
        val atA = install(a, b)
        val atB = install(b, a)
        exchange.fill(0)
        peer.fill(0)
        suspend fun chain(id: Long) = checkNotNull(dao.getKeyChainByContactId(id))
        suspend fun states(left: Int, right: Int) {
            assertEquals(left, chain(atA).hybridState)
            assertEquals(right, chain(atB).hybridState)
        }
        suspend fun send(id: Long, sender: ContactCard, signing: ByteArray) {
            val from = chain(id)
            val frame = RustBridge.encryptMessageWithEvolution(0.toChar() + "fixture", from.sendChainKeyBytes, from.sendCounter)
            dao.updateSendChainKey(id, from.sendChainKeyBase64, b64(frame.evolvedChainKey), from.sendCounter + 1, 1)
            assertEquals(from.hybridState, chain(id).hybridState)
            val signature = RustBridge.signData(frame.ciphertext, signing)
            check(MessageService(app).receiveMessage(b64(frame.ciphertext), sender.solanaPublicKey,
                sender.messagingOnion, senderSignature = signature).isSuccess)
        }
        states(1, 1)
        val privateA = keys.getSigningKeyBytes()
        try {
            send(atA, a, privateA)
            states(1, 2)
            send(atB, b, peerPrivate)
            states(2, 2)
            val report = DirectReport(dao.observeDirectSessions(null).first(), "Unnamed contact")
            assertEquals(2, report.verified)
        } finally {
            privateA.fill(0)
            peerPrivate.fill(0)
        }
    }

    @Test fun signedDeviceReceive() = checkDeviceReceive(linked = false)
    @Test fun signedLinkedDeviceReceive() = checkDeviceReceive(linked = true)

    private fun checkDeviceReceive(linked: Boolean) = runBlocking {
        assumeTrue(app.packageName.endsWith(".pqtest") && android.os.Build.MODEL.contains("sdk_gphone"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        check(!KeyManager.getInstance(app).isInitialized())
        val keys = if (linked) null else freshAccount()
        val linkedStore = if (linked) LinkedProfileCredentialStore(app) else null
        val local = LocalDeviceIdentity.loadOrCreate(app)
        local.use {
            val profile = if (linked) {
                val pair = RustBridge.generateHybridKEMKeypairFromSeed(SecureRandom().generateSeed(32))
                val seed = SecureRandom().generateSeed(32)
                try {
                    val request = org.json.JSONObject().put("operation", "issue_account_identity")
                        .put("account_x", b64(pair.copyOfRange(0, 32)))
                        .put("account_kem", b64(pair.copyOfRange(64, 1632)))
                    val issued = RustBridge.deviceAuthorization(request.toString().toByteArray(), seed)
                    Base64.decode(org.json.JSONObject(String(issued)).getString("identity"), Base64.NO_WRAP)
                } finally { seed.fill(0); pair.fill(0) }
            } else null
            val password = keys?.getDatabasePassphrase() ?: linkedStore!!.stage(profile!!, local)
            val room = SecureLegionDatabase.getInstance(app, password)
            val owner = keys?.getSigningPublicKey() ?: profile!!.copyOfRange(6, 38)
            checkTransport(room, owner, local, keys, linkedStore)
        }
    }

    private suspend fun checkTransport(room: SecureLegionDatabase, owner: ByteArray,
        local: LocalDeviceIdentity, keys: KeyManager?, linkedStore: LinkedProfileCredentialStore?) {
        val db = room.openHelper.writableDatabase
        val roster = DeviceRosterStore(room)
        val transport = DeviceTransportSessionStore(room, roster)
        val now = System.currentTimeMillis()
        val peer = DeviceTransportFrame.randomId()
        val contact = if (keys == null) null else room.contactDao().insertContact(Contact(displayName = "Alex", solanaAddress = "local-test",
            publicKeyBase64 = b64(peer), x25519PublicKeyBase64 = b64(peer), addedTimestamp = now,
            messagingOnion = "fixture.onion", friendshipStatus = Contact.FRIENDSHIP_CONFIRMED))
        fun register(device: LocalDeviceIdentity, account: ByteArray) {
            db.execSQL("""INSERT INTO device_rosters(accountEd,epoch,issuedAtMs,primaryDeviceId,signedRoster,acceptedAtMs)
                VALUES (?,1,?,?,X'01',?)""", arrayOf(b64(account), now, device.deviceId, now))
            db.execSQL("""INSERT INTO authorized_devices(deviceId,accountEd,displayName,syncOnion,deviceEd,
                deviceX,mlKemPublic,certificate,capabilities,issuedAtMs,expiresAtMs,rosterEpoch,isSelf)
                VALUES (?,?,?,?,?,?,X'01',X'01',3,?,?,1,1)""",
                arrayOf(device.deviceId, b64(account), "test", device.onionAddress, device.signingPublicKey,
                    device.encryptionPublicKey, now - 1000, now + 600_000))
        }
        register(local, owner)
        linkedStore?.promote(roster, local)
        val crypto = if (linkedStore == null) null else LinkedProfileContentCrypto(app)
        crypto.use { linkedCrypto ->
            val linked = linkedCrypto?.let { cipher ->
                LinkedChatStore(room, roster, cipher::encryptText, DeviceSyncMediaFiles(app,
                    cipher::encryptImage, cipher::encryptVoice)).also {
                    it.ensureSchema()
                    db.execSQL("""INSERT INTO linked_chat_contacts(account_ed,x25519,display_name,created_at_ms,updated_at_ms)
                        VALUES (?,?,?,?,?)""", arrayOf(b64(peer), peer, "Alex", now, now))
                }
            }
            LocalDeviceIdentity.createEphemeral().use { sender ->
                register(sender, peer)
                // Both ends of the test transport share the disposable profile only during setup.
                val request = transport.request(peer, owner, local.deviceId, sender, now)
                val reply = transport.acceptRequest(DeviceTransportFrame.parse(request.wire), local, now)
                transport.acceptPrekey(DeviceTransportFrame.parse(reply), sender, now)
                val body = java.nio.ByteBuffer.allocate(19).put(1.toByte()).putLong(now).putInt(0)
                    .put(0.toByte()).put("hello".toByteArray()).array()
                transport.queuePayload(peer, owner, local.deviceId, body, sender, now)
                val frame = DeviceTransportFrame.parse(requireNotNull(transport.nextDataWire(peer, sender, true)))
                db.execSQL("UPDATE authorized_devices SET isSelf=0 WHERE deviceId=?", arrayOf(sender.deviceId))
                val runtime = DeviceChatTransportRuntime(app, room, roster, transport,
                    DeviceChatPayloadStore({ keys?.encryptMessageContent(it) ?: linkedCrypto!!.encryptText(it) },
                        linked = linked), owner, local, keys != null,
                    { keys?.decryptMessageContent(it) ?: linkedCrypto!!.decryptText(it) },
                    { _, _ -> error("Unexpected media") }, { true })
                val chat = if (contact != null) activity(ChatActivity::class.java, contact)
                    else Intent(app, LinkedMessengerActivity::class.java)
                        .putExtra(LinkedMessengerActivity.EXTRA_ACCOUNT, b64(peer)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                ActivityScenario.launch<Activity>(chat).use { screen ->
                    screen.waitFor("unconfirmed device session") { it.matches(R.string.pqe_awaiting) }
                    screen.onActivity { it.badge().performClick() }
                    screen.waitFor("device guidance") { visibleText(R.string.pqe_device_waiting_detail) != null }
                    kotlinx.coroutines.coroutineScope { requireNotNull(runtime.process(this, frame, true)) }
                    screen.waitFor("direct receive without account ACK") {
                        it.matches(R.string.pqe_verified) && visibleText(R.string.pqe_device_waiting_detail) == null
                    }
                    screen.onActivity { it.badge().performClick() }
                    screen.waitFor("verified device panel") { visibleText(R.string.pqe_device_verified_detail) != null }
                    if (contact == null) {
                        room.runInTransaction(Runnable {
                            db.execSQL("DELETE FROM authorized_devices WHERE deviceId=?", arrayOf(sender.deviceId))
                        })
                        screen.waitFor("linked peer removed") {
                            it.matches(R.string.pqe_unavailable) && visibleText(R.string.pqe_device_verified_detail) == null
                        }
                    }
                }
                if (contact == null) return
                ActivityScenario.launch(MessageEncryptionActivity::class.java).use { screen ->
                    screen.waitFor("device route in report") { visibleText(R.string.pqe_row_verified) != null }
                }
                ActivityScenario.launch<ContactOptionsActivity>(activity(ContactOptionsActivity::class.java, contact)).use { screen ->
                    screen.waitFor("same result on contact") { it.matches(R.string.pqe_verified) }
                    // Even an unannounced change must be rechecked on tap.
                    db.execSQL("UPDATE device_transport_epochs SET next_generation=next_generation+1 WHERE direction='rx'")
                    screen.onActivity { it.badge().performClick() }
                    screen.waitFor("replacement generation") {
                        it.matches(R.string.pqe_awaiting) && visibleText(R.string.pqe_device_waiting_detail) != null
                    }
                    room.runInTransaction(Runnable {
                        db.execSQL("UPDATE authorized_devices SET expiresAtMs=? WHERE deviceId=?",
                            arrayOf<Any>(System.currentTimeMillis() + 1300, sender.deviceId))
                    })
                    screen.waitFor("peer expired") { it.matches(R.string.pqe_unavailable) }
                    SessionManager.setLocked(app)
                    screen.waitFor("locked") { !it.badge().isShown }
                }
            }
        }
    }

    @Test fun unavailableThenRetry() {
        assumeTrue(app.packageName.endsWith(".pqtest") && android.os.Build.MODEL.contains("sdk_gphone"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        check(!KeyManager.getInstance(app).isInitialized())
        SessionManager.setUnlocked(app)
        ActivityScenario.launch(MessageEncryptionActivity::class.java).use { screen ->
            screen.waitFor("read failure") {
                visibleText(R.string.pqe_retry) != null && visibleText(R.string.pqe_direct) == null
            }
            freshAccount()
            screen.onActivity { visibleText(R.string.pqe_retry)!!.performClick() }
            screen.waitFor("empty report after retry") {
                visibleText(R.string.pqe_no_contacts) != null && visibleText(R.string.pqe_retry) == null
            }
        }
    }
}
