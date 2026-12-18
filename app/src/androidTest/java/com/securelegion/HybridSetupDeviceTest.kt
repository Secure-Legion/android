package com.securelegion

import android.util.Base64
import androidx.room.withTransaction
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.*
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.Contact
import com.securelegion.models.ContactCard
import com.securelegion.models.PendingFriendRequest as Request
import com.securelegion.services.HybridFriendAcceptance
import com.securelegion.utils.SessionManager
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.web3j.crypto.MnemonicUtils
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class HybridSetupDeviceTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private fun b64(data: ByteArray) = Base64.encodeToString(data, Base64.NO_WRAP)
    private fun profile(): KeyManager {
        assumeTrue(app.packageName.endsWith(".pqtest"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        return KeyManager.getInstance(app)
    }
    private val ed = ByteArray(32) { 37 }
    private fun peer(pair: ByteArray) = ContactCard("fixture", ed, pair.copyOfRange(0, 32),
        pair.copyOfRange(64, 1632), "fixture-address", "fixture-fr.onion", "fixture-msg.onion",
        contactPin = "012345", inviteToken = "1".repeat(32), timestamp = 12L)

    @Test fun nativeValidityAndImplicitRejection() {
        val pair = RustBridge.generateHybridKEMKeypairFromSeed(ByteArray(32) { 12 })
        val peer = peer(pair)
        assertTrue(RustBridge.validateHybridPeer(peer.x25519PublicKey, peer.kyberPublicKey))
        assertFalse(RustBridge.validateHybridPeer(ByteArray(32), peer.kyberPublicKey))
        assertFalse(RustBridge.validateHybridPeer(peer.x25519PublicKey, ByteArray(1568) { -1 }))
        val enc = RustBridge.hybridEncapsulate(peer.x25519PublicKey, peer.kyberPublicKey)
        val ct = enc.copyOfRange(64, enc.size)
        fun open() = RustBridge.hybridDecapsulate(pair.copyOfRange(32,64), pair.copyOfRange(1632,4800), ct)
        assertTrue(enc.copyOfRange(0,64).contentEquals(open()))
        ct[67] = (ct[67].toInt() xor 1).toByte()
        assertFalse(enc.copyOfRange(0,64).contentEquals(open()))
        val json = JSONObject(peer.toJson())
        json.getJSONArray("kyber_public_key").put(0, 257)
        assertNull(ContactCard.fromJson(json.toString()))
        json.remove("kyber_public_key")
        assertTrue(ContactCard.fromJson(json.toString())!!.kyberPublicKey.isEmpty())
        enc.fill(0)
        pair.fill(0)
    }

    @Test fun createPendingExchange() = runBlocking {
        val keys = profile()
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
        keys.verifySetupKeys()
        val signingKey = keys.getSigningPublicKey()
        check(RustBridge.crdtSyncInit(signingKey))
        val group = "11".repeat(32)
        val actions = org.json.JSONArray(RustBridge.crdtSyncBuildHello(group, "22".repeat(16),
            "{}", "", 0, 0, 42L, System.currentTimeMillis()))
        val frame = actions.getJSONObject(0)
        val body = Base64.decode(frame.getString("bytesB64"), Base64.NO_WRAP)
        assertEquals(group, com.securelegion.services.LegacyGroupAccess.groupId(frame.getInt("wireType"), body))
        val key = keys.getSigningKeyBytes()
        val signature = try { RustBridge.signData(body, key) } finally { key.fill(0) }
        val wire = byteArrayOf(0x31) + keys.getEncryptionPublicKey() + body + signature
        assertTrue(RustBridge.verifySignature(com.securelegion.services.extractLegacySyncSignedBody(wire),
            signature, signingKey))
        assertEquals(82, body.size)
        assertEquals(64, signature.size)
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val peer = peer(RustBridge.generateHybridKEMKeypairFromSeed(ByteArray(32) { 12 }))
        val incoming = Request(peer.displayName, peer.friendRequestOnion, Request.DIRECTION_INCOMING,
            Request.STATUS_PENDING, contactCardJson = peer.toJson(), id = "accept-1")
        val pending = HybridFriendAcceptance.build(keys, incoming, peer, peer.friendRequestOnion, "fixture")
        check(!pending.contactCardJson!!.contains("hybrid_shared_secret"))
        val dao = db.pendingFriendRequestDao()
        dao.insertAcceptance(pending)
        check(runCatching { dao.insertAcceptance(pending) }.isFailure)
        val contact = Contact(displayName = peer.displayName, solanaAddress = peer.solanaAddress,
            publicKeyBase64 = b64(ed), x25519PublicKeyBase64 = b64(peer.x25519PublicKey),
            kyberPublicKeyBase64 = b64(peer.kyberPublicKey), friendRequestOnion = peer.friendRequestOnion,
            messagingOnion = peer.messagingOnion, addedTimestamp = 1)
        val received = RustBridge.hybridEncapsulate(keys.getEncryptionPublicKey(), keys.getKyberPublicKey())
        suspend fun insert(): Long {
            val id = db.contactDao().insertContactIfAbsent(contact)
            val result = KeyChainManager.initializeKeyChain(db, keys, id, peer, "local", "first",
                ciphertext = received.copyOfRange(64, 1664))
            assertEquals(SessionDecision.HybridPending, result)
            return id
        }
        var rolledBack = 0L
        try {
            db.withTransaction {
                rolledBack = insert()
                throw IllegalStateException("simulate failed commit")
            }
        } catch (_: IllegalStateException) {}
        check(rolledBack > 0)
        assertNull(db.contactDao().getContactById(rolledBack))
        assertNull(db.contactKeyChainDao().getKeyChainByContactId(rolledBack))
        val id = db.withTransaction { insert() }
        val chain = db.contactKeyChainDao().getKeyChainByContactId(id)!!
        check(chain.rootKeyBase64 == b64(RustBridge.deriveRootKey(received.copyOfRange(0, 64), "SecureLegion-RootKey-v1")))
        received.fill(0)
        db.withTransaction {
            assertEquals(SessionDecision.Existing, KeyChainManager.initializeKeyChain(db, keys, id, peer, "local", "first"))
            assertTrue(KeyChainManager.initializeKeyChain(db, keys, id, peer, "local", "other") is SessionDecision.Missing)
        }
        assertEquals(chain, db.contactKeyChainDao().getKeyChainByContactId(id))
        val sql = db.openHelper.writableDatabase
        sql.execSQL("""INSERT INTO device_roster_contact_bootstrap
            (owner_account,contact_account,onion,roster_hash,next_try_at_ms,acked)
            VALUES('owner',?,'local',x'01',0,1)""", arrayOf(b64(ed)))
        sql.execSQL("UPDATE device_roster_contact_bootstrap SET acked=0 WHERE owner_account='owner'")
        assertTrue(DeviceRosterStore(db).expectsIndependentChat(ed))
    }

    // Invoked by a separate instrumentation command after an explicit process stop.
    @Test fun reopenPendingExchange() = runBlocking {
        val keys = profile()
        check(keys.isInitialized())
        keys.verifySetupKeys()
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val peer = peer(RustBridge.generateHybridKEMKeypairFromSeed(ByteArray(32) { 12 }))
        val contact = db.contactDao().getContactBySolanaAddress(peer.solanaAddress)!!
        val dao = db.contactKeyChainDao()
        assertEquals(HybridSession.PENDING, dao.getKeyChainByContactId(contact.id)!!.hybridState)
        val chain = checkNotNull(dao.getKeyChainByContactId(contact.id))
        check(runCatching {
            dao.updateReceiveChainKey(chain.copy(exchangeFingerprint = "other"), chain.receiveChainKeyBase64, 1, 1, true)
        }.isFailure)
        // Simulate a stale send and receive after an independent writer committed.
        val next = b64(ByteArray(32) { 31 })
        dao.updateSendChainKey(contact.id, chain.sendChainKeyBase64, next, 1, 2)
        check(runCatching { dao.updateSendChainKey(contact.id, chain.sendChainKeyBase64, next, 1, 3) }.isFailure)
        check(runCatching { dao.updateSendChainKey(contact.id, chain.sendChainKeyBase64, next, 2, 3) }.isFailure)
        dao.updateReceiveChainKey(chain, next, 2, 2)
        check(runCatching { dao.updateReceiveChainKey(chain, next, 3, 3) }.isFailure)
        check(runCatching { dao.updateReceiveChainKey(chain.copy(receiveChainKeyBase64 = next,
            receiveCounter = 2), next, 1, 3) }.isFailure)
        val current = checkNotNull(dao.getKeyChainByContactId(contact.id))
        assertEquals(1L, current.sendCounter)
        assertEquals(2L, current.receiveCounter)
        assertEquals(HybridSession.PENDING, current.hybridState)
        assertTrue(DeviceRosterStore(db).expectsIndependentChat(ed))
        val pending = db.pendingFriendRequestDao().acceptance("accept-1")!!
        val request = Request(peer.displayName, peer.friendRequestOnion, Request.DIRECTION_OUTGOING,
            Request.STATUS_PENDING, contactCardJson = pending.contactCardJson, id = "accept-1")
        val (_, secret) = HybridFriendAcceptance.recover(pending, request, peer)
        check(secret.size == 64)
        secret.fill(0)
        assertThrows(SetupFailure::class.java) {
            HybridFriendAcceptance.recover(pending.copy(hybridSharedSecretBase64 = null), request, peer)
        }
        assertThrows(SetupFailure::class.java) {
            HybridFriendAcceptance.recover(pending, request, peer.copy(messagingOnion = "changed"))
        }
        assertThrows(SetupFailure::class.java) {
            HybridFriendAcceptance.recover(pending.copy(createdAt = 0), request, peer)
        }
        assertEquals(1, db.pendingFriendRequestDao().expireAcceptances(pending.createdAt))
        assertNull(db.pendingFriendRequestDao().acceptance("accept-1")!!.hybridSharedSecretBase64)
    }
}
