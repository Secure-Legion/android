package com.securelegion.database

import android.util.Log
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.crypto.RustBridge
import com.securelegion.sync.DeviceTransportFrame
import java.security.MessageDigest
import java.util.Base64

/** C0v2 request/prekey handshake, persisted before any network reply. */
internal class DeviceTransportSessionStore(
    private val database: SecureLegionDatabase,
    private val roster: DeviceRosterStore
) {
    private companion object {
        const val TAG = "DeviceTransportSession"
        const val RECEIVE_WINDOW = 16L
        const val SKIPPED_RETENTION = 64L
        const val MAX_RECEIPTS = 100_000L
        const val READ_CHUNK_BYTES = 256 * 1024
    }
    data class Request(val sessionId: ByteArray, val wire: ByteArray)

    private class SendingSessionCapacity : IllegalStateException("Sending session capacity reached")

    fun chatSession(localAccount: ByteArray, recipient: ByteArray, peer: String,
                    identity: LocalDeviceIdentity, now: Long): ByteArray? = try {
        request(localAccount, recipient, peer, identity, now).sessionId
    } catch (_: SendingSessionCapacity) {
        // Assigned packets still own both generations. Keep this peer's draft until a slot frees.
        null
    }

    fun request(localAccount: ByteArray, recipientAccount: ByteArray,
                peerId: String, identity: LocalDeviceIdentity,
                nowMs: Long = System.currentTimeMillis()): Request {
        require(localAccount.size == 32 && recipientAccount.size == 32 &&
            identity.deviceId != peerId && peerId.length == 43)
        authorize(localAccount, identity.deviceId, recipientAccount, peerId, nowMs)
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            authorize(localAccount, identity.deviceId, recipientAccount, peerId, nowMs)
            DeviceTransportEpochStore.reap(db, recipientAccount, peerId,
                identity.deviceId)
            val active = db.query(SimpleSQLiteQuery(
                "SELECT session_id,prekey_wire,state FROM device_transport_sessions " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND direction='tx' AND state<>'retiring' " +
                    "ORDER BY generation DESC LIMIT 2",
                arrayOf(encoded(recipientAccount), peerId, identity.deviceId)
            )).use { c ->
                buildList {
                    while (c.moveToNext()) add(Triple(c.getBlob(0), c.getBlob(1), c.getString(2)))
                }
            }
            require(active.size <= 1) { "Ambiguous sending session" }
            if (active.isNotEmpty()) {
                val row = active.single()
                db.setTransactionSuccessful()
                return Request(row.first, if (row.third == "requested") row.second else ByteArray(0))
            }
            val count = db.query(SimpleSQLiteQuery(
                "SELECT COUNT(*) FROM device_transport_sessions WHERE account_ed=? " +
                    "AND peer_device_id=? AND local_device_id=? AND direction='tx'",
                arrayOf(encoded(recipientAccount), peerId, identity.deviceId)
            )).use { check(it.moveToFirst()); it.getInt(0) }
            if (count >= 2) throw SendingSessionCapacity()
            val generation = DeviceTransportEpochStore.allocate(db, recipientAccount,
                peerId, identity.deviceId)
            val session = DeviceTransportFrame.sessionIdForGeneration(generation.generation)
            val retired = ByteArray(8)
            writeU64(retired, generation.retiredThrough)
            val frame = DeviceTransportFrame.sign(DeviceTransportFrame.Kind.SESSION_REQUEST,
                localAccount, recipientAccount, identity.deviceId, peerId,
                session, generation.generation, ByteArray(32), retired, identity)
            db.execSQL("INSERT INTO device_transport_sessions " +
                "(account_ed,peer_device_id,local_device_id,session_id,direction," +
                "state,generation,counter,prekey_wire,request_hash,created_at_ms) " +
                "VALUES (?,?,?,?,'tx','requested',?,0,?,?,?)",
                arrayOf(encoded(recipientAccount), peerId, identity.deviceId,
                    session, generation.generation, frame.wire, frame.exactWireHash, nowMs))
            db.setTransactionSuccessful()
            return Request(session, frame.wire)
        } finally { db.endTransaction() }
    }

    fun acceptRequest(frame: DeviceTransportFrame, identity: LocalDeviceIdentity,
                      nowMs: Long = System.currentTimeMillis()): ByteArray {
        require(frame.version == 2 && frame.kind == DeviceTransportFrame.Kind.SESSION_REQUEST &&
            frame.recipientDeviceId == identity.deviceId)
        authorize(frame.recipientAccount, identity.deviceId,
            frame.senderAccount, frame.senderDeviceId, nowMs)
        val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 0x01, nowMs)
            ?: throw IllegalArgumentException("Unknown sender device")
        require(frame.verify(peer.signingKey))
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            authorize(frame.recipientAccount, identity.deviceId,
                frame.senderAccount, frame.senderDeviceId, nowMs)
            val previous = db.query(SimpleSQLiteQuery(
                "SELECT prekey_wire,request_hash FROM device_transport_sessions " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND direction='rx' AND generation=? LIMIT 1",
                arrayOf(encoded(frame.senderAccount), frame.senderDeviceId,
                    identity.deviceId, frame.counter)
            )).use { if (it.moveToFirst()) it.getBlob(0) to it.getBlob(1) else null }
            if (previous != null) {
                require(previous.second.contentEquals(frame.exactWireHash)) {
                    "Conflicting session request replay"
                }
                db.setTransactionSuccessful()
                return previous.first
            }
            val retired = readU64(frame.payload)
            DeviceTransportEpochStore.admit(db, frame.senderAccount,
                frame.senderDeviceId, identity.deviceId, frame.counter, retired)
            val count = db.query(SimpleSQLiteQuery(
                "SELECT COUNT(*) FROM device_transport_sessions WHERE account_ed=? " +
                    "AND peer_device_id=? AND local_device_id=? AND direction='rx'",
                arrayOf(encoded(frame.senderAccount), frame.senderDeviceId, identity.deviceId)
            )).use { check(it.moveToFirst()); it.getInt(0) }
            require(count < 2) { "Receiving session capacity reached" }
            val xPrivate = DeviceTransportFrame.randomId()
            val seed = DeviceTransportFrame.randomId()
            var kemPrivate: ByteArray? = null
            try {
                val xPublic = ByteArray(32)
                check(com.goterl.lazysodium.LazySodiumAndroid(com.goterl.lazysodium.SodiumAndroid())
                    .cryptoScalarMultBase(xPublic, xPrivate))
                val pair = RustBridge.generateHybridKEMKeypairFromSeed(seed)
                val kemPublic = try {
                    require(pair.size == 4800)
                    kemPrivate = pair.copyOfRange(1632, 4800)
                    pair.copyOfRange(64, 1632)
                } finally { pair.fill(0) }
                require(RustBridge.validateHybridPeer(xPublic, kemPublic))
                val payload = xPublic + kemPublic
                val reply = DeviceTransportFrame.sign(DeviceTransportFrame.Kind.PREKEY,
                    frame.recipientAccount, frame.senderAccount, identity.deviceId,
                    frame.senderDeviceId, frame.sessionId, frame.counter,
                    ByteArray(32), payload, identity)
                db.execSQL("INSERT INTO device_transport_sessions " +
                    "(account_ed,peer_device_id,local_device_id,session_id,direction," +
                    "state,generation,counter,prekey_wire,prekey_x,prekey_kem," +
                    "request_hash,created_at_ms) " +
                    "VALUES (?,?,?,?,'rx','prekey',?,0,?,?,?,?,?)",
                    arrayOf(encoded(frame.senderAccount), frame.senderDeviceId,
                        identity.deviceId, frame.sessionId, frame.counter, reply.wire,
                        xPrivate, kemPrivate,
                        frame.exactWireHash, nowMs))
                db.setTransactionSuccessful()
                return reply.wire
            } finally {
                seed.fill(0)
                xPrivate.fill(0)
                kemPrivate?.fill(0)
            }
        } finally { db.endTransaction() }
    }

    fun acceptPrekey(frame: DeviceTransportFrame, identity: LocalDeviceIdentity,
                     nowMs: Long = System.currentTimeMillis()) {
        require(frame.version == 2 && frame.kind == DeviceTransportFrame.Kind.PREKEY &&
            frame.recipientDeviceId == identity.deviceId)
        authorize(frame.recipientAccount, identity.deviceId,
            frame.senderAccount, frame.senderDeviceId, nowMs)
        val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 0x01, nowMs)
            ?: throw IllegalArgumentException("Unknown prekey sender")
        require(frame.verify(peer.signingKey))
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            authorize(frame.recipientAccount, identity.deviceId,
                frame.senderAccount, frame.senderDeviceId, nowMs)
            val row = db.query(SimpleSQLiteQuery(
                "SELECT state,generation,prekey_wire FROM device_transport_sessions " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND session_id=? AND direction='tx' LIMIT 1",
                arrayOf(encoded(frame.senderAccount), frame.senderDeviceId,
                    identity.deviceId, frame.sessionId)
            )).use { if (it.moveToFirst()) Triple(it.getString(0), it.getLong(1),
                it.getBlob(2)) else null } ?: throw IllegalArgumentException("Unknown session")
            require(row.second == frame.counter)
            if (row.first == "ready") {
                require(row.third.contentEquals(frame.wire))
                db.setTransactionSuccessful()
                return
            }
            require(row.first == "requested")
            val encapsulated = RustBridge.hybridEncapsulate(
                frame.payload.copyOfRange(0, 32), frame.payload.copyOfRange(32, 1600))
            try {
                require(encapsulated.size == 1664)
                val secret = encapsulated.copyOfRange(0, 64)
                val chain = try {
                    require(com.securelegion.crypto.HybridSession.nonzero(secret, 64))
                    RustBridge.deriveRootKey(secret, frame.keyContext)
                } finally { secret.fill(0) }
                try {
                    require(chain.size == 32)
                    db.execSQL("UPDATE device_transport_sessions SET state='ready'," +
                        "chain_key=?,initial_cipher=?,prekey_wire=?,counter=0 " +
                        "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                        "AND session_id=? AND direction='tx' AND state='requested'",
                        arrayOf(chain, encapsulated.copyOfRange(64, 1664), frame.wire,
                            encoded(frame.senderAccount), frame.senderDeviceId,
                            identity.deviceId, frame.sessionId))
                    db.setTransactionSuccessful()
                } finally { chain.fill(0) }
            } finally { encapsulated.fill(0) }
        } finally { db.endTransaction() }
    }

    /** Store plaintext before sending; the first send atomically seals the exact retry wire. */
    fun queuePayload(localAccount: ByteArray, recipientAccount: ByteArray,
                     peerId: String, plaintext: ByteArray, identity: LocalDeviceIdentity,
                     nowMs: Long = System.currentTimeMillis()): ByteArray {
        require(localAccount.size == 32 && recipientAccount.size == 32 &&
            plaintext.isNotEmpty() && plaintext.size <= 5 * 1024 * 1024)
        val sessionId = request(localAccount, recipientAccount, peerId, identity, nowMs).sessionId
        authorize(localAccount, identity.deviceId, recipientAccount, peerId, nowMs)
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            authorize(localAccount, identity.deviceId, recipientAccount, peerId, nowMs)
            val session = db.query(SimpleSQLiteQuery(
                "SELECT session_id,prekey_wire,state FROM device_transport_sessions WHERE account_ed=? " +
                    "AND peer_device_id=? AND local_device_id=? AND session_id=? AND direction='tx' " +
                    "AND state IN ('requested','ready') LIMIT 1",
                arrayOf(encoded(recipientAccount), peerId, identity.deviceId, sessionId)
            )).use { if (it.moveToFirst()) it.getBlob(0) to it.getBlob(1) else null }
                ?: throw IllegalStateException("No active transport session")
            val sessionFrame = DeviceTransportFrame.parse(session.second)
            require((sessionFrame.kind == DeviceTransportFrame.Kind.SESSION_REQUEST &&
                sessionFrame.senderAccount.contentEquals(localAccount)) ||
                (sessionFrame.kind == DeviceTransportFrame.Kind.PREKEY &&
                    sessionFrame.recipientAccount.contentEquals(localAccount))) {
                "Account does not own transport session"
            }
            val jobId = DeviceTransportFrame.randomId()
            val logicalId = DeviceTransportFrame.logicalId(localAccount, identity.deviceId, jobId)
            db.execSQL("INSERT INTO device_transport_jobs " +
                "(account_ed,peer_device_id,local_device_id,job_id,logical_id," +
                "session_id,plaintext,created_at_ms) VALUES (?,?,?,?,?,?,?,?)",
                arrayOf(encoded(recipientAccount), peerId, identity.deviceId, jobId,
                logicalId, session.first, plaintext, nowMs))
            db.setTransactionSuccessful()
            return jobId
        } finally { db.endTransaction() }
    }

    fun queueInbox(account: ByteArray, peer: String, identity: LocalDeviceIdentity, payload: ByteArray, now: Long): Boolean {
        require(roster.isLocalAuthorized(account, identity.deviceId, 3, now) && roster.isAuthorized(account, peer, 3, now))
        val db = database.openHelper.writableDatabase
        val key = encoded(account)
        val body = "SLO1".toByteArray(Charsets.US_ASCII) + payload
        val hash = sha256(body)
        db.beginTransaction()
        try {
            val known = db.query(SimpleSQLiteQuery("SELECT 1 FROM device_chat_inbox_peers WHERE account_ed=? AND peer_device_id=?",
                arrayOf(key, peer))).use { it.moveToFirst() }
            if (!known) return false
            val existing = db.query(SimpleSQLiteQuery("SELECT 1 FROM device_chat_inbox_transfers WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND digest=?",
                arrayOf(key, peer, identity.deviceId, hash))).use { it.moveToFirst() }
            if (!existing) {
                if (!DeviceChatDeliveryStore.hasSlot(db, key, peer, body.size)) return false
                val job = queuePayload(account, account, peer, body, identity, now)
                db.execSQL("INSERT INTO device_chat_inbox_transfers VALUES (?,?,?,?,?)", arrayOf(key, peer, identity.deviceId, hash, job))
            }
            db.setTransactionSuccessful()
            return true
        } finally { db.endTransaction(); body.fill(0) }
    }

    /** Move only eligible waiting jobs into the bounded active session window. */
    fun promoteWaiting(account: ByteArray, identity: LocalDeviceIdentity, now: Long) {
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            val unexpanded = db.query(SimpleSQLiteQuery("""SELECT w.rowid FROM device_chat_waiting w WHERE w.local_device_id=?
                AND w.peer_device_id='' AND EXISTS(SELECT 1 FROM authorized_devices d JOIN device_rosters r ON r.accountEd=d.accountEd AND r.epoch=d.rosterEpoch
                WHERE d.accountEd=w.account_ed AND (d.capabilities & 1)=1 AND d.expiresAtMs>?) ORDER BY w.rowid LIMIT 8""",
                arrayOf(identity.deviceId,now))).use { c -> buildList { while (c.moveToNext()) add(c.getLong(0)) } }
            for (row in unexpanded) {
                db.execSQL("""INSERT OR IGNORE INTO device_chat_waiting
                    SELECT w.account_ed,d.deviceId,w.local_device_id,w.job_id,w.logical_id,w.plaintext,w.created_at_ms
                    FROM device_chat_waiting w JOIN authorized_devices d ON d.accountEd=w.account_ed JOIN device_rosters r ON r.accountEd=d.accountEd AND r.epoch=d.rosterEpoch
                    WHERE w.rowid=? AND (d.capabilities & 1)=1 AND d.expiresAtMs>?""", arrayOf(row,now))
                db.execSQL("DELETE FROM device_chat_waiting WHERE rowid=?",arrayOf(row))
            }
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
        val peers = db.query(SimpleSQLiteQuery("""SELECT w.account_ed,w.peer_device_id,MIN(w.created_at_ms)
            FROM device_chat_waiting w JOIN authorized_devices d ON d.accountEd=w.account_ed AND d.deviceId=w.peer_device_id
            WHERE w.local_device_id=? AND d.expiresAtMs>? AND (d.capabilities & 1)=1 AND
            (SELECT COUNT(*) FROM device_transport_jobs j WHERE j.account_ed=w.account_ed AND j.peer_device_id=w.peer_device_id)<16
            GROUP BY w.account_ed,w.peer_device_id ORDER BY MIN(w.created_at_ms) LIMIT 8""", arrayOf(identity.deviceId,now))).use { c ->
            buildList { while (c.moveToNext()) add(c.getString(0) to c.getString(1)) }
        }
        for ((encodedPeer,peer) in peers) {
            val recipient = Base64.getDecoder().decode(encodedPeer)
            val session = chatSession(account, recipient, peer, identity, now) ?: continue
            db.beginTransaction()
            try {
                authorize(account, identity.deviceId, recipient, peer, now)
                val waiting = db.query(SimpleSQLiteQuery("""SELECT rowid,length(plaintext) FROM device_chat_waiting
                    WHERE account_ed=? AND peer_device_id=? AND local_device_id=? ORDER BY created_at_ms,rowid LIMIT 1""",
                    arrayOf(encodedPeer, peer, identity.deviceId))).use {
                    if (it.moveToFirst()) it.getLong(0) to it.getInt(1) else null
                }
                if (waiting != null && DeviceChatDeliveryStore.hasSlot(db, encodedPeer, peer, waiting.second)) {
                    val row = waiting.first
                    db.execSQL("""INSERT INTO device_transport_jobs(account_ed,peer_device_id,local_device_id,job_id,logical_id,session_id,plaintext,created_at_ms)
                        SELECT account_ed,peer_device_id,local_device_id,job_id,logical_id,?,plaintext,created_at_ms FROM device_chat_waiting WHERE rowid=?""",
                        arrayOf(session,row))
                    db.execSQL("DELETE FROM device_chat_waiting WHERE rowid=?", arrayOf(row))
                }
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
    }

    /** Return the oldest exact wire for retry, sealing a queued draft when necessary. */
    fun nextDataWire(localAccount: ByteArray, identity: LocalDeviceIdentity,
                     draftOnly: Boolean = false): ByteArray? {
        rehomeDraft(localAccount, identity)
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            val pending = db.query(SimpleSQLiteQuery(
                "SELECT j.account_ed,j.peer_device_id,j.job_id,j.session_id,j.rowid," +
                    "j.wire IS NOT NULL,s.counter,s.chain_key,s.initial_cipher,s.prekey_wire " +
                    "FROM device_transport_jobs j JOIN device_transport_sessions s ON " +
                    "s.account_ed=j.account_ed AND s.peer_device_id=j.peer_device_id AND " +
                    "s.local_device_id=j.local_device_id AND s.session_id=j.session_id " +
                    "AND s.direction='tx' WHERE j.local_device_id=? AND s.state='ready' " +
                    "AND (?=0 OR j.wire IS NULL) " +
                    "AND (j.wire IS NOT NULL OR ((s.initial_cipher IS NULL OR s.counter<?) " +
                    "AND NOT EXISTS (SELECT 1 FROM device_transport_jobs outstanding " +
                    "WHERE outstanding.account_ed=j.account_ed AND outstanding.peer_device_id=j.peer_device_id " +
                    "AND outstanding.local_device_id=j.local_device_id AND outstanding.session_id=j.session_id " +
                    "AND outstanding.wire IS NOT NULL AND outstanding.counter<=s.counter-?))) " +
                    "ORDER BY j.created_at_ms LIMIT 1",
                arrayOf(identity.deviceId, if (draftOnly) 1 else 0, RECEIVE_WINDOW, RECEIVE_WINDOW)
            )).use { c ->
                if (!c.moveToFirst()) null else DataDraft(c.getString(0), c.getString(1),
                    c.getBlob(2), c.getBlob(3), c.getLong(4), c.getInt(5) != 0, c.getLong(6),
                    if (c.isNull(7)) null else c.getBlob(7),
                    if (c.isNull(8)) null else c.getBlob(8), c.getBlob(9))
            } ?: return null
            val recipient = Base64.getDecoder().decode(pending.account)
            require(DeviceTransportFrame.parse(pending.prekey).recipientAccount
                .contentEquals(localAccount)) { "Account does not own transport session" }
            authorize(localAccount, identity.deviceId, recipient, pending.peer, System.currentTimeMillis())
            val bytes = checkNotNull(readJobBytes(db, pending.rowId, pending.job, pending.hasWire)) {
                "Missing transport payload"
            }
            if (pending.hasWire) {
                db.setTransactionSuccessful()
                return bytes
            }
            val chain = pending.chain ?: throw IllegalStateException("Missing send chain")
            require(pending.counter in 0 until DeviceTransportFrame.MAX_COUNTER)
            val encrypted = try {
                RustBridge.encryptMessageWithEvolution(String(bytes, Charsets.ISO_8859_1), chain, pending.counter)
            } finally { bytes.fill(0) }
            try {
                val payload = byteArrayOf(if (pending.initial == null) 0 else 1) +
                    (pending.initial ?: ByteArray(0)) + encrypted.ciphertext
                val frame = DeviceTransportFrame.sign(DeviceTransportFrame.Kind.DATA,
                    localAccount, recipient, identity.deviceId, pending.peer,
                    pending.session, pending.counter, pending.job, payload, identity)
                db.execSQL("UPDATE device_transport_jobs SET wire=?,wire_hash=?," +
                    "plaintext=NULL,counter=?,next_try_at_ms=0 WHERE account_ed=? " +
                    "AND peer_device_id=? AND local_device_id=? AND job_id=? AND wire IS NULL",
                    arrayOf(frame.wire, frame.exactWireHash, pending.counter, pending.account,
                        pending.peer, identity.deviceId, pending.job))
                db.execSQL("UPDATE device_transport_sessions SET counter=?,chain_key=? " +
                    "WHERE account_ed=? AND peer_device_id=? " +
                    "AND local_device_id=? AND session_id=? AND direction='tx' AND counter=?",
                    arrayOf(pending.counter + 1, encrypted.evolvedChainKey,
                        pending.account, pending.peer, identity.deviceId, pending.session,
                        pending.counter))
                db.setTransactionSuccessful()
                return frame.wire
            } finally { encrypted.evolvedChainKey.fill(0) }
        } finally { db.endTransaction() }
    }

    data class PendingSend(val peerId: String, val onion: String, val wire: ByteArray)

    fun dueSends(identity: LocalDeviceIdentity, nowMs: Long = System.currentTimeMillis(),
                 limit: Int = 24): List<PendingSend> {
        require(limit in 1..64)
        val db = database.openHelper.readableDatabase
        val requests = db.query(SimpleSQLiteQuery(
            "SELECT s.account_ed,s.peer_device_id,a.syncOnion,s.prekey_wire " +
                "FROM device_transport_sessions s JOIN authorized_devices a " +
                "ON a.accountEd=s.account_ed AND a.deviceId=s.peer_device_id " +
                "LEFT JOIN device_chat_requests r ON r.account_ed=s.account_ed " +
                "AND r.peer_device_id=s.peer_device_id AND r.local_device_id=s.local_device_id " +
                "AND r.session_id=s.session_id " +
                "WHERE s.local_device_id=? AND s.direction='tx' AND s.state='requested' " +
                "AND COALESCE(r.next_try_at_ms,0)<=? AND EXISTS (SELECT 1 FROM device_transport_jobs j " +
                "WHERE j.account_ed=s.account_ed AND j.peer_device_id=s.peer_device_id " +
                "AND j.local_device_id=s.local_device_id AND j.session_id=s.session_id) " +
                "AND a.expiresAtMs>? AND (a.capabilities & 1)=1 " +
                "ORDER BY COALESCE(r.next_try_at_ms,0),s.created_at_ms LIMIT ?",
            arrayOf(identity.deviceId, nowMs, nowMs, (limit / 2).coerceAtLeast(1))
        )).use { c -> buildList {
            while (c.moveToNext()) {
                val account = Base64.getDecoder().decode(c.getString(0))
                if (roster.isAuthorized(account, c.getString(1), 0x01, nowMs))
                    add(PendingSend(c.getString(1), c.getString(2), c.getBlob(3)))
            }
        } }
        if (requests.size >= limit) return requests
        val jobs = db.query(SimpleSQLiteQuery(
            "SELECT j.account_ed,j.peer_device_id,a.syncOnion,j.rowid,j.job_id " +
                "FROM device_transport_jobs j JOIN authorized_devices a " +
                "ON a.accountEd=j.account_ed AND a.deviceId=j.peer_device_id " +
                "WHERE j.local_device_id=? AND j.wire IS NOT NULL " +
                "AND j.next_try_at_ms<=? AND a.expiresAtMs>? AND (a.capabilities & 1)=1 " +
                "AND j.rowid=(SELECT p.rowid FROM device_transport_jobs p WHERE p.local_device_id=j.local_device_id " +
                "AND p.account_ed=j.account_ed AND p.peer_device_id=j.peer_device_id AND p.wire IS NOT NULL " +
                "ORDER BY p.next_try_at_ms,p.created_at_ms,p.rowid LIMIT 1) " +
                "ORDER BY j.next_try_at_ms,j.created_at_ms LIMIT ?",
            arrayOf(identity.deviceId, nowMs, nowMs, limit - requests.size)
        )).use { c -> buildList {
            while (c.moveToNext()) {
                val account = Base64.getDecoder().decode(c.getString(0))
                if (roster.isAuthorized(account, c.getString(1), 0x01, nowMs)) {
                    val wire = readJobBytes(db, c.getLong(3), c.getBlob(4), isWire = true) ?: continue
                    add(PendingSend(c.getString(1), c.getString(2), wire))
                }
            }
        } }
        return requests + jobs
    }

    // Each selected row fits a CursorWindow. A single SQL statement reads one consistent
    // snapshot, including when an ACK deletes this job while due sends are being listed.
    private fun readJobBytes(db: SupportSQLiteDatabase, rowId: Long, jobId: ByteArray, isWire: Boolean): ByteArray? {
        val column = if (isWire) "wire" else "plaintext"
        val query = SimpleSQLiteQuery("""
            WITH RECURSIVE parts(pos, size) AS (
                SELECT 0, length($column) FROM device_transport_jobs
                WHERE rowid=? AND job_id=? AND $column IS NOT NULL
                UNION ALL SELECT pos+$READ_CHUNK_BYTES, size FROM parts WHERE pos+$READ_CHUNK_BYTES<size
            )
            SELECT pos, size, substr(j.$column, pos+1, $READ_CHUNK_BYTES)
            FROM parts JOIN device_transport_jobs j ON j.rowid=?
        """, arrayOf(rowId, jobId, rowId))
        return db.query(query).use { c ->
            if (!c.moveToFirst()) return@use null
            val size = c.getInt(1)
            if (size <= READ_CHUNK_BYTES) return@use c.getBlob(2)
            val bytes = ByteArray(size)
            do { c.getBlob(2).copyInto(bytes, c.getInt(0)) } while (c.moveToNext())
            bytes
        }
    }

    fun recordSendAttempt(wire: ByteArray, nowMs: Long = System.currentTimeMillis()) {
        val frame = DeviceTransportFrame.parse(wire)
        if (frame.kind == DeviceTransportFrame.Kind.SESSION_REQUEST) {
            val db = database.openHelper.writableDatabase
            db.execSQL("""INSERT INTO device_chat_requests
                (account_ed,peer_device_id,local_device_id,session_id,next_try_at_ms,attempts)
                VALUES (?,?,?,?,?,1) ON CONFLICT(account_ed,peer_device_id,local_device_id,session_id)
                DO UPDATE SET next_try_at_ms=? + MIN(120000,2000*(1 << MIN(attempts,6))),attempts=attempts+1""",
                arrayOf(encoded(frame.recipientAccount), frame.recipientDeviceId, frame.senderDeviceId,
                    frame.sessionId, nowMs + 2_000, nowMs))
            return
        }
        if (frame.kind != DeviceTransportFrame.Kind.DATA) return
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            val account = encoded(frame.recipientAccount)
            val attempts = db.query(SimpleSQLiteQuery(
                "SELECT attempts FROM device_transport_jobs WHERE account_ed=? " +
                    "AND peer_device_id=? AND job_id=? AND wire_hash=?",
                arrayOf(account, frame.recipientDeviceId, frame.jobId, frame.exactWireHash)
            )).use { if (it.moveToFirst()) it.getInt(0) else null } ?: return
            db.execSQL("UPDATE device_transport_jobs SET attempts=attempts+1," +
                "next_try_at_ms=? WHERE account_ed=? AND peer_device_id=? " +
                "AND job_id=? AND wire_hash=?",
                arrayOf(nowMs + DeviceChatDeliveryStore.backoff(attempts), account,
                    frame.recipientDeviceId, frame.jobId, frame.exactWireHash))
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }

    /** Payload commit and exact-wire ACK share one database transaction. */
    fun acceptData(frame: DeviceTransportFrame, identity: LocalDeviceIdentity,
                   commitPayload: (SupportSQLiteDatabase, String, ByteArray) -> Boolean,
                   nowMs: Long = System.currentTimeMillis(), allowRepair: Boolean = false): ByteArray {
        require(frame.version == 2 && frame.kind == DeviceTransportFrame.Kind.DATA &&
            frame.recipientDeviceId == identity.deviceId)
        authorize(frame.recipientAccount, identity.deviceId,
            frame.senderAccount, frame.senderDeviceId, nowMs)
        val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 0x01, nowMs)
            ?: throw IllegalArgumentException("Unknown sender device")
        require(frame.verify(peer.signingKey))
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            authorize(frame.recipientAccount, identity.deviceId,
                frame.senderAccount, frame.senderDeviceId, nowMs)
            val account = encoded(frame.senderAccount)
            val old = db.query(SimpleSQLiteQuery(
                "SELECT session_id,counter,wire_hash,ack_wire FROM device_transport_receipts " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND (job_id=? OR (session_id=? AND counter=?)) LIMIT 2",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.jobId,
                    frame.sessionId, frame.counter)
            )).use { c -> buildList {
                while (c.moveToNext()) add(Receipt(c.getBlob(0), c.getLong(1),
                    c.getBlob(2), c.getBlob(3)))
            } }
            if (old.isNotEmpty()) {
                require(old.size == 1 && old[0].session.contentEquals(frame.sessionId) &&
                    old[0].counter == frame.counter &&
                    old[0].hash.contentEquals(frame.exactWireHash)) {
                    "Conflicting transport replay"
                }
                DeviceChatDeliveryStore.enqueueResponse(db, DeviceTransportFrame.parse(old[0].ack), nowMs, allowRepair)
                db.setTransactionSuccessful()
                return old[0].ack
            }
            val receiptCount = db.query(SimpleSQLiteQuery(
                "SELECT COUNT(*) FROM device_transport_receipts"
            )).use { check(it.moveToFirst()); it.getLong(0) }
            require(receiptCount < MAX_RECEIPTS) { "Transport receipt capacity reached" }
            val session = db.query(SimpleSQLiteQuery(
                "SELECT state,counter,chain_key,prekey_wire,prekey_x,prekey_kem " +
                    "FROM device_transport_sessions WHERE account_ed=? AND peer_device_id=? " +
                    "AND local_device_id=? AND session_id=? AND direction='rx'",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.sessionId)
            )).use { c -> if (!c.moveToFirst()) null else ReceiveSession(c.getString(0),
                c.getLong(1), if (c.isNull(2)) null else c.getBlob(2), c.getBlob(3),
                if (c.isNull(4)) null else c.getBlob(4),
                if (c.isNull(5)) null else c.getBlob(5)) }
                ?: throw IllegalArgumentException("Unknown transport session")
            if (allowRepair && session.state == "prekey" && frame.payload[0] == 0.toByte()) {
                require(frame.payload.size >= 50 && frame.payload[1] == 1.toByte() &&
                    java.nio.ByteBuffer.wrap(frame.payload, 2, 8).long == frame.counter)
                DeviceChatRepairStore.note(db, frame, "rx", nowMs)
                require(DeviceChatRepairStore.allowNotice(db, frame, nowMs)) { "Bootstrap notice already sent" }
                val needed = DeviceTransportFrame.sign(DeviceTransportFrame.Kind.BOOTSTRAP_NEEDED,
                    frame.recipientAccount, frame.senderAccount, identity.deviceId, frame.senderDeviceId,
                    frame.sessionId, frame.counter, frame.jobId, frame.exactWireHash, identity)
                db.setTransactionSuccessful()
                return needed.wire
            }
            if (frame.counter != session.counter) Log.i(TAG,
                "C0 receive ${if (frame.counter > session.counter) "gap" else "late"}: " +
                    "received=${frame.counter} expected=${session.counter} " +
                    "session=${sha256(frame.sessionId)} wire=${frame.exactWireHash.toHex()}")
            val decrypted = decryptData(db, frame, session, account, identity.deviceId)
            try {
                val ready = DeviceChatRepairStore.apply(db, frame, decrypted.plain, nowMs, commitPayload)
                val ack = DeviceTransportFrame.sign(
                    if (ready) DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK
                        else DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK,
                    frame.recipientAccount, frame.senderAccount, identity.deviceId,
                    frame.senderDeviceId, frame.sessionId, frame.counter, frame.jobId,
                    frame.exactWireHash, identity)
                if (decrypted.nextChain != null) {
                    db.execSQL("UPDATE device_transport_sessions SET state='ready',chain_key=?," +
                        "counter=?,prekey_x=NULL,prekey_kem=NULL WHERE account_ed=? " +
                        "AND peer_device_id=? AND local_device_id=? AND session_id=? AND direction='rx'",
                        arrayOf(decrypted.nextChain, frame.counter + 1, account,
                            frame.senderDeviceId, identity.deviceId, frame.sessionId))
                    val pruneBefore = maxOf(0L, frame.counter + 1 - SKIPPED_RETENTION)
                    db.execSQL("DELETE FROM device_transport_skipped_keys WHERE " +
                        "account_ed=? AND peer_device_id=? AND local_device_id=? " +
                        "AND session_id=? AND counter<?",
                        arrayOf(account, frame.senderDeviceId, identity.deviceId,
                            frame.sessionId, pruneBefore))
                }
                db.execSQL("INSERT INTO device_transport_receipts " +
                    "(account_ed,peer_device_id,local_device_id,session_id,counter," +
                    "job_id,wire_hash,ack_wire,committed_at_ms) VALUES (?,?,?,?,?,?,?,?,?)",
                    arrayOf(account, frame.senderDeviceId, identity.deviceId,
                        frame.sessionId, frame.counter, frame.jobId,
                        frame.exactWireHash, ack.wire, nowMs))
                DeviceChatDeliveryStore.enqueueResponse(db, ack, nowMs, allowRepair)
                db.setTransactionSuccessful()
                return ack.wire
            } finally { decrypted.plain.fill(0); decrypted.nextChain?.fill(0) }
        } finally { db.endTransaction() }
    }

    /** Ratchet movement and skipped-key consumption are enclosed by acceptData's transaction. */
    private fun decryptData(db: SupportSQLiteDatabase, frame: DeviceTransportFrame,
                            session: ReceiveSession, account: String,
                            localDeviceId: String): ReceivePlain {
        require(frame.counter < DeviceTransportFrame.MAX_COUNTER)
        val initial = frame.payload[0].toInt() == 1
        val encrypted = frame.payload.copyOfRange(1 + if (initial) 1600 else 0,
            frame.payload.size)
        require(encrypted.size >= 49 && encrypted[0] == 1.toByte() &&
            java.nio.ByteBuffer.wrap(encrypted, 1, 8).long == frame.counter) {
            "Invalid transport ciphertext sequence"
        }
        if (frame.counter < session.counter) {
            require(session.state == "ready") { "Old transport counter" }
            val key = db.query(SimpleSQLiteQuery(
                "SELECT message_key FROM device_transport_skipped_keys WHERE " +
                    "account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND session_id=? AND counter=? LIMIT 1",
                arrayOf(account, frame.senderDeviceId, localDeviceId,
                    frame.sessionId, frame.counter)
            )).use { if (it.moveToFirst()) it.getBlob(0) else null }
                ?: throw IllegalArgumentException("Old or replayed transport counter")
            try {
                require(key.size == 32)
                val text = RustBridge.decryptWithMessageKey(encrypted, key)
                    ?: throw IllegalArgumentException("Invalid skipped transport ciphertext")
                val plain = text.toByteArray(Charsets.ISO_8859_1)
                try {
                    db.execSQL("DELETE FROM device_transport_skipped_keys WHERE " +
                        "account_ed=? AND peer_device_id=? AND local_device_id=? " +
                        "AND session_id=? AND counter=?",
                        arrayOf(account, frame.senderDeviceId, localDeviceId,
                            frame.sessionId, frame.counter))
                    return ReceivePlain(plain, null)
                } catch (e: Exception) { plain.fill(0); throw e }
            } finally { key.fill(0); session.chain?.fill(0) }
        }
        require(frame.counter - session.counter < RECEIVE_WINDOW) {
            "Transport counter gap exceeds receive window"
        }
        var chain = if (session.state == "prekey") {
            require(initial && frame.counter < RECEIVE_WINDOW &&
                session.prekeyX != null && session.prekeyKem != null) {
                "Initial transport packet required"
            }
            val prekey = DeviceTransportFrame.parse(session.prekeyWire)
            val secret = RustBridge.hybridDecapsulate(session.prekeyX,
                session.prekeyKem, frame.payload.copyOfRange(1, 1601))
                ?: throw IllegalArgumentException("Invalid hybrid ciphertext")
                try {
                    require(com.securelegion.crypto.HybridSession.nonzero(secret, 64))
                    RustBridge.deriveRootKey(secret, prekey.keyContext)
                }
            finally { secret.fill(0) }
        } else {
            require(session.state == "ready")
            session.chain ?: throw IllegalArgumentException("Missing receive chain")
        }
        try {
            require(chain.size == 32)
            var missing = session.counter
            while (missing < frame.counter) {
                val key = RustBridge.deriveMessageKey(chain)
                var next: ByteArray? = null
                try {
                    require(key.size == 32)
                    next = RustBridge.evolveChainKey(chain)
                    require(next.size == 32)
                    db.execSQL("INSERT INTO device_transport_skipped_keys " +
                        "(account_ed,peer_device_id,local_device_id,session_id,counter," +
                        "message_key) VALUES (?,?,?,?,?,?)",
                        arrayOf(account, frame.senderDeviceId, localDeviceId,
                            frame.sessionId, missing, key))
                    chain.fill(0)
                    chain = next
                    next = null
                    missing++
                } finally { key.fill(0); next?.fill(0) }
            }
            val decrypted = RustBridge.decryptMessageWithEvolution(encrypted, chain,
                frame.counter) ?: throw IllegalArgumentException("Invalid transport ciphertext")
            require(decrypted.evolvedChainKey.size == 32)
            return ReceivePlain(decrypted.plaintext.toByteArray(Charsets.ISO_8859_1),
                decrypted.evolvedChainKey)
        } finally { chain.fill(0) }
    }

    private fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
    private fun ByteArray.toHex(): String = joinToString("") {
        "%02x".format(it.toInt() and 255)
    }

    /** A signed negative is evidence for exactly one old wire, never a delivery receipt. */
    fun acceptBootstrapNeeded(frame: DeviceTransportFrame, identity: LocalDeviceIdentity,
                              recover: (SupportSQLiteDatabase, String, String, Long) -> ByteArray?,
                              now: Long = System.currentTimeMillis()) {
        require(frame.kind == DeviceTransportFrame.Kind.BOOTSTRAP_NEEDED && frame.recipientDeviceId == identity.deviceId)
        authorize(frame.recipientAccount, identity.deviceId, frame.senderAccount, frame.senderDeviceId, now)
        val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 1, now) ?: return
        require(frame.verify(peer.signingKey))
        val db = database.openHelper.writableDatabase
        val account = encoded(frame.senderAccount)
        val key = arrayOf<Any>(account, frame.senderDeviceId, identity.deviceId)
        db.beginTransaction()
        try {
            authorize(frame.recipientAccount, identity.deviceId, frame.senderAccount, frame.senderDeviceId, now)
            val old = db.query(SimpleSQLiteQuery("""SELECT rowid,logical_id,created_at_ms FROM device_transport_jobs
                WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=?
                AND session_id=? AND counter=? AND wire_hash=?""", arrayOf(*key, frame.jobId,
                frame.sessionId, frame.counter, frame.payload))).use { c ->
                if (!c.moveToFirst()) return@use null
                val wire = readJobBytes(db, c.getLong(0), frame.jobId, isWire = true) ?: return@use null
                Triple(DeviceTransportFrame.parse(wire), c.getString(1), c.getLong(2))
            } ?: return
            require(old.first.matchesReply(frame) && old.first.payload[0] == 0.toByte())
            val covered = roster.isAuthorized(frame.senderAccount, frame.senderDeviceId, 3, now) &&
                db.query(SimpleSQLiteQuery("""SELECT 1 FROM device_chat_settled WHERE account_ed=?
                    AND local_device_id=? AND logical_id=? AND account_ack=1 AND expires_at_ms>? LIMIT 1""",
                    arrayOf(account, identity.deviceId, old.second, now))).use { it.moveToFirst() }
            if (covered) {
                db.execSQL("""DELETE FROM device_transport_jobs WHERE account_ed=? AND peer_device_id=?
                    AND local_device_id=? AND job_id=? AND wire_hash=?""", arrayOf(*key, frame.jobId, frame.payload))
                DeviceTransportEpochStore.markRetiring(db, frame.senderAccount, frame.senderDeviceId, identity.deviceId, frame.sessionId)
                DeviceTransportEpochStore.reap(db, frame.senderAccount, frame.senderDeviceId, identity.deviceId)
                db.setTransactionSuccessful()
                return
            }
            val exact = db.query(SimpleSQLiteQuery("""SELECT job_id FROM device_transport_jobs
                WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND session_id=?
                AND counter<? AND substr(wire,212,1)=X'01' ORDER BY counter LIMIT 1""",
                arrayOf(*key, frame.sessionId, RECEIVE_WINDOW))).use { if (it.moveToFirst()) it.getBlob(0) else null }
            if (exact != null) {
                db.execSQL("""UPDATE device_transport_jobs SET next_try_at_ms=0 WHERE account_ed=?
                    AND peer_device_id=? AND local_device_id=? AND job_id=?""", arrayOf(*key, exact))
                db.setTransactionSuccessful()
                return
            }
            DeviceChatRepairStore.note(db, old.first, "tx", now)
            val existing = db.query(SimpleSQLiteQuery("""SELECT replacement FROM device_chat_repairs WHERE account_ed=?
                AND peer_device_id=? AND local_device_id=? AND job_id=? AND direction='tx'""",
                arrayOf(*key, frame.jobId))).use { it.moveToFirst() && !it.isNull(0) }
            if (existing) { db.setTransactionSuccessful(); return }
            DeviceTransportEpochStore.markRetiring(db, frame.senderAccount, frame.senderDeviceId, identity.deviceId, frame.sessionId)
            DeviceTransportEpochStore.reap(db, frame.senderAccount, frame.senderDeviceId, identity.deviceId)
            val body = recover(db, account, old.second, old.third)
            if (body != null) try {
                val next = request(frame.recipientAccount, frame.senderAccount, frame.senderDeviceId, identity, now)
                val replacement = DeviceTransportFrame.randomId()
                val wrapper = DeviceChatRepairStore.wrap(old.first, body)
                try {
                    db.execSQL("""INSERT INTO device_transport_jobs (account_ed,peer_device_id,local_device_id,job_id,
                        logical_id,session_id,plaintext,created_at_ms) VALUES (?,?,?,?,?,?,?,?)""",
                        arrayOf(*key, replacement, old.second, next.sessionId, wrapper, now))
                } finally { wrapper.fill(0) }
                db.execSQL("""UPDATE device_chat_repairs SET replacement=? WHERE account_ed=? AND peer_device_id=?
                    AND local_device_id=? AND job_id=? AND direction='tx'""", arrayOf(replacement, *key, frame.jobId))
            } finally { body.fill(0) }
            else {
                val healthyCopy = db.query(SimpleSQLiteQuery("""SELECT 1 FROM device_transport_jobs j
                    WHERE j.account_ed=? AND j.local_device_id=? AND j.logical_id=? AND NOT EXISTS
                    (SELECT 1 FROM device_chat_repairs r WHERE r.account_ed=j.account_ed AND
                     r.peer_device_id=j.peer_device_id AND r.local_device_id=j.local_device_id
                     AND r.job_id=j.job_id AND r.direction='tx' AND r.replacement IS NULL) LIMIT 1""",
                    arrayOf(account, identity.deviceId, old.second))).use { it.moveToFirst() }
                if (!healthyCopy) {
                    db.execSQL("UPDATE messages SET status=4 WHERE messageId=? AND isSentByMe=1 AND status IN (0,1) AND messageDelivered=0",
                        arrayOf(old.second))
                    val linked = db.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='linked_chat_messages'").use { it.moveToFirst() }
                    if (linked) db.execSQL("UPDATE linked_chat_messages SET status=4 WHERE message_id=? AND sent_by_me=1 AND status IN (0,1)",
                        arrayOf(old.second))
                }
            }
            db.execSQL("""UPDATE device_transport_jobs SET next_try_at_ms=? WHERE account_ed=?
                AND peer_device_id=? AND local_device_id=? AND job_id=? AND wire_hash=?""",
                arrayOf(now + 86_400_000, *key, frame.jobId, frame.payload))
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }

    fun acceptAcknowledgment(frame: DeviceTransportFrame, identity: LocalDeviceIdentity,
                             nowMs: Long = System.currentTimeMillis()): String {
        require(frame.version == 2 && frame.kind in listOf(
            DeviceTransportFrame.Kind.DEVICE_STORAGE_ACK,
            DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK) &&
            frame.recipientDeviceId == identity.deviceId)
        authorize(frame.recipientAccount, identity.deviceId,
            frame.senderAccount, frame.senderDeviceId, nowMs)
        val peer = roster.authorizedPeer(frame.senderAccount, frame.senderDeviceId, 0x01, nowMs)
            ?: throw IllegalArgumentException("Unknown ACK sender")
        require(frame.verify(peer.signingKey))
        if (frame.kind == DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK)
            require(roster.isAuthorized(frame.senderAccount, frame.senderDeviceId,
                0x03, nowMs))
        val db = database.openHelper.writableDatabase
        db.beginTransaction()
        try {
            val account = encoded(frame.senderAccount)
            val logicalId = db.query(SimpleSQLiteQuery(
                "SELECT logical_id,session_id,counter,wire_hash FROM device_transport_jobs " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=?",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.jobId)
            )).use { c -> if (c.moveToFirst() && c.getBlob(1).contentEquals(frame.sessionId) &&
                c.getLong(2) == frame.counter && c.getBlob(3).contentEquals(frame.payload))
                c.getString(0) else null }
            if (logicalId == null) {
                val settled = requireNotNull(DeviceChatDeliveryStore.settledMessageId(db, frame)) { "Invalid transport acknowledgment" }
                db.setTransactionSuccessful()
                return settled
            }
            DeviceChatDeliveryStore.rememberAck(db, frame, logicalId, nowMs)
            db.execSQL("""DELETE FROM device_transport_jobs WHERE account_ed=? AND peer_device_id=?
                AND local_device_id=? AND EXISTS (SELECT 1 FROM device_chat_repairs r
                WHERE r.direction='tx' AND r.account_ed=device_transport_jobs.account_ed
                AND r.peer_device_id=device_transport_jobs.peer_device_id AND r.local_device_id=device_transport_jobs.local_device_id
                AND r.job_id=device_transport_jobs.job_id AND r.wire_hash=device_transport_jobs.wire_hash AND r.replacement=?)""",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.jobId))
            db.execSQL("UPDATE device_transport_sessions SET initial_cipher=NULL " +
                "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                "AND session_id=? AND direction='tx'",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.sessionId))
            db.execSQL("DELETE FROM device_transport_jobs WHERE account_ed=? AND " +
                "peer_device_id=? AND local_device_id=? AND job_id=?",
                arrayOf(account, frame.senderDeviceId, identity.deviceId, frame.jobId))
            db.execSQL("UPDATE messages SET status=CASE WHEN status=3 THEN 3 ELSE 2 END,messageDelivered=1 " +
                "WHERE messageId=? AND isSentByMe=1 AND status<>8", arrayOf(logicalId))
            val linkedTable = db.query(SimpleSQLiteQuery(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND " +
                    "name='linked_chat_messages'"
            )).use { it.moveToFirst() }
            if (linkedTable) {
                db.execSQL("UPDATE linked_chat_messages SET status=CASE WHEN status=3 THEN 3 ELSE 2 END " +
                    "WHERE message_id=? AND sent_by_me=1 AND status<>8", arrayOf(logicalId))
                db.execSQL("INSERT INTO device_sync_source_changes " +
                    "(topic,object_id,kind,changed_at_ms) " +
                    "VALUES ('messages',?,'receipt',?)",
                    arrayOf(logicalId, nowMs))
            }
            DeviceTransportEpochStore.reap(db, frame.senderAccount,
                frame.senderDeviceId, identity.deviceId)
            db.setTransactionSuccessful()
            return logicalId
        } finally { db.endTransaction() }
    }

    private fun rehomeDraft(localAccount: ByteArray, identity: LocalDeviceIdentity) {
        val db = database.openHelper.writableDatabase
        val orphans = db.query(SimpleSQLiteQuery("SELECT account_ed,peer_device_id " +
            "FROM device_transport_jobs WHERE local_device_id=? AND " +
            "length(session_id)=0 AND wire IS NULL " +
            "GROUP BY account_ed,peer_device_id ORDER BY MIN(created_at_ms) LIMIT 8",
            arrayOf(identity.deviceId))).use { c -> buildList {
            while (c.moveToNext()) add(c.getString(0) to c.getString(1))
        } }
        for ((encodedAccount, peerId) in orphans) try {
            val account = Base64.getDecoder().decode(encodedAccount)
            val session = request(localAccount, account, peerId, identity).sessionId
            db.beginTransaction()
            try {
                authorize(localAccount, identity.deviceId, account, peerId,
                    System.currentTimeMillis())
                db.execSQL("UPDATE device_transport_jobs SET session_id=? " +
                    "WHERE account_ed=? AND peer_device_id=? AND local_device_id=? " +
                    "AND length(session_id)=0 AND wire IS NULL AND counter IS NULL " +
                    "AND wire_hash IS NULL AND plaintext IS NOT NULL",
                    arrayOf(session, encodedAccount, peerId, identity.deviceId))
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        } catch (error: Exception) {
            Log.w(TAG, "Transport draft rehome deferred for $peerId: ${error.message}")
        }
    }

    private data class DataDraft(val account: String, val peer: String, val job: ByteArray,
        val session: ByteArray, val rowId: Long, val hasWire: Boolean,
        val counter: Long, val chain: ByteArray?, val initial: ByteArray?,
        val prekey: ByteArray)
    private data class ReceiveSession(val state: String, val counter: Long,
        val chain: ByteArray?, val prekeyWire: ByteArray,
        val prekeyX: ByteArray?, val prekeyKem: ByteArray?)
    private data class ReceivePlain(val plain: ByteArray, val nextChain: ByteArray?)
    private data class Receipt(val session: ByteArray, val counter: Long,
        val hash: ByteArray, val ack: ByteArray)

    private fun authorize(localAccount: ByteArray, localId: String,
                          peerAccount: ByteArray, peerId: String, nowMs: Long) {
        require(roster.isLocalAuthorized(localAccount, localId, 0x01, nowMs) &&
            roster.isAuthorized(peerAccount, peerId, 0x01, nowMs)) {
            "C0 device is not authorized"
        }
    }

    private fun encoded(account: ByteArray) = Base64.getEncoder().encodeToString(account)
    private fun readU64(bytes: ByteArray): Long {
        require(bytes.size == 8)
        return bytes.fold(0L) { n, byte -> (n shl 8) or (byte.toLong() and 0xff) }
    }
    private fun writeU64(bytes: ByteArray, value: Long) {
        for (index in 0..7) bytes[index] = (value ushr ((7 - index) * 8)).toByte()
    }
}
