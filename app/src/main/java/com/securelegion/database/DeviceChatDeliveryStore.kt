package com.securelegion.database

import com.securelegion.crypto.LocalDeviceIdentity
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.sync.DeviceTransportFrame
import java.util.Base64

/** Work scheduling is separate from the immutable recipient receipt and sealed DATA. */
internal object DeviceChatDeliveryStore {
    private const val DAY = 86_400_000L
    private val retry = longArrayOf(2_000, 5_000, 10_000, 30_000, 60_000, 120_000)
    fun backoff(attempts: Int) = retry[attempts.coerceIn(retry.indices)]

    fun wakeAfterReconnect(db: SupportSQLiteDatabase, local: String, now: Long) {
        val args = arrayOf<Any>(now, local, now)
        db.beginTransaction()
        try {
            db.execSQL("UPDATE device_transport_jobs SET next_try_at_ms=? WHERE local_device_id=? AND next_try_at_ms>?", args)
            db.execSQL("UPDATE device_chat_requests SET next_try_at_ms=? WHERE local_device_id=? AND next_try_at_ms>?", args)
            db.execSQL("UPDATE device_chat_responses SET next_try_at_ms=? WHERE local_device_id=? AND next_try_at_ms>? AND expires_at_ms>?",
                arrayOf<Any>(*args, now))
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }

    private fun account(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    fun hasSlot(db: SupportSQLiteDatabase, account: String, peer: String, size: Int): Boolean =
        db.query(SimpleSQLiteQuery("""SELECT COUNT(*) < 256
            AND COALESCE(SUM(length(COALESCE(wire,plaintext))),0)+?1 <= 67108864
            AND COUNT(CASE WHEN account_ed=?2 AND peer_device_id=?3 THEN 1 END) < 16
            AND COALESCE(SUM(CASE WHEN account_ed=?2 AND peer_device_id=?3 THEN length(COALESCE(wire,plaintext)) END),0)+?1 <= 16777216
            FROM device_transport_jobs""", arrayOf(size + 2048, account, peer))).use { it.moveToFirst() && it.getInt(0) == 1 }

    fun stageTargets(
        db: SupportSQLiteDatabase, account: String, local: String, sessions: Map<String, ByteArray?>,
        job: ByteArray, logical: String, body: ByteArray, now: Long
    ) {
        val targets = sessions.ifEmpty { mapOf("" to null) }
        for ((peer, session) in targets) {
            if (session != null && hasSlot(db, account, peer, body.size)) {
                db.execSQL("""INSERT INTO device_transport_jobs(account_ed,peer_device_id,local_device_id,
                    job_id,logical_id,session_id,plaintext,created_at_ms) VALUES (?,?,?,?,?,?,?,?)""",
                    arrayOf(account, peer, local, job, logical, session, body, now))
                continue
            }
            // A missing signed roster can expand to eight devices on an older account.
            val copies = if (peer.isEmpty()) 8 else 1
            val fits = db.query(SimpleSQLiteQuery(
                """SELECT COALESCE(SUM(CASE WHEN peer_device_id='' THEN 8 ELSE 1 END),0)+? <= 4096 AND
                    COALESCE(SUM(length(plaintext)*(CASE WHEN peer_device_id='' THEN 8 ELSE 1 END)),0)+? <= 67108864
                    FROM device_chat_waiting""", arrayOf(copies, body.size.toLong() * copies)
            )).use { it.moveToFirst() && it.getInt(0) == 1 }
            check(fits) { "Offline device delivery storage is full" }
            db.execSQL("INSERT INTO device_chat_waiting VALUES (?,?,?,?,?,?,?)",
                arrayOf(account, peer, local, job, logical, body, now))
        }
    }

    fun stageReadBatch(database: SecureLegionDatabase, roster: DeviceRosterStore, localAccount: ByteArray, identity: LocalDeviceIdentity, now: Long) {
        val db = database.openHelper.writableDatabase
        val targets = db.query(SimpleSQLiteQuery("""SELECT p.account_ed FROM device_chat_pending_reads p
            JOIN device_rosters r ON r.accountEd=p.account_ed GROUP BY p.account_ed ORDER BY MIN(p.rowid) LIMIT 8""")).use { c ->
            buildList { while (c.moveToNext()) add(c.getString(0)) }
        }
        for (account in targets) {
            val recipient = Base64.getDecoder().decode(account)
            val peers = roster.listAuthorizedDevices(recipient).filter { it.capabilities and 1 != 0 && it.expiresAtMs > now }
            if (peers.isEmpty()) continue
            val sessions = DeviceTransportSessionStore(database,roster)
            val routes = peers.associate { it.deviceId to sessions.chatSession(localAccount, recipient, it.deviceId, identity, now) }
            db.beginTransaction()
            try {
                val ids = db.query(SimpleSQLiteQuery("SELECT message_id FROM device_chat_pending_reads WHERE account_ed=? ORDER BY rowid LIMIT 128",
                    arrayOf(account))).use { c -> buildList { while (c.moveToNext()) add(c.getString(0)) } }
                if (ids.isNotEmpty() && peers.all { roster.isAuthorized(recipient,it.deviceId,1,now) }) {
                    val json = org.json.JSONObject().put("target_message_ids",org.json.JSONArray(ids)).toString().toByteArray(Charsets.UTF_8)
                    val envelope = java.nio.ByteBuffer.allocate(14+json.size).put(1.toByte()).putLong(now).putInt(0).put(0x15.toByte()).put(json).array()
                    val job = DeviceTransportFrame.randomId()
                    stageTargets(db,account,identity.deviceId,routes,job,DeviceTransportFrame.logicalId(localAccount,identity.deviceId,job),envelope,now)
                    for (id in ids) db.execSQL("DELETE FROM device_chat_pending_reads WHERE account_ed=? AND message_id=?", arrayOf(account,id))
                }
                db.setTransactionSuccessful()
            } finally { db.endTransaction() }
        }
    }

    fun createTables(db: SupportSQLiteDatabase) {
        DeviceLegacyTextRelay.create(db)
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_pending_reads (
            account_ed TEXT NOT NULL,message_id TEXT NOT NULL PRIMARY KEY)""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_known_rosters (account_ed TEXT NOT NULL PRIMARY KEY)""")
        db.execSQL("INSERT OR IGNORE INTO device_chat_known_rosters SELECT accountEd FROM device_rosters")
        // A refresh clears acked while the new roster is in flight. Keep the route sticky.
        // Older installations created this table lazily on the first roster exchange.
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_roster_contact_bootstrap (
            owner_account TEXT NOT NULL,contact_account TEXT NOT NULL,onion TEXT NOT NULL,
            roster_hash BLOB NOT NULL,next_try_at_ms INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,
            acked INTEGER NOT NULL DEFAULT 0,ack_peer_device_id TEXT,PRIMARY KEY(owner_account,contact_account))""")
        db.execSQL("""INSERT OR IGNORE INTO device_chat_known_rosters
            SELECT contact_account FROM device_roster_contact_bootstrap WHERE acked=1""")
        for (event in listOf("INSERT", "UPDATE")) {
            db.execSQL("""CREATE TRIGGER IF NOT EXISTS device_chat_remember_bootstrap_$event
                AFTER $event ON device_roster_contact_bootstrap WHEN NEW.acked=1 BEGIN
                INSERT OR IGNORE INTO device_chat_known_rosters VALUES(NEW.contact_account); END""")
        }
        db.execSQL("""CREATE TRIGGER IF NOT EXISTS device_chat_remember_roster AFTER INSERT ON device_rosters BEGIN
            INSERT OR IGNORE INTO device_chat_known_rosters VALUES(NEW.accountEd); END""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_waiting (
            account_ed TEXT NOT NULL,peer_device_id TEXT NOT NULL,local_device_id TEXT NOT NULL,
            job_id BLOB NOT NULL,logical_id TEXT NOT NULL,plaintext BLOB NOT NULL,created_at_ms INTEGER NOT NULL,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,job_id))""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_inbox_peers (
            account_ed TEXT NOT NULL,peer_device_id TEXT NOT NULL,PRIMARY KEY(account_ed,peer_device_id))""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_inbox_transfers (
            account_ed TEXT NOT NULL,peer_device_id TEXT NOT NULL,local_device_id TEXT NOT NULL,
            digest BLOB NOT NULL, job_id BLOB NOT NULL,PRIMARY KEY(account_ed,peer_device_id,local_device_id,digest))""")
        db.execSQL("""CREATE TRIGGER IF NOT EXISTS device_chat_inbox_job_removed AFTER DELETE ON device_transport_jobs BEGIN
            DELETE FROM device_chat_inbox_transfers WHERE account_ed=OLD.account_ed AND peer_device_id=OLD.peer_device_id
            AND local_device_id=OLD.local_device_id AND job_id=OLD.job_id; END""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_alerts (
            message_id TEXT PRIMARY KEY NOT NULL, posted INTEGER NOT NULL DEFAULT 0,
            retry_at_ms INTEGER NOT NULL DEFAULT 0)""")
        db.execSQL("""CREATE TRIGGER IF NOT EXISTS device_chat_prune_outgoing AFTER DELETE ON messages BEGIN
            DELETE FROM device_chat_waiting WHERE logical_id=OLD.messageId;
            DELETE FROM device_chat_pending_reads WHERE message_id=OLD.messageId;
            DELETE FROM device_chat_alerts WHERE message_id=OLD.messageId;
            END""")
        db.execSQL("""CREATE TRIGGER IF NOT EXISTS device_chat_deleted AFTER UPDATE OF status ON messages
            WHEN NEW.status=8 BEGIN
            DELETE FROM device_chat_waiting WHERE logical_id=NEW.messageId;
            DELETE FROM device_chat_pending_reads WHERE message_id=NEW.messageId;
            DELETE FROM device_chat_alerts WHERE message_id=NEW.messageId;
            END""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_responses (
            account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL,
            wire_hash BLOB NOT NULL, wire BLOB NOT NULL, next_try_at_ms INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,wire_hash))""")
        db.execSQL("""CREATE INDEX IF NOT EXISTS idx_chat_responses_due
            ON device_chat_responses(local_device_id,next_try_at_ms)""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_requests (
            account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL,
            session_id BLOB NOT NULL, next_try_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,session_id))""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_settled (
            account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL,
            job_id BLOB NOT NULL, session_id BLOB NOT NULL, counter INTEGER NOT NULL,
            wire_hash BLOB NOT NULL, logical_id TEXT NOT NULL, account_ack INTEGER NOT NULL,
            expires_at_ms INTEGER NOT NULL,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,job_id))""")
        db.execSQL("""CREATE TABLE IF NOT EXISTS device_chat_repairs (
            account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL,
            job_id BLOB NOT NULL, session_id BLOB NOT NULL, counter INTEGER NOT NULL,
            wire_hash BLOB NOT NULL, direction TEXT NOT NULL, replacement BLOB,
            body_hash BLOB, last_notice_ms INTEGER NOT NULL DEFAULT 0, expires_at_ms INTEGER NOT NULL,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,job_id,direction))""")
        db.execSQL("""CREATE INDEX IF NOT EXISTS idx_chat_window ON device_transport_jobs
            (account_ed,peer_device_id,local_device_id,session_id,counter) WHERE wire IS NOT NULL""")
    }

    fun enqueueResponse(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, now: Long, inline: Boolean = false) {
        check(db.inTransaction())
        db.execSQL("""INSERT OR IGNORE INTO device_chat_responses
            (account_ed,peer_device_id,local_device_id,wire_hash,wire,next_try_at_ms,expires_at_ms)
            VALUES (?,?,?,?,?,?,?)""", arrayOf(account(frame.recipientAccount),
            frame.recipientDeviceId, frame.senderDeviceId, frame.exactWireHash, frame.wire,
            now + if (inline) 2_000 else 0, now + DAY))
    }

    fun responses(db: SupportSQLiteDatabase, local: String, now: Long): List<ByteArray> {
        return db.query(SimpleSQLiteQuery("""SELECT r.wire FROM device_chat_responses r
            WHERE r.local_device_id=? AND r.next_try_at_ms<=? AND r.expires_at_ms>?
            AND r.rowid=(SELECT p.rowid FROM device_chat_responses p WHERE p.local_device_id=r.local_device_id
              AND p.account_ed=r.account_ed AND p.peer_device_id=r.peer_device_id AND p.expires_at_ms>?
              ORDER BY p.next_try_at_ms,p.rowid LIMIT 1)
            ORDER BY r.next_try_at_ms,r.rowid LIMIT 24""", arrayOf(local, now, now, now))).use { c ->
            buildList { while (c.moveToNext()) add(c.getBlob(0)) }
        }
    }

    fun responseAttempt(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, sent: Boolean, now: Long) {
        val key = arrayOf<Any>(account(frame.recipientAccount), frame.recipientDeviceId,
            frame.senderDeviceId, frame.exactWireHash)
        val where = "account_ed=? AND peer_device_id=? AND local_device_id=? AND wire_hash=?"
        if (sent) db.execSQL("DELETE FROM device_chat_responses WHERE $where", key)
        else db.execSQL("""UPDATE device_chat_responses SET attempts=attempts+1,
            next_try_at_ms=? + MIN(120000,2000*(1 << MIN(attempts,6))) WHERE $where""",
            arrayOf<Any>(now, *key))
    }

    fun rememberAck(db: SupportSQLiteDatabase, ack: DeviceTransportFrame, logical: String, now: Long) {
        db.execSQL("""INSERT OR REPLACE INTO device_chat_settled
            (account_ed,peer_device_id,local_device_id,job_id,session_id,counter,wire_hash,logical_id,account_ack,expires_at_ms)
            VALUES (?,?,?,?,?,?,?,?,?,?)""", arrayOf(account(ack.senderAccount), ack.senderDeviceId,
            ack.recipientDeviceId, ack.jobId, ack.sessionId, ack.counter, ack.payload, logical,
            if (ack.kind == DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK) 1 else 0, now + 7 * DAY))
    }

    fun settledMessageId(db: SupportSQLiteDatabase, ack: DeviceTransportFrame): String? =
        db.query(SimpleSQLiteQuery("""SELECT logical_id FROM device_chat_settled
            WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=?
            AND session_id=? AND counter=? AND wire_hash=?""", arrayOf(account(ack.senderAccount),
            ack.senderDeviceId, ack.recipientDeviceId, ack.jobId, ack.sessionId, ack.counter,
            ack.payload))).use { if (it.moveToFirst()) it.getString(0) else null }

    fun prune(db: SupportSQLiteDatabase, now: Long) {
        DeviceLegacyTextRelay.prune(db, now)
        for (table in listOf("device_chat_responses", "device_chat_settled"))
            db.execSQL("DELETE FROM $table WHERE expires_at_ms<=?", arrayOf(now))
        db.execSQL("""DELETE FROM device_chat_repairs WHERE expires_at_ms<=?
            AND (direction='rx' AND body_hash IS NULL OR direction='tx' AND NOT EXISTS
            (SELECT 1 FROM device_transport_jobs j WHERE j.account_ed=device_chat_repairs.account_ed
             AND j.local_device_id=device_chat_repairs.local_device_id AND j.peer_device_id=device_chat_repairs.peer_device_id
             AND j.job_id IN (device_chat_repairs.job_id,device_chat_repairs.replacement)))""", arrayOf(now))
        db.execSQL("""DELETE FROM device_chat_requests WHERE NOT EXISTS
            (SELECT 1 FROM device_transport_sessions s WHERE s.account_ed=device_chat_requests.account_ed
             AND s.peer_device_id=device_chat_requests.peer_device_id AND s.local_device_id=device_chat_requests.local_device_id
             AND s.session_id=device_chat_requests.session_id AND s.direction='tx' AND s.state='requested')""")
    }
}
