package com.securelegion.database

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.sync.DeviceTransportFrame
import java.util.Base64

/** Work scheduling is separate from the immutable recipient receipt and sealed DATA. */
internal object DeviceChatDeliveryStore {
    private const val DAY = 86_400_000L
    private val retry = longArrayOf(2_000, 5_000, 10_000, 30_000, 60_000, 120_000)
    fun backoff(attempts: Int) = retry[attempts.coerceIn(retry.indices)]
    private fun account(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    fun createTables(db: SupportSQLiteDatabase) {
        DeviceLegacyTextRelay.create(db)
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

    fun alreadySettled(db: SupportSQLiteDatabase, ack: DeviceTransportFrame): Boolean =
        db.query(SimpleSQLiteQuery("""SELECT 1 FROM device_chat_settled
            WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=?
            AND session_id=? AND counter=? AND wire_hash=?""", arrayOf(account(ack.senderAccount),
            ack.senderDeviceId, ack.recipientDeviceId, ack.jobId, ack.sessionId, ack.counter,
            ack.payload))).use { it.moveToFirst() }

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
