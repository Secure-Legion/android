package com.securelegion.database

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.sync.DeviceTransportFrame
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64

/** Repair is peer-authorized and keyed to the exact rejected DATA. The outer job is always fresh. */
internal object DeviceChatRepairStore {
    private const val LIFETIME = 7 * 86_400_000L
    private const val HEADER = 137
    private fun encoded(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    fun allowNotice(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, now: Long): Boolean {
        val key = arrayOf<Any>(encoded(frame.senderAccount), frame.senderDeviceId, frame.recipientDeviceId)
        val busy = db.query(SimpleSQLiteQuery("""SELECT 1 FROM device_chat_repairs WHERE account_ed=?
            AND peer_device_id=? AND local_device_id=? AND direction='rx'
            AND (last_notice_ms>? OR (job_id=? AND last_notice_ms>?)) LIMIT 1""",
            arrayOf(*key, now - 100, frame.jobId, now - 2_000))).use { it.moveToFirst() }
        if (busy) return false
        db.execSQL("""UPDATE device_chat_repairs SET last_notice_ms=? WHERE account_ed=?
            AND peer_device_id=? AND local_device_id=? AND direction='rx' AND job_id=?""",
            arrayOf(now, *key, frame.jobId))
        return true
    }

    fun note(db: SupportSQLiteDatabase, data: DeviceTransportFrame, direction: String, now: Long) {
        val rx = direction == "rx"
        val account = encoded(if (rx) data.senderAccount else data.recipientAccount)
        val peer = if (rx) data.senderDeviceId else data.recipientDeviceId
        val local = if (rx) data.recipientDeviceId else data.senderDeviceId
        val key = arrayOf<Any>(account, peer, local, data.jobId, direction)
        val condition = "account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=? AND direction=?"
        val found = db.query(SimpleSQLiteQuery("SELECT session_id,counter,wire_hash FROM device_chat_repairs WHERE $condition", key)).use {
            if (!it.moveToFirst()) false else {
                require(it.getBlob(0).contentEquals(data.sessionId) && it.getLong(1) == data.counter &&
                    it.getBlob(2).contentEquals(data.exactWireHash)) { "Conflicting repair evidence" }
                true
            }
        }
        if (found) {
            db.execSQL("UPDATE device_chat_repairs SET expires_at_ms=? WHERE $condition", arrayOf<Any>(now + LIFETIME, *key))
            return
        }
        val count = db.query("SELECT COUNT(*) FROM device_chat_repairs WHERE body_hash IS NULL").use { it.moveToFirst(); it.getInt(0) }
        require(count < 4096) { "Repair evidence capacity reached" }
        db.execSQL("""INSERT INTO device_chat_repairs (account_ed,peer_device_id,local_device_id,
            job_id,session_id,counter,wire_hash,direction,expires_at_ms) VALUES (?,?,?,?,?,?,?,?,?)""",
            arrayOf(account, peer, local, data.jobId, data.sessionId, data.counter, data.exactWireHash,
                direction, now + LIFETIME))
    }

    fun wrap(old: DeviceTransportFrame, body: ByteArray): ByteArray {
        require(body.size >= 14 && body[0] == 1.toByte())
        return ByteBuffer.allocate(HEADER + body.size).put(0x72.toByte()).put(old.jobId)
            .put(old.sessionId).putLong(old.counter).put(old.exactWireHash).put(digest(body)).put(body).array()
    }

    fun apply(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, plain: ByteArray, now: Long,
              commit: (SupportSQLiteDatabase, String, ByteArray) -> Boolean): Boolean {
        if (plain.firstOrNull() != 0x72.toByte()) {
            val logical = DeviceTransportFrame.logicalId(frame.senderAccount, frame.senderDeviceId, frame.jobId)
            val prior = evidence(db, frame, frame.jobId, now) ?: return commit(db, logical, plain)
            require(prior.session.contentEquals(frame.sessionId) && prior.counter == frame.counter &&
                prior.wireHash.contentEquals(frame.exactWireHash))
            val hash = digest(plain)
            if (prior.hash != null) {
                require(prior.hash.contentEquals(hash))
                val completed = prior.replacement?.let { receipt(db, frame, it) }
                if (completed != null) return completed
            }
            val result = commit(db, logical, plain)
            markBody(db, frame, frame.jobId, hash, prior.replacement)
            return result
        }
        require(plain.size >= HEADER + 14)
        val bytes = ByteBuffer.wrap(plain).apply { get() }
        val original = ByteArray(32).also(bytes::get)
        val session = ByteArray(32).also(bytes::get)
        val counter = bytes.long
        val exact = ByteArray(32).also(bytes::get)
        val hash = ByteArray(32).also(bytes::get)
        val body = ByteArray(bytes.remaining()).also(bytes::get)
        try {
            require(body[0] == 1.toByte() && !original.contentEquals(frame.jobId) && !session.contentEquals(frame.sessionId))
            val prior = evidence(db, frame, original, now) ?: error("Missing receiver repair authorization")
            require(prior.session.contentEquals(session) && prior.counter == counter && prior.wireHash.contentEquals(exact) &&
                digest(body).contentEquals(hash) && (prior.hash == null || prior.hash.contentEquals(hash)) &&
                (prior.replacement == null || prior.replacement.contentEquals(frame.jobId)))
            val ttl = ByteBuffer.wrap(body, 9, 4).int.toLong() and 0xffffffffL
            val timestamp = ByteBuffer.wrap(body, 1, 8).long
            require(ttl == 0L || timestamp >= now - ttl) { "Repair payload expired" }
            val result = receipt(db, frame, original) ?: commit(db,
                DeviceTransportFrame.logicalId(frame.senderAccount, frame.senderDeviceId, original), body)
            markBody(db, frame, original, hash, frame.jobId)
            return result
        } finally { body.fill(0) }
    }

    private data class Evidence(val session: ByteArray, val counter: Long, val wireHash: ByteArray,
                                val hash: ByteArray?, val replacement: ByteArray?)
    private fun evidence(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, job: ByteArray, now: Long) =
        db.query(SimpleSQLiteQuery("""SELECT session_id,counter,wire_hash,body_hash,replacement FROM device_chat_repairs
            WHERE account_ed=? AND peer_device_id=? AND local_device_id=? AND job_id=? AND direction='rx'
            AND (body_hash IS NOT NULL OR expires_at_ms>?)""", arrayOf(encoded(frame.senderAccount), frame.senderDeviceId,
            frame.recipientDeviceId, job, now))).use { c ->
            if (c.moveToFirst()) Evidence(c.getBlob(0), c.getLong(1), c.getBlob(2),
                if (c.isNull(3)) null else c.getBlob(3), if (c.isNull(4)) null else c.getBlob(4)) else null
        }
    private fun receipt(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, job: ByteArray): Boolean? =
        db.query(SimpleSQLiteQuery("""SELECT ack_wire FROM device_transport_receipts WHERE account_ed=?
            AND peer_device_id=? AND local_device_id=? AND job_id=?""", arrayOf(encoded(frame.senderAccount),
            frame.senderDeviceId, frame.recipientDeviceId, job))).use { if (it.moveToFirst())
            DeviceTransportFrame.parse(it.getBlob(0)).kind == DeviceTransportFrame.Kind.ACCOUNT_STORAGE_ACK else null }

    private fun markBody(db: SupportSQLiteDatabase, frame: DeviceTransportFrame, job: ByteArray,
                         hash: ByteArray, replacement: ByteArray?) {
        db.execSQL("""UPDATE device_chat_repairs SET body_hash=?,replacement=? WHERE account_ed=?
            AND peer_device_id=? AND local_device_id=? AND job_id=? AND direction='rx'""",
            arrayOf(hash, replacement, encoded(frame.senderAccount), frame.senderDeviceId, frame.recipientDeviceId, job))
    }

    private data class Retained(val type: String, val content: String, val path: String?, val duration: Int,
                                val ttl: Long, val sticker: String?)

    /** Only reconstruct immutable, still-visible content belonging to this contact. */
    fun retainedBody(db: SupportSQLiteDatabase, account: String, logical: String, created: Long,
                     primary: Boolean, decrypt: (String) -> String, readMedia: (String, String?) -> ByteArray,
                     now: Long = System.currentTimeMillis()): ByteArray? {
        val sql = if (primary) """SELECT m.messageType,m.encryptedContent,
            CASE WHEN m.messageType='VOICE' THEN m.voiceFilePath ELSE m.attachmentData END,
            m.voiceDuration,m.selfDestructTtl,m.attachmentData FROM messages m JOIN contacts c ON c.id=m.contactId
            WHERE m.messageId=? AND c.publicKeyBase64=? AND m.timestamp=? AND m.isSentByMe=1
            AND m.isEdited=0 AND m.replyToMessageId IS NULL AND m.selfDestructAt IS NULL
            AND c.isBlocked=0 AND c.friendshipStatus='CONFIRMED' AND m.status<>8""" else
            """SELECT m.type,m.encrypted_content,m.media_path,m.voice_duration,m.self_destruct_ttl,m.attachment_data
            FROM linked_chat_messages m JOIN linked_chat_contacts c ON c.account_ed=m.account_ed
            WHERE m.message_id=? AND m.account_ed=? AND m.timestamp_ms=? AND m.sent_by_me=1
            AND m.edited=0 AND m.reply_to_id IS NULL AND m.self_destruct_at IS NULL AND c.blocked=0 AND m.status<>8"""
        val row = db.query(SimpleSQLiteQuery(sql, arrayOf(logical, account, created))).use {
            if (it.moveToFirst()) Retained(it.getString(0), it.getString(1), it.getString(2), it.getInt(3),
                (it.getDouble(4) * 1000).toLong(), it.getString(5)) else null
        } ?: return null
        if (row.ttl != 0L && (row.ttl !in 1_000L..604_800_000L || created < now - row.ttl)) return null
        val type: Int
        val body: ByteArray
        when (row.type) {
            "TEXT" -> {
                if (row.content.isBlank()) return null
                val text = decrypt(row.content)
                if (text.isBlank() || text.toByteArray().size > 65_536) return null
                type = 0
                body = text.toByteArray()
            }
            "IMAGE" -> {
                type = 2
                body = readMedia(row.type, row.path)
            }
            "VOICE" -> {
                if (row.duration !in 1..600) return null
                type = 1
                val audio = readMedia(row.type, row.path)
                try { body = ByteBuffer.allocate(4 + audio.size).putInt(row.duration).put(audio).array() }
                finally { audio.fill(0) }
            }
            "STICKER" -> {
                type = 14
                body = row.sticker?.takeIf { it.isNotBlank() }?.toByteArray() ?: return null
            }
            else -> return null
        }
        return try {
            if (body.isEmpty() || body.size + HEADER + 14 > 5 * 1024 * 1024) null
            else ByteBuffer.allocate(14 + body.size).put(1.toByte()).putLong(created)
                .putInt(row.ttl.toInt()).put(type.toByte()).put(body).array()
        } finally { body.fill(0) }
    }
}
