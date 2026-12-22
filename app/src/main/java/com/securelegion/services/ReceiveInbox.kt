package com.securelegion.services

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicLongArray

internal object ReceiveStats {
    enum class Event { LISTENING, AUTH_LOCK, IDLE_LOCK, BUFFERED, REJECTED, OVERFLOW, EXPIRED,
        DUPLICATE, COMMITTED, RECEIPT_WRITTEN, ALERT_POSTED, ALERT_SUPPRESSED, WRITER_UNAVAILABLE }
    private val counters = AtomicLongArray(Event.entries.size)
    fun count(event: Event, n: Long = 1) { counters.addAndGet(event.ordinal, n) }
    fun snapshot() = Event.entries.joinToString(" ") { "${it.name}=${counters[it.ordinal]}" }
}

/** Profile SQLCipher database. Only original wire envelopes, never native stream
 * handles or plaintext. Removing a row here never acknowledges a delivery. */
internal class ReceiveInbox(private val db: SupportSQLiteDatabase, private val generation: String,
                            private val clock: () -> Long = System::currentTimeMillis) {
    enum class Lane(val items: Int, val bytes: Long, val lifetime: Long) {
        DIRECT(256, 32L shl 20, 86_400_000),
        GROUP(512, 48L shl 20, 86_400_000),
        CONTROL(64, 8L shl 20, 3_600_000)
    }
    data class Item(val id: String, val wire: ByteArray)
    private val wake = java.util.concurrent.ConcurrentHashMap<Lane, Long>()
    private val last = java.util.concurrent.ConcurrentHashMap<Lane, String>()

    companion object {
        fun digest(vararg parts: ByteArray): String {
            val hash = MessageDigest.getInstance("SHA-256")
            parts.forEach { hash.update(it) }
            return Base64.getEncoder().encodeToString(hash.digest())
        }
    }

    init {
        db.execSQL("""CREATE TABLE IF NOT EXISTS receive_inbox_v1(
            generation TEXT NOT NULL, lane TEXT NOT NULL, sender TEXT NOT NULL,
            fingerprint TEXT NOT NULL PRIMARY KEY, wire BLOB NOT NULL,
            expiry INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            due INTEGER NOT NULL DEFAULT 0)""")
        db.execSQL("DELETE FROM receive_inbox_v1 WHERE generation<>?", arrayOf(generation))
        prune(clock())
    }

    fun invalidate() {
        db.execSQL("DELETE FROM receive_inbox_v1 WHERE generation=?", arrayOf(generation))
    }

    fun prune(now: Long) {
        val removed = db.compileStatement("DELETE FROM receive_inbox_v1 WHERE expiry<=? OR (attempts>=8 AND due<=?)").use {
            it.bindLong(1, now)
            it.bindLong(2, now)
            it.executeUpdateDelete()
        }
        ReceiveStats.count(ReceiveStats.Event.EXPIRED, removed.toLong())
    }

    fun offer(lane: Lane, sender: ByteArray, wire: ByteArray): String? {
        if (wire.isEmpty() || wire.size > lane.bytes / 2) {
            ReceiveStats.count(ReceiveStats.Event.OVERFLOW)
            return null
        }
        val now = clock()
        val id = digest(generation.toByteArray(), lane.name.toByteArray(), wire)
        val peer = digest(sender)
        db.beginTransaction()
        try {
            prune(now)
            if (db.query(SimpleSQLiteQuery("SELECT 1 FROM receive_inbox_v1 WHERE fingerprint=?",
                    arrayOf(id))).use { it.moveToFirst() }) {
                ReceiveStats.count(ReceiveStats.Event.DUPLICATE)
                db.setTransactionSuccessful()
                return null
            }
            // Reserve capacity for other senders.
            val full = db.query(SimpleSQLiteQuery("""SELECT count(*),sum(length(wire)),
                sum(sender=?),sum(CASE WHEN sender=? THEN length(wire) ELSE 0 END)
                FROM receive_inbox_v1 WHERE lane=?""", arrayOf(peer, peer, lane.name))).use {
                it.moveToFirst()
                it.getInt(0) >= lane.items || it.getLong(1) + wire.size > lane.bytes ||
                    it.getInt(2) >= lane.items / 2 || it.getLong(3) + wire.size > lane.bytes / 2
            }
            if (full) {
                ReceiveStats.count(ReceiveStats.Event.OVERFLOW)
                db.setTransactionSuccessful()
                return null
            }
            db.execSQL("""INSERT INTO receive_inbox_v1
                (generation,lane,sender,fingerprint,wire,expiry) VALUES (?,?,?,?,?,?)""",
                arrayOf(generation, lane.name, peer, id, wire, now + lane.lifetime))
            db.setTransactionSuccessful()
            wake.remove(lane)
            ReceiveStats.count(ReceiveStats.Event.BUFFERED)
            return id
        } finally { db.endTransaction() }
    }

    // One consumer per lane. A crash or failed commit leaves the envelope due for retry.
    fun next(lane: Lane): Item? {
        val now = clock()
        if ((wake[lane] ?: 0) > now) return null
        val prior = last[lane].orEmpty()
        val query = SimpleSQLiteQuery("""SELECT fingerprint,sender,attempts,length(wire) FROM receive_inbox_v1
            WHERE generation=? AND lane=? AND expiry>? AND attempts<8 AND due<=?
            ORDER BY (sender<=?),sender,rowid LIMIT 1""", arrayOf(generation, lane.name, now, now, prior))
        val (id, retry, size) = db.query(query).use { row ->
            if (!row.moveToFirst()) {
                // One producer/consumer per lane. New admissions clear this idle deadline.
                wake[lane] = now + 1000
                return null
            }
            last[lane] = row.getString(1)
            Triple(row.getString(0), now + (1000L shl row.getInt(2)), row.getInt(3))
        }
        db.execSQL("UPDATE receive_inbox_v1 SET attempts=attempts+1,due=? WHERE fingerprint=?",
            arrayOf(retry, id))
        // Keep large voice and image frames below Android's CursorWindow limit.
        require(size in 1..(lane.bytes / 2).toInt())
        val wire = ByteArray(size)
        var offset = 0
        while (offset < size) {
            val part = db.query(SimpleSQLiteQuery("SELECT substr(wire,?,524288) FROM receive_inbox_v1 " +
                "WHERE fingerprint=? AND generation=?", arrayOf(offset + 1, id, generation))).use { row ->
                if (!row.moveToFirst()) return null
                row.getBlob(0)
            }
            require(part.isNotEmpty())
            part.copyInto(wire, offset)
            offset += part.size
        }
        return Item(id, wire)
    }

    fun done(item: Item) {
        db.execSQL("DELETE FROM receive_inbox_v1 WHERE fingerprint=? AND generation=?",
            arrayOf(item.id, generation))
    }
}
