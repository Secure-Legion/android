package com.securelegion.database

import android.content.Context
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.services.MessageService
import java.util.Base64
import org.json.JSONObject

/** Authenticated own-device PUSH. Only the account primary may emit the legacy contact wire. */
internal object DeviceLegacyTextRelay {
    const val TOPIC = "legacy_dm_text_relay_v1"
    const val MAX_AGE = 7 * 86_400_000L

    data class Intent(
        val local: String,
        val source: String,
        val owner: String,
        val target: String,
        val id: String,
        val nonce: Long,
        val created: Long,
    )

    private fun key(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    fun create(db: SupportSQLiteDatabase) {
        db.execSQL(
            """CREATE TABLE IF NOT EXISTS device_legacy_text_relay (
            account_ed TEXT NOT NULL,peer_device_id TEXT NOT NULL,local_device_id TEXT NOT NULL,
            message_id TEXT NOT NULL,target TEXT NOT NULL,nonce INTEGER NOT NULL,created_at_ms INTEGER NOT NULL,
            direction TEXT NOT NULL,next_try_at_ms INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(account_ed,peer_device_id,local_device_id,message_id))"""
        )
    }

    private fun primary(db: SupportSQLiteDatabase, account: String): String? =
        db.query(
                SimpleSQLiteQuery(
                    "SELECT primaryDeviceId FROM device_rosters WHERE accountEd=? AND length(signedRoster)>0",
                    arrayOf(account),
                )
            )
            .use { if (it.moveToFirst()) it.getString(0) else null }

    fun prune(db: SupportSQLiteDatabase, now: Long) {
        // Primary profiles do not have a linked_chat_messages table.
        val linked =
            db.query(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='linked_chat_messages'"
                )
                .use { it.moveToFirst() }
        if (linked)
            db.execSQL(
                """UPDATE linked_chat_messages SET status=8 WHERE status IN (0,1)
            AND message_id IN (SELECT message_id FROM device_legacy_text_relay WHERE direction='out'
            AND created_at_ms<?)""",
                arrayOf(now - MAX_AGE),
            )
        db.execSQL(
            "DELETE FROM device_legacy_text_relay WHERE created_at_ms<?",
            arrayOf(now - MAX_AGE),
        )
    }

    private fun hasRoster(db: SupportSQLiteDatabase, target: String) =
        db.query(
                SimpleSQLiteQuery("SELECT 1 FROM device_rosters WHERE accountEd=?", arrayOf(target))
            )
            .use { it.moveToFirst() }

    fun queue(
        db: SupportSQLiteDatabase,
        roster: DeviceRosterStore,
        owner: ByteArray,
        local: String,
        recipient: ByteArray,
        text: String,
        encrypt: (String) -> String,
        now: Long,
    ): String {
        val account = key(owner)
        val target = key(recipient)
        val nonce = MessageService.generateMessageNonce()
        val id = MessageService.generateDeterministicMessageId(text, account, target, nonce)
        db.beginTransaction()
        try {
            val primary = primary(db, account) ?: error("Primary device unavailable")
            require(
                primary != local &&
                    !hasRoster(db, target) &&
                    roster.isLocalAuthorized(owner, local, 3, now) &&
                    roster.isAuthorized(owner, primary, 3, now)
            )
            require(
                db.query(
                        SimpleSQLiteQuery(
                            "SELECT 1 FROM linked_chat_contacts WHERE account_ed=? AND blocked=0",
                            arrayOf(target),
                        )
                    )
                    .use { it.moveToFirst() }
            )
            val count =
                db.query("SELECT COUNT(*) FROM device_legacy_text_relay WHERE direction='out'")
                    .use {
                        it.moveToFirst()
                        it.getInt(0)
                    }
            require(count < 256) { "Legacy relay queue full" }
            db.execSQL(
                """INSERT INTO linked_chat_messages(message_id,account_ed,encrypted_content,type,sent_by_me,
                timestamp_ms,status,read,edited,imported) VALUES (?,?,?,'TEXT',1,?,0,0,0,0)""",
                arrayOf(id, target, encrypt(text), now),
            )
            db.execSQL(
                """INSERT INTO device_legacy_text_relay(account_ed,peer_device_id,local_device_id,
                message_id,target,nonce,created_at_ms,direction) VALUES (?,?,?,?,?,?,?,'out')""",
                arrayOf(account, primary, local, id, target, nonce, now),
            )
            db.setTransactionSuccessful()
            return id
        } finally {
            db.endTransaction()
        }
    }

    fun due(
        db: SupportSQLiteDatabase,
        owner: ByteArray,
        local: String,
        peer: String,
        decrypt: (String) -> String,
        now: Long,
    ): List<JSONObject> {
        if (primary(db, key(owner)) != peer) return emptyList()
        return db.query(
                SimpleSQLiteQuery(
                    """SELECT r.message_id,r.target,r.nonce,r.created_at_ms,m.encrypted_content
            FROM device_legacy_text_relay r JOIN linked_chat_messages m ON m.message_id=r.message_id AND m.account_ed=r.target
            JOIN linked_chat_contacts c ON c.account_ed=r.target AND c.blocked=0
            WHERE r.account_ed=? AND r.local_device_id=? AND r.peer_device_id=? AND r.direction='out'
            AND r.next_try_at_ms<=? AND r.created_at_ms>? AND m.edited=0 AND m.sent_by_me=1 AND m.status IN (0,1)
            ORDER BY r.next_try_at_ms,r.created_at_ms LIMIT 4""",
                    arrayOf(key(owner), local, peer, now, now - MAX_AGE),
                )
            )
            .use { c ->
                buildList {
                    while (c.moveToNext()) {
                        val text = decrypt(c.getString(4))
                        if (
                            MessageService.generateDeterministicMessageId(
                                text,
                                key(owner),
                                c.getString(1),
                                c.getLong(2),
                            ) == c.getString(0)
                        )
                            add(
                                JSONObject()
                                    .put("topic", TOPIC)
                                    .put("op", "send")
                                    .put("message_id", c.getString(0))
                                    .put("target", c.getString(1))
                                    .put("nonce", c.getLong(2).toString())
                                    .put("created_ms", c.getLong(3))
                                    .put("text", text)
                            )
                    }
                }
            }
    }

    fun attempted(
        db: SupportSQLiteDatabase,
        owner: ByteArray,
        local: String,
        peer: String,
        id: String,
        now: Long,
    ) {
        db.execSQL(
            """UPDATE device_legacy_text_relay SET next_try_at_ms=? WHERE account_ed=?
            AND local_device_id=? AND peer_device_id=? AND message_id=? AND direction='out'""",
            arrayOf(now + 15_000, key(owner), local, peer, id),
        )
    }

    /**
     * Called inside the very same Room transaction that inserts the legacy wire and ratchet
     * advance.
     */
    fun recordPrimary(
        db: SupportSQLiteDatabase,
        relay: Intent,
        roster: DeviceRosterStore,
        now: Long,
    ) {
        val owner = Base64.getDecoder().decode(relay.owner)
        require(
            primary(db, relay.owner) == relay.local &&
                !hasRoster(db, relay.target) &&
                roster.isLocalAuthorized(owner, relay.local, 3, now) &&
                roster.isAuthorized(owner, relay.source, 3, now)
        )
        db.execSQL(
            """INSERT INTO device_legacy_text_relay(account_ed,peer_device_id,local_device_id,
            message_id,target,nonce,created_at_ms,direction) VALUES (?,?,?,?,?,?,?,'in')""",
            arrayOf(
                relay.owner,
                relay.source,
                relay.local,
                relay.id,
                relay.target,
                relay.nonce,
                relay.created,
            ),
        )
    }

    suspend fun receive(
        context: Context,
        database: SecureLegionDatabase,
        roster: DeviceRosterStore,
        owner: ByteArray,
        local: String,
        peer: String,
        p: JSONObject,
        now: Long,
    ): JSONObject? {
        val db = database.openHelper.writableDatabase
        val account = key(owner)
        val id = p.getString("message_id")
        require(
            id.matches(Regex("[A-Za-z0-9+/]{32}")) &&
                peer != local &&
                roster.isLocalAuthorized(owner, local, 3, now) &&
                roster.isAuthorized(owner, peer, 3, now)
        )
        if (p.getString("op") == "state") {
            require(primary(db, account) == peer)
            val status = p.getInt("status")
            require(status in listOf(1, 2, 3, 8))
            db.beginTransaction()
            try {
                db.execSQL(
                    """UPDATE linked_chat_messages SET status=CASE WHEN status IN (2,3) AND ?=8 THEN status ELSE MAX(status,?) END
                    WHERE message_id=? AND sent_by_me=1 AND EXISTS (SELECT 1 FROM device_legacy_text_relay r
                    WHERE r.account_ed=? AND r.local_device_id=? AND r.peer_device_id=? AND r.message_id=?
                    AND r.target=linked_chat_messages.account_ed AND r.direction='out')""",
                    arrayOf(status, status, id, account, local, peer, id),
                )
                if (status != 1)
                    db.execSQL(
                        """DELETE FROM device_legacy_text_relay WHERE account_ed=? AND local_device_id=?
                    AND peer_device_id=? AND message_id=? AND direction='out'""",
                        arrayOf(account, local, peer, id),
                    )
                db.setTransactionSuccessful()
            } finally {
                db.endTransaction()
            }
            return null
        }
        require(p.getString("op") == "send" && primary(db, account) == local)
        val target = p.getString("target")
        require(
            key(Base64.getDecoder().decode(target).also { require(it.size == 32) }) == target &&
                target != account
        )
        val created = p.getLong("created_ms")
        val nonce = p.getString("nonce").toLong()
        val text = p.getString("text")
        require(
            created in (now - MAX_AGE)..(now + 300_000) &&
                text.isNotBlank() &&
                text.toByteArray().size <= 65_536 &&
                MessageService.generateDeterministicMessageId(text, account, target, nonce) == id
        )
        val prior =
            db.query(
                    SimpleSQLiteQuery(
                        """SELECT m.status,m.messageDelivered,m.id FROM device_legacy_text_relay r
            LEFT JOIN messages m ON m.messageId=r.message_id AND m.isSentByMe=1 WHERE r.account_ed=? AND r.peer_device_id=?
            AND r.local_device_id=? AND r.message_id=? AND r.target=? AND r.nonce=? AND r.created_at_ms=? AND r.direction='in'""",
                        arrayOf(account, peer, local, id, target, nonce, created),
                    )
                )
                .use {
                    if (!it.moveToFirst()) null
                    else if (it.isNull(2) || it.getInt(0) == 8) 8
                    else if (it.getInt(0) == 3) 3
                    else if (it.getInt(1) != 0 || it.getInt(0) == 2) 2 else 1
                }
        val status =
            prior
                ?: run {
                    val contact =
                        db.query(
                                SimpleSQLiteQuery(
                                    "SELECT id FROM contacts WHERE publicKeyBase64=? AND isBlocked=0 AND friendshipStatus='CONFIRMED'",
                                    arrayOf(target),
                                )
                            )
                            .use { if (it.moveToFirst()) it.getLong(0) else null }
                            ?: error("Relay contact unavailable")
                    require(!hasRoster(db, target))
                    MessageService(context)
                        .sendRelayedText(
                            contact,
                            text,
                            Intent(local, peer, account, target, id, nonce, created),
                        )
                        .getOrThrow()
                    1
                }
        return JSONObject()
            .put("topic", TOPIC)
            .put("op", "state")
            .put("message_id", id)
            .put("status", status)
    }
}
