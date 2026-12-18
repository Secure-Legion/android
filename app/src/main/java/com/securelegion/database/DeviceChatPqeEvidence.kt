package com.securelegion.database

import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.sync.DeviceTransportFrame
import java.util.Base64
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Read-only evidence for one direct chat on this installation.
 * Call off the UI thread inside one unlocked profile transaction. A linked
 * profile uses its own message table and has no account-session fallback.
 * Keep the existing account-chain verifier for ACCOUNT_ROUTE only.
 */
internal object DeviceChatPqeEvidence {
    enum class Result { ACCOUNT_ROUTE, UNAVAILABLE, WAITING, VERIFIED }

    // Raw C0 writes do not go through Room DAOs. Signal only after the commit.
    private val revision = MutableStateFlow(0L)
    val changes = revision.asStateFlow()
    fun changed() { revision.update { it + 1 } }

    fun read(
        db: SupportSQLiteDatabase,
        localAccount: ByteArray,
        localDeviceId: String?,
        peerAccount: ByteArray,
        contactId: Long?,
        linked: Boolean,
        nowMs: Long = System.currentTimeMillis()
    ): Result {
        if (!db.inTransaction() || localAccount.size != 32 || peerAccount.size != 32 ||
            localAccount.contentEquals(peerAccount) || nowMs <= 0L
        ) return Result.UNAVAILABLE
        val owner = Base64.getEncoder().encodeToString(localAccount)
        val peer = Base64.getEncoder().encodeToString(peerAccount)

        val accepted = if (linked) {
            exists(db, "SELECT 1 FROM linked_chat_contacts WHERE account_ed=? AND blocked=0", peer)
        } else {
            if (contactId == null) return Result.UNAVAILABLE
            exists(db, """SELECT 1 FROM contacts WHERE id=? AND publicKeyBase64=?
                AND isBlocked=0 AND friendshipStatus='CONFIRMED'""", contactId, peer)
        }
        if (!accepted) return Result.UNAVAILABLE

        // Follow DeviceRosterStore.expectsIndependentChat and the signed
        // roster. A stale account-chain badge cannot override the device route.
        if (!linked && !exists(db, """
            SELECT 1 FROM device_rosters WHERE accountEd=?
            UNION ALL SELECT 1 FROM device_chat_known_rosters WHERE account_ed=?
            UNION ALL SELECT 1 FROM device_roster_contact_bootstrap WHERE contact_account=? AND acked=1
            UNION ALL SELECT 1 FROM device_transport_sessions WHERE account_ed=?
            LIMIT 1""", peer, peer, peer, peer)) return Result.ACCOUNT_ROUTE

        // Account-only installations may not have enrolled a device yet. Never
        // create an identity to display a badge or use a sibling's session.
        if (localDeviceId == null || localDeviceId.length != 43) return Result.UNAVAILABLE

        // DeviceRosterStore materializes these rows after signature and pin
        // verification. Check both ends in the same snapshot as the receipts.
        if (!exists(db, """SELECT 1 FROM authorized_devices d JOIN device_rosters r
            ON r.accountEd=d.accountEd AND r.epoch=d.rosterEpoch
            WHERE d.accountEd=? AND d.deviceId=? AND d.isSelf=1 AND (d.capabilities & 1)=1
            AND d.issuedAtMs<=? AND d.expiresAtMs>? AND length(d.certificate)>0
            AND length(r.signedRoster)>0""", owner, localDeviceId, nowMs, nowMs)) return Result.UNAVAILABLE
        val devices = db.query(SimpleSQLiteQuery("""
            SELECT d.deviceId FROM authorized_devices d JOIN device_rosters r
            ON r.accountEd=d.accountEd AND r.epoch=d.rosterEpoch
            WHERE d.accountEd=? AND d.isSelf=0 AND (d.capabilities & 1)=1
            AND d.issuedAtMs<=? AND d.expiresAtMs>? AND length(d.certificate)>0
            AND length(r.signedRoster)>0 ORDER BY d.deviceId LIMIT 9
            """, arrayOf(peer, nowMs, nowMs))).use { cursor ->
            buildList { while (cursor.moveToNext()) add(cursor.getString(0)) }
        }
        if (devices.size !in 1..8 || devices.any { it.length != 43 || it == localDeviceId }) {
            return Result.UNAVAILABLE
        }
        for (device in devices) {
            // Only C0 v2 admits generation >= 2 on this base. Use the latest
            // admitted rx generation, even when an older one is still ready.
            val ids = db.query(SimpleSQLiteQuery("""
                SELECT r.job_id FROM device_transport_sessions s
                JOIN device_transport_epochs e USING(account_ed,peer_device_id,local_device_id,direction)
                JOIN device_transport_receipts r USING(account_ed,peer_device_id,local_device_id,session_id)
                WHERE s.account_ed=? AND s.peer_device_id=? AND s.local_device_id=?
                AND s.direction='rx' AND s.generation>=2 AND e.next_generation=s.generation+1
                AND s.generation>e.retired_through AND s.state='ready' AND s.counter>0
                AND length(s.chain_key)=32 AND s.prekey_x IS NULL AND s.prekey_kem IS NULL
                AND r.counter>=0 AND r.counter<s.counter AND length(r.wire_hash)=32 AND length(r.job_id)=32
                ORDER BY r.counter DESC LIMIT 128
                """, arrayOf(peer, device, localDeviceId))).use { cursor ->
                buildList {
                    while (cursor.moveToNext()) {
                        add(DeviceTransportFrame.logicalId(peerAccount, device, cursor.getBlob(0)))
                    }
                }
            }
            if (ids.isEmpty()) return Result.WAITING
            val slots = ids.joinToString(",") { "?" }
            // A successful storage ACK alone, control, or imported chat row
            // cannot satisfy both sides of this join.
            val found = if (linked) {
                exists(db, """SELECT 1 FROM linked_chat_messages WHERE account_ed=?
                    AND sent_by_me=0 AND message_id IN ($slots) LIMIT 1""", peer, *ids.toTypedArray())
            } else {
                exists(db, """SELECT 1 FROM messages WHERE contactId=?
                    AND isSentByMe=0 AND messageId IN ($slots) LIMIT 1""", contactId, *ids.toTypedArray())
            }
            if (!found) return Result.WAITING
        }
        return Result.VERIFIED
    }

    private fun exists(db: SupportSQLiteDatabase, sql: String, vararg args: Any?): Boolean =
        db.query(SimpleSQLiteQuery(sql, args)).use { it.moveToFirst() }
}
