package com.securelegion.database

import android.util.Base64
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.sync.DeviceGroupFrame
import com.securelegion.sync.GroupNameCodec
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import org.json.JSONObject
import java.security.SecureRandom

/** Signed name requests are independent of the message outbox and ACK cache. */
internal class GroupNameExchange(private val clock: () -> Long = System::currentTimeMillis) {
    data class Packet(val onion: String, val wire: ByteArray, val membership: String,
                      val recipientRosterHash: ByteArray)
    private data class Member(val hex: String, val join: String)
    private data class Challenge(val nonce: ByteArray, val device: String, val until: Long,
                                 val localRoster: ByteArray, val peerRoster: ByteArray)
    private data class Target(val entry: JSONObject, val rosterHash: ByteArray) {
        val certificate: JSONObject get() = entry.getJSONObject("certificate")
        val device: String get() = certificate.getString("device_id")
        val onion: String get() = certificate.getString("onion") + ".onion"
    }

    private val rng = SecureRandom()
    private val pending = mutableMapOf<String, Challenge>()
    private var nextScan = 0L

    companion object {
        private const val FRESH = 300_000L
        private const val REFRESH = 900_000L
        private const val LIFETIME = 86_400_000L
        private const val RETRY = 120_000L
        @Volatile var viewing: String? = null
        private val updates = MutableSharedFlow<String>(extraBufferCapacity = 16,
            onBufferOverflow = BufferOverflow.DROP_OLDEST)
        val changes = updates.asSharedFlow()

        private fun hex(a: ByteArray) = a.joinToString("") { "%02x".format(it) }
        private fun bytes(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        private fun b64(a: ByteArray) = Base64.encodeToString(a, Base64.NO_WRAP)
        private fun dec(s: String) = Base64.decode(s, Base64.DEFAULT)
        private fun prepare(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE IF NOT EXISTS group_member_profiles (" +
                "group_id TEXT NOT NULL, local_ed TEXT NOT NULL, member_ed TEXT NOT NULL, " +
                "local_join TEXT NOT NULL, member_join TEXT NOT NULL, name TEXT NOT NULL, " +
                "roster_hash BLOB NOT NULL, local_roster_hash BLOB NOT NULL, " +
                "received_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, " +
                "PRIMARY KEY(group_id,local_ed,member_ed), " +
                "FOREIGN KEY(group_id) REFERENCES groups(groupId) ON DELETE CASCADE)")
            // Short-lived rate and replay markers survive a restart. No request bodies or labels here.
            db.execSQL("CREATE TABLE IF NOT EXISTS group_name_limits (" +
                "token TEXT PRIMARY KEY NOT NULL, expires_ms INTEGER NOT NULL)")

        }

        private fun members(summary: JSONObject): Map<String, Member> {
            if (summary.getBoolean("deleted") || summary.getBoolean("pending_invite") ||
                summary.optBoolean("needs_rekey", true) || summary.getString("our_role") == "Removed") return emptyMap()
            val array = summary.getJSONArray("members")
            require(array.length() <= 256)
            val result = linkedMapOf<String, Member>()
            for (i in 0 until array.length()) {
                val row = array.getJSONObject(i)
                if (!row.getBoolean("accepted") || row.getBoolean("removed") || row.getBoolean("banned")) continue
                val key = row.getString("pubkey_hex")
                val join = row.getString("invited_by_op_id")
                require(key.matches(Regex("[0-9a-f]{64}")) && join.isNotEmpty())
                result[key] = Member(key, join)
            }
            return result
        }

        fun blocked(db: SupportSQLiteDatabase, id: String): Boolean {
            if (db.query(SimpleSQLiteQuery("SELECT 1 FROM contacts WHERE publicKeyBase64 IN (?,?) AND isBlocked=1",
                    arrayOf(id, id.trimEnd('=')))).use { it.moveToFirst() }) return true
            return db.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='linked_chat_contacts'")
                .use { it.moveToFirst() } && db.query(SimpleSQLiteQuery(
                "SELECT 1 FROM linked_chat_contacts WHERE account_ed IN (?,?) AND blocked=1",
                arrayOf(id, id.trimEnd('='))))
                .use { it.moveToFirst() }
        }

        private fun roster(database: SecureLegionDatabase, account: ByteArray): ByteArray? =
            DeviceRosterStore(database).fetchSignedRoster(account)
                ?: database.openHelper.readableDatabase.query(SimpleSQLiteQuery(
                    "SELECT roster FROM delegated_group_trusted_rosters WHERE account_ed=?",
                    arrayOf(b64(account)))).use { if (it.moveToFirst()) it.getBlob(0) else null }

        fun names(database: SecureLegionDatabase, group: String, account: ByteArray,
                  summary: JSONObject, ageMs: Long = LIFETIME,
                  now: Long = System.currentTimeMillis()): Map<String, String> {
            val db = database.openHelper.writableDatabase
            val active = members(summary)
            val me = active[hex(account)] ?: return emptyMap()
            val local = DeviceRosterStore(database).fetchSignedRoster(account) ?: return emptyMap()
            prepare(db)
            val result = mutableMapOf<String, String>()
            db.query(SimpleSQLiteQuery("SELECT member_ed,member_join,name,roster_hash FROM group_member_profiles " +
                "WHERE group_id=? AND local_ed=? AND local_join=? AND local_roster_hash=? " +
                "AND received_ms>? AND received_ms<=? AND expires_ms>? LIMIT 256",
                arrayOf<Any>(group, me.hex, me.join, DeviceGroupFrame.hash(local), now - ageMs, now, now))).use { c ->
                while (c.moveToNext()) {
                    val peer = active[c.getString(0)] ?: continue
                    val key = bytes(peer.hex)
                    if (peer.join != c.getString(1) || blocked(db, b64(key))) continue
                    val current = roster(database,key) ?: continue
                    if (DeviceGroupFrame.hash(current).contentEquals(c.getBlob(3))) result[peer.hex] = c.getString(2)
                }
            }
            return result
        }
    }

    private fun token(value: String) = hex(DeviceGroupFrame.hash(value.toByteArray()))
    private fun limited(db: SupportSQLiteDatabase, key: String, now: Long) =
        db.query(SimpleSQLiteQuery("SELECT 1 FROM group_name_limits WHERE token=? AND expires_ms>?",
            arrayOf(key, now))).use { it.moveToFirst() }

    private fun remember(db: SupportSQLiteDatabase, key: String, expires: Long) {
        db.execSQL("INSERT OR REPLACE INTO group_name_limits(token,expires_ms) VALUES(?,?)", arrayOf(key, expires))
    }

    private fun random() = ByteArray(32).also(rng::nextBytes)
    private fun slot(group: String, a: Member, b: Member) =
        listOf(group,a.hex,a.join,b.hex,b.join).joinToString("/")

    private fun targets(database: SecureLegionDatabase, other: ByteArray, now: Long): List<Target> {
        val encoded = roster(database, other) ?: return emptyList()
        val signed = DelegatedGroupRosterTrust(database).verify(encoded, other, null, now)
        val entries = signed.getJSONArray("entries")
        val digest = DeviceGroupFrame.hash(encoded)
        return (0 until entries.length()).map { Target(entries.getJSONObject(it), digest) }.filter {
            val cert = it.certificate
            cert.getInt("capabilities") and 4 != 0 &&
                now in cert.getLong("issued_at_ms") until cert.getLong("expires_at_ms")
        }.sortedByDescending { it.device == signed.getString("primary_device_id") }
    }

    private fun packet(group: String, account: ByteArray, identity: LocalDeviceIdentity, local: ByteArray,
                       other: ByteArray, target: Target, kind: DeviceGroupFrame.Kind, body: ByteArray,
                       membership: String, now: Long): Packet {
        val wire = DeviceGroupFrame.sealChunk(kind, account, other, target.device,
            dec(target.certificate.getString("device_x")), dec(target.entry.getString("ml_kem_public")),
            identity, local, bytes(group), random(), DeviceGroupFrame.hash(body), body.size, 0, body, now).wire
        return Packet(target.onion, wire, membership, target.rosterHash)
    }

    fun plan(database: SecureLegionDatabase, account: ByteArray, identity: LocalDeviceIdentity,
             now: Long = clock()): List<Packet> {
        val group = viewing ?: return emptyList()
        if (now < nextScan) return emptyList()
        nextScan = now + 15_000L
        pending.entries.removeAll { it.value.until <= now }
        val states = DelegatedGroupStateStore(database)
        val rosters = DeviceRosterStore(database)
        if (!states.isAdopted(group) || !rosters.isLocalAuthorized(account, identity.deviceId, 4, now))
            return emptyList()
        val local = rosters.fetchSignedRoster(account) ?: return emptyList()
        val summary = states.read(group, account, now)
        val active = members(summary)
        val me = active[hex(account)] ?: return emptyList()
        val known = names(database, group, account, summary, REFRESH, now)
        val db = database.openHelper.writableDatabase
        db.execSQL("DELETE FROM group_name_limits WHERE expires_ms<=?", arrayOf(now))
        db.compileStatement("DELETE FROM group_member_profiles WHERE group_id=? AND expires_ms<=?").use {
            it.bindString(1, group)
            it.bindLong(2, now)
            if (it.executeUpdateDelete() > 0) updates.tryEmit(group)
        }
        val work = mutableListOf<Packet>()
        for (peer in active.values) {
            if (work.size >= 4 || pending.size >= 256) break
            val id = slot(group, me, peer)
            if (peer == me || peer.hex in known || id in pending) continue
            val key = bytes(peer.hex)
            if (blocked(db, b64(key))) continue
            val budget = listOf(0, 1).map { token("request/$group/" + me.hex + "/" + peer.hex + "/$it") }
            val attempt = budget.indexOfFirst { !limited(db, it, now) }
            if (attempt < 0 || limited(db, token("wait/$id"), now)) continue
            val options = runCatching { targets(database, key, now) }.getOrNull().orEmpty()
            if (options.isEmpty()) continue
            // Refresh a known name at the primary. Rotate only for an unanswered request.
            val retry = limited(db, token("retry/$id"), now)
            val target = options[if (retry && options.size > 1) 1 else 0]
            val nonce = random()
            val payload = GroupNameCodec.query(nonce, me.join, peer.join)
            val frame = runCatching { packet(group, account, identity, local, key, target,
                DeviceGroupFrame.Kind.NAME_REQUEST, payload, id, now) }.getOrNull() ?: continue
            pending[id] = Challenge(nonce, target.device, now + RETRY, DeviceGroupFrame.hash(local), target.rosterHash)
            remember(db, budget[attempt], now + 3_600_000L)
            remember(db, token("wait/$id"), now + RETRY)
            remember(db, token("retry/$id"), if (retry) now else now + 3_600_000L)
            work.add(frame)
        }
        return work
    }

    fun handle(database: SecureLegionDatabase, account: ByteArray, identity: LocalDeviceIdentity,
               f: DeviceGroupFrame, username: () -> String?): Packet? {
        val now = clock()
        require(f.kind.isName && f.createdAtMs in (now - FRESH)..(now + FRESH) &&
            f.recipientDeviceId == identity.deviceId && account.contentEquals(f.recipientAccount) &&
            !account.contentEquals(f.senderAccount))
        val db = database.openHelper.writableDatabase
        val group = hex(f.groupId)
        val states = DelegatedGroupStateStore(database)
        require(states.isAdopted(group))
        var completed: String? = null
        db.beginTransaction()
        try {
            require(!blocked(db, b64(f.senderAccount)))
            val senderRoster = requireNotNull(roster(database, f.senderAccount))
            val local = requireNotNull(DeviceRosterStore(database).fetchSignedRoster(account))
            val trust = DelegatedGroupRosterTrust(database)
            val endpoint = trust.authorizeInTransaction(db, f, account, identity.deviceId, now)
            val active = members(states.read(group, account, now))
            val me = requireNotNull(active[hex(account)])
            val other = requireNotNull(active[hex(f.senderAccount)])
            val key = slot(group, me, other)
            val target = targets(database, f.senderAccount, now).single { it.device == f.senderDeviceId }
            require(target.onion == endpoint.onion && target.rosterHash.contentEquals(DeviceGroupFrame.hash(f.senderRoster)))
            val body = f.openChunk(identity)
            try {
                require(body.size == f.bundleLength && DeviceGroupFrame.hash(body).contentEquals(f.bundleHash))
                prepare(db)
                if (f.kind == DeviceGroupFrame.Kind.NAME_REQUEST) {
                    val nonce = body.copyOfRange(6, 38)
                    require(GroupNameCodec.query(nonce, other.join, me.join).contentEquals(body))
                    require(trust.verify(local, account, null, now).getString("primary_device_id") == identity.deviceId)
                    val rate = "r:" + token("reply/$key/" + f.senderDeviceId)
                    val replay = token("nonce/$key/" + hex(nonce))
                    if (limited(db, rate, now) || limited(db, replay, now)) return null
                    db.execSQL("DELETE FROM group_name_limits WHERE expires_ms<=?", arrayOf(now))
                    if (db.query("SELECT count(*) FROM group_name_limits WHERE token LIKE 'r:%'")
                            .use { it.moveToFirst(); it.getInt(0) >= 24 }) return null
                    val name = username() ?: return null
                    val payload = GroupNameCodec.reply(nonce, random(), name)
                    val outbound = try {
                        packet(group, account, identity, local, f.senderAccount, target,
                            DeviceGroupFrame.Kind.NAME_REPLY, payload, key, now)
                    } finally { payload.fill(0) }
                    remember(db, rate, now + 60_000L)
                    remember(db, replay, f.createdAtMs + FRESH + 1L)
                    db.setTransactionSuccessful()
                    return outbound
                }
                val ticket = requireNotNull(pending[key])
                require(ticket.until > now && ticket.device == f.senderDeviceId &&
                    ticket.localRoster.contentEquals(DeviceGroupFrame.hash(local)) &&
                    ticket.peerRoster.contentEquals(DeviceGroupFrame.hash(senderRoster)) &&
                    ticket.peerRoster.contentEquals(target.rosterHash))
                val name = GroupNameCodec.read(body, ticket.nonce)
                val own = targets(database, account, now).single { it.device == identity.deviceId }
                val expires = minOf(now + LIFETIME, own.certificate.getLong("expires_at_ms"),
                    target.certificate.getLong("expires_at_ms"))
                db.execSQL("INSERT OR REPLACE INTO group_member_profiles " +
                    "(group_id,local_ed,member_ed,local_join,member_join,name,roster_hash,local_roster_hash," +
                    "received_ms,expires_ms) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    arrayOf<Any>(group, me.hex, other.hex, me.join, other.join, name,
                        ticket.peerRoster, ticket.localRoster, now, expires))
                db.execSQL("DELETE FROM group_name_limits WHERE token=?", arrayOf(token("retry/$key")))
                db.setTransactionSuccessful()
                completed = key
            } finally { body.fill(0) }
        } finally { db.endTransaction() }
        pending.remove(checkNotNull(completed))
        updates.tryEmit(group)
        return null
    }

    /** Called by a bounded worker immediately before writing, after possible roster or membership changes. */
    fun stillAuthorized(database: SecureLegionDatabase, account: ByteArray, identity: LocalDeviceIdentity,
                        packet: Packet): Boolean {
        val f = DeviceGroupFrame.parse(packet.wire)
        val now = clock()
        val group = hex(f.groupId)
        val rosters = DeviceRosterStore(database)
        val request = f.kind == DeviceGroupFrame.Kind.NAME_REQUEST
        if (!f.kind.isName || (request && viewing != group) ||
            now >= f.createdAtMs + (if (request) RETRY else FRESH) ||
            f.senderDeviceId != identity.deviceId || !account.contentEquals(f.senderAccount) ||
            !rosters.isLocalAuthorized(account, identity.deviceId, 4, now) ||
            !f.senderRoster.contentEquals(rosters.fetchSignedRoster(account)) ||
            blocked(database.openHelper.readableDatabase, b64(f.recipientAccount))) return false
        val active = members(DelegatedGroupStateStore(database).read(group, account, now))
        val me = active[hex(account)] ?: return false
        val peer = active[hex(f.recipientAccount)] ?: return false
        return packet.membership == slot(group, me, peer) &&
            targets(database, f.recipientAccount, now).any {
                it.device == f.recipientDeviceId && it.onion == packet.onion &&
                    it.rosterHash.contentEquals(packet.recipientRosterHash)
            }
    }
}
