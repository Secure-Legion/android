package com.securelegion.database

import androidx.sqlite.db.SimpleSQLiteQuery
import org.json.JSONObject

/** Local aliases are display-only. Neither contacts nor group peer rows are sent to another member. */
internal object GroupMemberLabels {
    data class Label(val name: String, val photo: String? = null)

    suspend fun resolve(database: SecureLegionDatabase, group: String, account: ByteArray,
                        summary: JSONObject, fallback: String): Map<String, Label> {
        val shared = runCatching { GroupNameExchange.names(database, group, account, summary) }
            .getOrDefault(emptyMap())
        val rows = summary.getJSONArray("members")
        val keys = (0 until rows.length()).map { signingKey(rows.getJSONObject(it).getString("pubkey_hex")) }
        val linked = linkedNames(database, keys)
        val labels = mutableMapOf<String, Label>()
        for (index in keys.indices) {
            val row = rows.getJSONObject(index)
            val device = row.getString("device_id")
            val hex = row.getString("pubkey_hex")
            val key = keys[index]
            if (GroupNameExchange.blocked(database.openHelper.readableDatabase, key)) {
                labels[device] = Label(fallback)
                continue
            }
            val contact = database.contactDao().getContactByPublicKey(key)
                ?: database.contactDao().getContactByPublicKey(key.trimEnd('='))
            if (contact?.isBlocked == true) continue
            val name = GroupReceiptRules.displayName(device, hex, fallback,
                contact?.nickname, contact?.displayName, linked[key], shared[hex])
            val photo = database.groupPeerDao().getByGroupAndPubkey(group, hex)?.profilePictureBase64
                ?: contact?.profilePictureBase64
            labels[device] = Label(name, photo)
        }
        return labels
    }

    /** Resolve only the same signing identity. A linked device may have its
     * authenticated contact copy without a normal contacts row. */
    fun linkedNames(db: SecureLegionDatabase, keys: List<String>): Map<String, String> {
        if (keys.isEmpty()) return emptyMap()
        val sql = db.openHelper.readableDatabase
        if (!sql.query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='linked_chat_contacts'")
                .use { it.moveToFirst() }) return emptyMap()
        val result = mutableMapOf<String, String>()
        for (batch in keys.distinct().chunked(100)) {
            val markers = batch.joinToString(",") { "?" }
            sql.query(SimpleSQLiteQuery(
                "SELECT account_ed,display_name FROM linked_chat_contacts WHERE blocked=0 " +
                "AND account_ed IN ($markers)", batch.toTypedArray())).use { cursor ->
                while (cursor.moveToNext()) result[cursor.getString(0)] = cursor.getString(1)
            }
        }
        return result
    }

    fun signingKey(hex: String): String {
        require(hex.matches(Regex("[0-9a-fA-F]{64}")))
        return android.util.Base64.encodeToString(
            hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(), android.util.Base64.NO_WRAP)
    }
}
