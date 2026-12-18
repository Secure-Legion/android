package com.securelegion.services

/** Only the signed bincode SyncFrame body belongs here, without the transport header or signature. */
internal object LegacyGroupAccess {
    fun groupId(type: Int, body: ByteArray): String? {
        // bincode v1 fixed-width enum tag, GroupID([u8;32]), then session_id.
        if (type !in 0x31..0x34 || body.size < 44 ||
            body[0].toInt() != type - 0x31 || body[1].toInt() != 0 ||
            body[2].toInt() != 0 || body[3].toInt() != 0) return null
        return body.copyOfRange(4, 36).joinToString("") { "%02x".format(it) }
    }

    private val pending = mutableMapOf<String, Int>()
    @Synchronized fun begin(group: String) { pending[group] = (pending[group] ?: 0) + 1 }
    @Synchronized fun finish(group: String) {
        val count = pending[group] ?: return
        if (count == 1) pending.remove(group) else pending[group] = count - 1
    }
    @Synchronized fun settled(group: String) = group !in pending

    fun eligible(accepted: Boolean, removed: Boolean, banned: Boolean) =
        accepted && !removed && !banned

    // Never replay previously serialized directories or history after membership changes.
    // A fresh authorized request must regenerate them from current state.
    fun retryable(type: Int) = type != 0x33 && type != 0x35
}
