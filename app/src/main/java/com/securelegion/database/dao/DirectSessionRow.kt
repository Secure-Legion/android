package com.securelegion.database.dao

import com.securelegion.crypto.HybridSession
import com.securelegion.database.DeviceChatPqeEvidence.Result

/** Read-only projection. In particular, neither root, peer pins nor counters leave Room. */
data class DirectSessionRow(
    val contactId: Long,
    val nickname: String?,
    val displayName: String,
    val hasSession: Boolean,
    val evidence: Int?
)

internal enum class DirectStatus { VERIFIED, AWAITING, UNKNOWN, MISSING, UNAVAILABLE }

internal data class DirectSession(
    val contactId: Long,
    val name: String,
    val handle: String?,
    val status: DirectStatus,
    val pending: Boolean = false,
    val deviceSession: Boolean = false
)

internal fun Result.deviceStatus() = when (this) {
    Result.VERIFIED -> DirectStatus.VERIFIED
    Result.WAITING -> DirectStatus.AWAITING
    Result.UNAVAILABLE -> DirectStatus.UNAVAILABLE
    Result.ACCOUNT_ROUTE -> error("Account route requires its own verifier")
}

internal fun DirectSessionRow.display(unnamed: String): DirectSession {
    val status = when {
        !hasSession -> DirectStatus.MISSING
        evidence == HybridSession.CONFIRMED -> DirectStatus.VERIFIED
        evidence == HybridSession.PENDING -> DirectStatus.AWAITING
        else -> DirectStatus.UNKNOWN
    }
    val username = displayName.trim().removePrefix("@").trim()
    val label = nickname.orEmpty().trim().ifBlank { username }.ifBlank { unnamed }
    val handle = username.takeIf { it.isNotEmpty() && !it.equals(label.removePrefix("@"), true) }
    return DirectSession(contactId, label, handle?.let { "@$it" }, status)
}

internal class DirectReport(sessions: List<DirectSession>) {
    constructor(rows: List<DirectSessionRow>, unnamed: String) : this(rows.map { it.display(unnamed) })
    val contacts = sessions.sortedWith(compareBy<DirectSession, String>(String.CASE_INSENSITIVE_ORDER) { it.name }
            .thenBy { it.contactId })
    val verified = contacts.count { it.status == DirectStatus.VERIFIED }
    val awaiting = contacts.count { it.status == DirectStatus.AWAITING }
    val unknown = contacts.count { it.status == DirectStatus.UNKNOWN }
    val pending = contacts.count { it.pending }
}
