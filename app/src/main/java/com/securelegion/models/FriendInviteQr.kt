package com.securelegion.models

import org.json.JSONObject

/** Only complete invites can be sent. Never log the PIN, token or raw scan. */
internal class FriendInviteQr private constructor(
    val username: String?,
    val onion: String,
    val pin: String,
    val token: String,
    val expiresAt: Long?
) {
    class Invalid(val reason: String) : Exception(reason)

    companion object {
        private val address = Regex("[a-z2-7]{56}\\.onion")
        private val digits = Regex("[0-9]{10}|[0-9]{3}-[0-9]{3}-[0-9]{4}")
        private val tokenFormat = Regex("[0-9a-fA-F]{32}")
        private val version = Regex("^sl[0-9]+:")
        private const val INVALID = "This isn’t a Secure friend invite. Scan a friend’s profile QR code."
        private const val INCOMPLETE = "This invite is incomplete. Ask your friend to share a new QR code."
        private const val EXPIRED = "This invite has expired. Ask your friend for a new QR code."

        fun encode(username: String, onion: String, pin: String?, token: String, expiryMs: Long): String? {
            if (pin == null || !digits.matches(pin) || !address.matches(onion) || !tokenFormat.matches(token)) {
                return null
            }
            return buildString {
                append("sl1:")
                if (username.isNotEmpty()) append(username).append('@')
                append(onion).append('@').append(pin.replace("-", ""))
                if (expiryMs > 0) append("@exp").append(expiryMs)
                append("@tok").append(token)
            }
        }

        fun parse(raw: String, now: Long = System.currentTimeMillis()): FriendInviteQr {
            if (raw.length !in 1..4096) throw Invalid(INVALID)
            val text = raw.trim()
            if (version.containsMatchIn(text) && !text.startsWith("sl1:")) {
                throw Invalid("This invite needs a newer version of Secure.")
            }
            val payload = text.removePrefix("sl1:").trim()
            if (payload.startsWith("{")) {
                val card = try { JSONObject(payload) } catch (_: org.json.JSONException) { throw Invalid(INVALID) }
                fun field(key: String) = (card.opt(key) as? String)?.trim()
                val expiry = listOf("expires_at_ms", "expiry_ms", "exp").firstOrNull { card.has(it) }
                return checked(
                    field("username"), field("friend_request_onion") ?: field("onion") ?: field("onion_address"),
                    field("contact_pin") ?: field("pin"), field("invite_token"),
                    expiry?.let { card.opt(it).toString() }, now
                )
            }

            // Both the versioned profile QR and the older unprefixed Android invite
            // put the credentials at the end. An @ or "exp" in the name is not a field.
            val parts = payload.split('@').map { it.trim() }
            var end = parts.lastIndex
            fun suffix(prefix: String): String? {
                val part = parts.getOrNull(end) ?: return null
                if (!part.startsWith(prefix) || part.endsWith(".onion")) return null
                end--
                return part.removePrefix(prefix)
            }
            val token = suffix("tok")
            val expiry = suffix("exp")
            val pin = parts.getOrNull(end)?.takeIf { it.matches(digits) }
            if (pin != null) end--
            val onion = parts.getOrNull(end)
            return checked(parts.take(end.coerceAtLeast(0)).joinToString("@"), onion, pin, token, expiry, now)
        }

        private fun checked(name: String?, host: String?, pin: String?, token: String?,
                            expiry: String?, now: Long): FriendInviteQr {
            val onion = host?.lowercase() ?: throw Invalid(INVALID)
            if (!address.matches(onion) || name?.any { it.isISOControl() } == true) throw Invalid(INVALID)
            val expires = expiry?.let { it.toLongOrNull() ?: throw Invalid(INVALID) }
            if (expires != null && expires <= now) throw Invalid(EXPIRED)
            if (pin == null || !digits.matches(pin) || token == null || !tokenFormat.matches(token)) {
                throw Invalid(INCOMPLETE)
            }
            return FriendInviteQr(name?.ifBlank { null }, onion, pin.replace("-", ""), token, expires)
        }
    }
}
