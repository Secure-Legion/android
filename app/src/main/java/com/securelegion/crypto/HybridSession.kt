package com.securelegion.crypto

import java.util.concurrent.CancellationException

/** A receipt acknowledges durable setup only. It cannot confirm possession of a root. */
internal sealed class SessionDecision {
    object Existing : SessionDecision()
    object HybridPending : SessionDecision()
    object HybridConfirmed : SessionDecision()
    data class Missing(val reason: Reason) : SessionDecision()
    data class LocalFailure(val reason: Reason) : SessionDecision()

    enum class Reason {
        PEER_KEY, RESPONSE, LOST_EXCHANGE, LOCAL_KEY, LOCKED, CORRUPT,
        BRIDGE_NULL, BRIDGE_EXCEPTION, INVALID_SECRET, WRITE_CONFLICT, PIN_CONFLICT
    }
}

internal class SetupFailure(val reason: SessionDecision.Reason) :
    IllegalStateException(when (reason) {
        SessionDecision.Reason.LOCKED -> "Unlock Secure and retry the request."
        SessionDecision.Reason.LOCAL_KEY, SessionDecision.Reason.CORRUPT ->
            "Account encryption keys unavailable. Check this device before retrying."
        SessionDecision.Reason.PIN_CONFLICT -> "Saved contact differs. Verify the identity before retrying."
        else -> "Secure setup incomplete. Request a fresh invite."
    })

internal object HybridSession {
    const val UNKNOWN = 0
    const val PENDING = 1
    const val CONFIRMED = 2
    const val MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000

    // Only account chat frames can supply proof. This is the authenticated inner type,
    // never the transport header. Controls, group frames and sync copies do not qualify.
    fun isDirectMessage(plaintext: String): Boolean = when (plaintext.firstOrNull()?.code) {
        0x00, 0x02, 0x0A, 0x0B, 0x0C, 0x0E, 0x11 -> plaintext.length > 1
        0x01 -> plaintext.length > 5 // voice type, duration, audio
        else -> false
    }

    fun nonzero(bytes: ByteArray?, length: Int) =
        bytes != null && bytes.size == length && bytes.any { it != 0.toByte() }

    fun validResponse(bytes: ByteArray?) = bytes != null && bytes.size == 1600 &&
        (0 until 32).any { bytes[it] != 0.toByte() } &&
        (32 until 1600).any { bytes[it] != 0.toByte() }

    /** Ownership of the cached or decapsulated bytes transfers to this call. */
    suspend fun initialize(
        existing: Int?,
        x: ByteArray,
        kem: ByteArray?,
        response: ByteArray?,
        cached: ByteArray?,
        validate: (ByteArray, ByteArray) -> Boolean,
        decapsulate: (ByteArray) -> ByteArray?,
        persist: suspend (ByteArray) -> Boolean
    ): SessionDecision {
        var secret = cached
        try {
            if (existing != null) return if (existing == CONFIRMED) SessionDecision.HybridConfirmed
                else SessionDecision.Existing
            if (!nonzero(x, 32) || kem == null || !nonzero(kem, 1568) || !validate(x, kem))
                return SessionDecision.Missing(SessionDecision.Reason.PEER_KEY)
            if (cached == null) {
                if (response == null) return SessionDecision.Missing(SessionDecision.Reason.LOST_EXCHANGE)
                if (!validResponse(response)) return SessionDecision.Missing(SessionDecision.Reason.RESPONSE)
                secret = decapsulate(response)
                    ?: return SessionDecision.LocalFailure(SessionDecision.Reason.BRIDGE_NULL)
            }
            val material = requireNotNull(secret)
            if (!nonzero(material, 64)) return SessionDecision.LocalFailure(SessionDecision.Reason.INVALID_SECRET)
            return if (persist(material)) SessionDecision.HybridPending
                else SessionDecision.LocalFailure(SessionDecision.Reason.WRITE_CONFLICT)
        } catch (cancel: CancellationException) {
            throw cancel
        } catch (failure: SetupFailure) {
            return if (failure.reason == SessionDecision.Reason.LOCAL_KEY)
                SessionDecision.Missing(failure.reason) else SessionDecision.LocalFailure(failure.reason)
        } catch (_: Exception) {
            return SessionDecision.LocalFailure(SessionDecision.Reason.BRIDGE_EXCEPTION)
        } catch (_: LinkageError) {
            return SessionDecision.LocalFailure(SessionDecision.Reason.BRIDGE_EXCEPTION)
        } finally {
            secret?.fill(0)
        }
    }
}
