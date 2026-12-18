package com.securelegion.crypto

import com.securelegion.crypto.SessionDecision.Reason
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CancellationException

class HybridSessionTest {
    private val key = ByteArray(1568) { 1 }
    private val wire = ByteArray(1600) { 2 }
    private var writes = 0
    private var calls = 0

    private fun decide(
        existing: Int? = null, peer: ByteArray? = key, response: ByteArray? = wire,
        saved: ByteArray? = null, valid: Boolean = true, insert: Boolean = true,
        native: () -> ByteArray? = { ByteArray(64) { 3 } }
    ) = runBlocking {
        HybridSession.initialize(existing, ByteArray(32) { 4 }, peer, response, saved,
            { _, _ -> valid }, { calls++; native() }, { writes++; insert })
    }

    @Test fun validResultIsPendingAndErased() {
        val result = ByteArray(64) { 1 }
        assertEquals(SessionDecision.HybridPending, decide { result })
        assertEquals(1, writes)
        assertArrayEquals(ByteArray(64), result)
    }
    @Test fun missingPeerKey() {
        assertEquals(SessionDecision.Missing(Reason.PEER_KEY), decide(peer = null))
        assertEquals(0, calls)
    }
    @Test fun wrongLengthPeerKey() {
        assertEquals(SessionDecision.Missing(Reason.PEER_KEY), decide(peer = byteArrayOf(1)))
        assertEquals(0, calls)
    }
    @Test fun placeholderOrNoncanonicalKey() {
        assertEquals(SessionDecision.Missing(Reason.PEER_KEY), decide(peer = ByteArray(1568)))
        assertEquals(SessionDecision.Missing(Reason.PEER_KEY), decide(valid = false))
        assertEquals(0, calls)
    }
    @Test fun missingOrInvalidResponse() {
        assertEquals(SessionDecision.Missing(Reason.LOST_EXCHANGE), decide(response = null))
        listOf(byteArrayOf(1), ByteArray(1600), wire.copyOf().apply { fill(0, 32) },
            wire.copyOf().apply { fill(0, 0, 32) }).forEach {
            assertEquals(SessionDecision.Missing(Reason.RESPONSE), decide(response = it))
        }
        assertEquals(0, calls)
    }
    @Test fun missingLocalSecretOrLockedOrCorruptStorage() {
        assertEquals(SessionDecision.Missing(Reason.LOCAL_KEY), decide { throw SetupFailure(Reason.LOCAL_KEY) })
        for (reason in listOf(Reason.CORRUPT, Reason.LOCKED))
            assertEquals(SessionDecision.LocalFailure(reason), decide { throw SetupFailure(reason) })
        assertEquals(0, writes)
    }
    @Test fun nullAndThrownBridgeFailures() {
        assertEquals(SessionDecision.LocalFailure(Reason.BRIDGE_NULL), decide { null })
        assertEquals(SessionDecision.LocalFailure(Reason.BRIDGE_EXCEPTION), decide { error("JNI") })
        assertEquals(SessionDecision.LocalFailure(Reason.BRIDGE_EXCEPTION), decide { throw UnsatisfiedLinkError() })
        assertEquals(0, writes)
    }
    @Test fun originalSecretWinsAndIsErased() {
        val secret = ByteArray(64) { 7 }
        assertEquals(SessionDecision.HybridPending, decide(saved = secret))
        assertArrayEquals(ByteArray(64), secret)
        assertEquals(0, calls)
        assertEquals(1, writes)
    }
    @Test fun unusableSecretNeverTriggersSecondAttempt() {
        for (bad in listOf(ByteArray(32) { 1 }, ByteArray(64), ByteArray(65) { 1 })) {
            assertEquals(SessionDecision.LocalFailure(Reason.INVALID_SECRET), decide(saved = bad.copyOf()))
            assertEquals(SessionDecision.LocalFailure(Reason.INVALID_SECRET), decide { bad })
        }
        assertEquals(3, calls)
        assertEquals(0, writes)
    }
    @Test fun existingChainsRemainIntact() {
        for (state in listOf(HybridSession.UNKNOWN, HybridSession.PENDING))
            assertEquals(SessionDecision.Existing, decide(existing = state, peer = null))
        assertEquals(SessionDecision.HybridConfirmed, decide(existing = HybridSession.CONFIRMED))
        assertEquals(0, writes)
        assertEquals(0, calls)
    }
    @Test fun conflictIsNotSuccess() {
        assertEquals(SessionDecision.LocalFailure(Reason.WRITE_CONFLICT), decide(insert = false))
    }
    @Test(expected = CancellationException::class)
    fun preservesCancellation() { decide { throw CancellationException() } }
}
