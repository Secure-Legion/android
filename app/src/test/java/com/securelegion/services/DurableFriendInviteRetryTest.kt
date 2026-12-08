package com.securelegion.services

import org.junit.Assert.assertEquals
import org.junit.Test

class DurableFriendInviteRetryTest {
    @Test
    fun aValidPreviousInviteCanRetryAFailedWriteAndStillRejectsReplayAfterCommit() {
        val cache = NonceReplayCache(ttlMs = 86_400_000, maxEntries = 32)
        val validator = FriendRequestValidator(cache)
        val previousToken = "a".repeat(32)
        fun validate() = validator.validate(
            incomingPin = "previous", incomingToken = previousToken,
            nonce = "invitation", timestampSec = System.currentTimeMillis() / 1000,
            currentPin = "current", currentToken = "b".repeat(32),
            previousPin = "previous", previousToken = previousToken,
        )

        assertEquals(FriendRequestValidator.Result.OK, validate())
        assertEquals(FriendRequestValidator.Result.INVALID, validate())
        cache.releaseUnstored("invitation")
        assertEquals(FriendRequestValidator.Result.OK, validate())
        assertEquals(FriendRequestValidator.Result.INVALID, validate())
    }
}
