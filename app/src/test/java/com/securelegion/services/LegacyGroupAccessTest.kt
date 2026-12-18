package com.securelegion.services

import org.junit.Assert.*
import org.junit.Test

class LegacyGroupAccessTest {
    @Test fun signedBodyHasTypedGroupAndNoTrackingId() {
        val body = ByteArray(66)
        body.fill(0x11, 4, 36)
        val wire = byteArrayOf(0x31) + ByteArray(32) + body + ByteArray(64)
        val parsed = extractLegacySyncSignedBody(wire)
        assertEquals("11".repeat(32), LegacyGroupAccess.groupId(0x31, parsed))
        assertNull(LegacyGroupAccess.groupId(0x32, parsed))
        assertNull(LegacyGroupAccess.groupId(0x31, parsed.copyOf(43)))
        assertNull(LegacyGroupAccess.groupId(0x31, byteArrayOf(1) + parsed))
    }

    @Test fun queuedMembershipBatchesDeferUntilBothComplete() {
        val id = "fixture"
        LegacyGroupAccess.begin(id)
        LegacyGroupAccess.begin(id)
        assertFalse(LegacyGroupAccess.settled(id))
        LegacyGroupAccess.finish(id)
        assertFalse(LegacyGroupAccess.settled(id))
        LegacyGroupAccess.finish(id)
        assertTrue(LegacyGroupAccess.settled(id))
    }

    @Test fun activeMembersOnly() {
        assertTrue(LegacyGroupAccess.eligible(true, false, false))
        assertFalse(LegacyGroupAccess.eligible(true, true, false))
        assertFalse(LegacyGroupAccess.eligible(true, false, true))
        assertFalse(LegacyGroupAccess.eligible(false, false, false))
    }

    @Test fun neverReplayStaleDirectoriesOrHistory() {
        assertFalse(LegacyGroupAccess.retryable(0x35))
        assertFalse(LegacyGroupAccess.retryable(0x33))
        assertTrue(LegacyGroupAccess.retryable(0x31))
    }
}
