package com.securelegion.database

import com.securelegion.crypto.HybridSession
import com.securelegion.database.dao.*
import org.junit.Assert.*
import org.junit.Test

class DirectReportTest {
    @Test fun mixedReportUsesOneBucketPerActiveSession() {
        val data = DirectReport(listOf(
            DirectSessionRow(4, "Alex", "alex2", true, 1),
            DirectSessionRow(2, "alex", "@Alex", true, 2),
            DirectSessionRow(3, "  ", "", true, 0),
            DirectSessionRow(6, null, "Bob", false, null)
        ), "Unnamed contact")
        assertEquals(listOf(2L, 4L, 6L, 3L), data.contacts.map { it.contactId })
        assertEquals(listOf(1, 1, 1, 0), listOf(data.verified, data.awaiting, data.unknown, data.pending))
        assertEquals("Unnamed contact", data.contacts.last().name)
        assertNull(data.contacts[0].handle)
        assertEquals("@alex2", data.contacts[1].handle)
        assertEquals(DirectStatus.MISSING, data.contacts[2].status)
    }

    @Test fun savedUnknownIsDifferentFromMissingOrUnreadable() {
        for (value in listOf(null, 0, -1, 99)) {
            val saved = DirectSessionRow(1, null, " ", true, value)
            assertEquals(DirectStatus.UNKNOWN, saved.display("Anonymous").status)
            assertEquals(DirectStatus.MISSING, saved.copy(hasSession = false).display("Anonymous").status)
        }
    }

    @Test fun authenticatedInnerFrameOnly() {
        for (type in listOf(0, 1, 2, 10, 11, 12, 14, 17)) {
            assertTrue(HybridSession.isDirectMessage(type.toChar() + "sample"))
        }
        for (type in listOf(3, 4, 7, 8, 15, 16, 18, 19, 20, 21, 32, 33, 48, 49, 255)) {
            assertFalse(HybridSession.isDirectMessage(type.toChar() + "sample"))
        }
        assertFalse(HybridSession.isDirectMessage(""))
        assertFalse(HybridSession.isDirectMessage(0.toChar().toString()))
        assertFalse(HybridSession.isDirectMessage(1.toChar() + "abc"))
    }
}
