package com.securelegion.services

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.time.Instant

class ChatDeliveryTraceTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun exportCorrelatesCommittedDeliveryWithoutWritingPayloadsOrIdentifiers() {
        val id = "synthetic-logical-id"
        val events = listOf(ChatDeliveryTrace.Event.RECEIVED, ChatDeliveryTrace.Event.STORED,
            ChatDeliveryTrace.Event.CHAT_OPEN, ChatDeliveryTrace.Event.RECEIPT_WRITTEN)
        events.forEach { ChatDeliveryTrace.record(folder.root, it, id) }
        val lines = ChatDeliveryTrace.snapshot(folder.root).trim().lines()
        assertEquals(events.size, lines.size)
        lines.zip(events).forEach { (line, event) ->
            Instant.parse(line.substringBefore(' '))
            assertEquals("${event.name} ref=6f1fa49a", line.substringAfter(' '))
            assertFalse(line.contains(id))
        }
    }

    @Test
    fun oldEventsRotateAndNewestReceiptSurvivesExport() {
        repeat(3200) { ChatDeliveryTrace.record(folder.root, ChatDeliveryTrace.Event.RECEIVED, "old-$it") }
        ChatDeliveryTrace.record(folder.root, ChatDeliveryTrace.Event.RECEIPT_ACCEPTED, "synthetic-logical-id")
        val export = ChatDeliveryTrace.snapshot(folder.root)
        assertEquals(2, folder.root.listFiles()!!.size)
        assertTrue(export.length in 65_536..131_250)
        assertTrue(export.trimEnd().endsWith("RECEIPT_ACCEPTED ref=6f1fa49a"))
        assertFalse(export.contains("old-"))
    }

    @Test
    fun lockedIntervalIsExportedWithoutAnAccountOrMessageId() {
        ChatDeliveryTrace.record(folder.root, ChatDeliveryTrace.ListenerEvent.BUFFERING_WHILE_LOCKED)
        ChatDeliveryTrace.record(folder.root, ChatDeliveryTrace.ListenerEvent.APP_UNLOCKED)
        assertEquals(listOf("BUFFERING_WHILE_LOCKED", "APP_UNLOCKED"),
            ChatDeliveryTrace.snapshot(folder.root).trim().lines().map { it.substringAfter(' ') })
    }
}
