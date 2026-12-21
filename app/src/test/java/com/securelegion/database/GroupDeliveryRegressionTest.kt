package com.securelegion.database

import com.securelegion.services.GroupPacketWriters
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test

class GroupDeliveryRegressionTest {
    @Test fun accountAndDeviceReceiptCoverageStayIndependent() {
        val deviceOnly = GroupReceiptRules.advance(emptySet(), null, setOf("phone"))
        assertNull(deviceOnly.account)
        val account = GroupReceiptRules.advance(deviceOnly.device, setOf("older"), setOf("current"))
        assertEquals(setOf("phone", "current"), account.device)
        assertEquals(setOf("older", "current"), account.account)
        assertEquals(account, GroupReceiptRules.advance(account.device, account.account, setOf("current")))
    }

    @Test fun stickerPathsRemainExactAndLiteralPendingIsText() {
        val path = "stickers/Cat playing animation.lottie"
        assertEquals(path, GroupReceiptRules.stickerAsset("[STICKER] $path"))
        assertNull(GroupReceiptRules.stickerAsset("[STICKER] $path · Pending"))
        assertNull(GroupReceiptRules.stickerAsset("hello · Pending"))
        assertNull(GroupReceiptRules.stickerAsset("[STICKER] stickers/../other.json"))
    }

    @Test fun olderPagesWorkAcrossBoundariesAndRefresh() {
        for (count in listOf(0, 99, 100, 101, 120, 257, 601)) {
            val bodies = (1..count).map { "author${it % 3}/$it" }
            fun read(limit: Int, index: GroupHistoryWindow.Index?, snapshot: String = "v1") =
                GroupHistoryWindow.read(snapshot, count, limit, index, { value: String -> value }) { recent, after ->
                    if (recent) assertNull(after)
                    val start = if (recent) (count - 100).coerceAtLeast(0)
                        else if (after == null) 0 else bodies.indexOf(after) + 1
                    val rows = bodies.drop(start).take(100)
                    GroupHistoryWindow.Page(rows, if (recent) start > 0 else start + rows.size < count,
                        if (recent) rows.firstOrNull() else rows.lastOrNull())
                }
            var limit = 100
            var page = read(limit, null)
            assertEquals(bodies.takeLast(100), page.rows)
            while (page.hasOlder) {
                limit += 100
                assertTrue(limit <= count + 100)
                page = read(limit, page.index)
                assertEquals(bodies.takeLast(limit), page.rows)
                assertEquals(page.rows, read(limit, page.index, "new-state").rows)
            }
            assertEquals(bodies, page.rows)
            assertEquals(bodies.takeLast(100), read(100, null).rows)
        }
    }

    @Test fun repeatedOrStalledHistoryCursorsCannotLoop() {
        fun page(stall: Boolean) = GroupHistoryWindow.read("s", 5, 200, null, { it: String -> it }) { _, after ->
            if (after == null || stall) GroupHistoryWindow.Page(listOf("1", "2"), true, "2")
            else GroupHistoryWindow.Page(listOf("2", "3"), false, "3")
        }
        assertEquals(listOf("1", "2", "3"), page(false).rows)
        assertThrows(IllegalArgumentException::class.java) { page(true) }
    }

    @Test fun historicalProofOverlapIsIdempotent() {
        val p = ByteArray(134) { 1 }
        val other = p.copyOf().apply { this[6] = 3 }
        val merged = GroupReceiptRules.mergeProofs(listOf(p), listOf(p.copyOf(), other, other))
        assertEquals(2, merged.size)
        assertArrayEquals(p, merged.first())
        assertArrayEquals(other, merged.last())
        val conflicting = p.copyOf().apply { this[133] = 0 }
        assertTrue(runCatching { GroupReceiptRules.mergeProofs(listOf(p), listOf(conflicting)) }.isFailure)
        assertTrue(runCatching { GroupReceiptRules.mergeProofs(emptyList(), listOf(ByteArray(12))) }.isFailure)
    }

    @Test fun firstReceiptOnlyClearsItsOwnMessage() {
        assertTrue(GroupReceiptRules.waiting("A", emptySet()))
        assertTrue(GroupReceiptRules.waiting("A", setOf("B")))
        assertFalse(GroupReceiptRules.waiting("A", setOf("A", "B")))
    }

    @Test fun namesDoNotLeakCodes() {
        val id = "beef".repeat(8)
        val key = "1234".repeat(16)
        val fallback = "Group member"
        assertEquals(fallback, GroupReceiptRules.displayName(id, key, fallback, null,
            "  ", id.take(8), key, key.take(8), id.uppercase()))
        assertEquals("Taylor", GroupReceiptRules.displayName(id, key, fallback,
            null, "Group member", "Taylor", "Other"))
        assertEquals("Morgan", GroupReceiptRules.displayName(id, key, fallback,
            "Unknown", id.take(8), "Morgan"))
        assertEquals("Kim", GroupReceiptRules.displayName(id, key, fallback, "", " Kim ", "Sam"))
    }

    @Test fun unavailablePeerCannotBlockSecondPeerOrCreateUnboundedJobs() = runBlocking {
        val writers = GroupPacketWriters(this)
        val held = CompletableDeferred<Unit>()
        val healthy = CompletableDeferred<Unit>()
        val count = AtomicInteger()
        try {
            for (name in listOf("offline", "slow1", "slow2")) {
                assertTrue(writers.offer(name) { held.await() })
            }
            assertFalse(writers.offer("offline") { fail("duplicate writer") })
            assertTrue(writers.offer("online") {
                count.incrementAndGet()
                healthy.complete(Unit)
                held.await()
            })
            assertFalse(writers.offer("fifth") { fail("writer cap") })
            withTimeout(2_000) { healthy.await() }
            assertEquals(1, count.get())
        } finally {
            writers.stop()
        }
    }

    @Test fun receiptWorkersRemainAvailableWhenDataAndAccountWorkAreBlocked() = runBlocking {
        val writers = GroupPacketWriters(this)
        val held = CompletableDeferred<Unit>()
        val received = CompletableDeferred<Unit>()
        val promoted = CompletableDeferred<Unit>()
        try {
            repeat(4) { i -> assertTrue(writers.offer("device$i") { held.await() }) }
            writers.promote { promoted.complete(Unit); held.await() }
            withTimeout(2000) { promoted.await() }
            assertTrue(writers.reply { held.await() })
            assertTrue(writers.reply { held.await() })
            assertTrue(writers.reply { received.complete(Unit) })
            withTimeout(2000) { received.await() }
        } finally {
            writers.stop()
        }
        assertFalse(writers.reply { fail("session closed") })
    }

    @Test fun fullReplyQueueStopsWithoutRunningStaleWork() = runBlocking {
        val writers = GroupPacketWriters(this)
        val held = CompletableDeferred<Unit>()
        val started = List(3) { CompletableDeferred<Unit>() }
        val finished = AtomicInteger()
        val stale = AtomicInteger()
        try {
            for (ready in started) assertTrue(writers.reply {
                ready.complete(Unit)
                try { held.await() } finally { finished.incrementAndGet() }
            })
            withTimeout(2_000) { started.forEach { it.await() } }
            repeat(16) { assertTrue(writers.reply { stale.incrementAndGet() }) }
            assertFalse(writers.reply { stale.incrementAndGet() })
        } finally {
            writers.stop()
        }
        assertEquals(3, finished.get())
        assertEquals(0, stale.get())
    }
}
