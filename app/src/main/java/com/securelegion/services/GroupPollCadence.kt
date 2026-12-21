package com.securelegion.services

/** State owned by a single listener coroutine. Never treats a socket write
 * or an unauthenticated frame as proof of delivery. */
internal class GroupPollCadence {
    private var streak = 0
    private var progress = false
    private var nextProgressAt = 0L

    fun committed() { progress = true }

    fun due(now: Long): Boolean = progress && now >= nextProgressAt

    fun pumped(now: Long) {
        progress = false
        nextProgressAt = now + 750L
    }

    // Let a queued group burst advance without paying the idle interval per
    // part. Yield between frames. Keep the idle interval for empty polls.
    fun pauseMillis(handledGroup: Boolean): Long {
        if (!handledGroup) {
            streak = 0
            return 250L
        }
        streak++
        if (streak < 8) return 0L
        streak = 0
        return 25L
    }
}

/** Main-thread only. One page read in flight plus one coalesced refresh. */
internal class GroupPageRefresh {
    private var reading = false
    private var requested = false

    fun begin(): Boolean {
        if (reading) {
            requested = true
            return false
        }
        reading = true
        return true
    }

    fun finished(): Boolean {
        reading = false
        val again = requested
        requested = false
        return again
    }
}
