package com.securelegion.services

import org.junit.Assert.*
import org.junit.Test

class GroupPollCadenceTest {
    @Test fun idleAndBursts() {
        val policy = GroupPollCadence()
        assertEquals(250L, policy.pauseMillis(false))
        val delays = List(120) { policy.pauseMillis(true) }
        assertEquals(375L, delays.sum())
        assertEquals(15, delays.count { it == 25L })
        assertEquals(250L, policy.pauseMillis(false))
    }

    @Test fun idleOrRejectedFrameResetsTheBurstWithoutConsumingProgress() {
        val policy = GroupPollCadence()
        policy.pumped(1000)
        policy.committed()
        repeat(7) { assertEquals(0L, policy.pauseMillis(true)) }
        assertEquals(250L, policy.pauseMillis(false))
        repeat(7) { assertEquals(0L, policy.pauseMillis(true)) }
        assertEquals(25L, policy.pauseMillis(true))
        assertFalse(policy.due(1749))
        assertTrue(policy.due(1750))
        // An unavailable transport can defer the pass without losing the wake.
        assertTrue(policy.due(9000))
        policy.pumped(9000)
        assertFalse(policy.due(20000))
    }

    @Test fun routinePassConsumesOutstandingWakeWithoutAnotherPass() {
        val policy = GroupPollCadence()
        policy.committed()
        policy.pumped(400)
        assertFalse(policy.due(1200))
        policy.committed()
        assertTrue(policy.due(1200))
        policy.pumped(1200)
        policy.committed()
        assertFalse(policy.due(1949))
        assertTrue(policy.due(1950))
    }

    @Test fun onlyProgressWakesAndItIsCoalesced() {
        val policy = GroupPollCadence()
        assertFalse(policy.due(1000))
        policy.committed()
        assertTrue(policy.due(1000))
        policy.pumped(1000)
        repeat(120) { policy.committed() }
        assertFalse(policy.due(1749))
        assertTrue(policy.due(1750))
        policy.pumped(1750)
        assertFalse(policy.due(50000))
    }

    @Test fun oneTrailingReadForABurst() {
        val page = GroupPageRefresh()
        assertTrue(page.begin())
        repeat(120) { assertFalse(page.begin()) }
        assertTrue(page.finished())
        assertTrue(page.begin())
        assertFalse(page.finished())
        assertTrue(page.begin())
        assertFalse(page.finished())
    }
}
