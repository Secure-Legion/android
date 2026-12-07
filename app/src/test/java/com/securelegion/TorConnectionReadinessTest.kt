package com.securelegion

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TorConnectionReadinessTest {
    @Test
    fun runningPublisherWithCompleteBootstrapAndCircuitIsPublished() {
        assertTrue(
            TorConnectionReadiness.isPublished(
                hasValidatedInternet = true,
                bootstrapPercent = 100,
                circuitsEstablished = 1,
                hsPublisherStatus = "Running"
            )
        )
    }

    @Test
    fun degradedReachablePublisherIsStillPublished() {
        assertTrue(
            TorConnectionReadiness.isPublished(
                hasValidatedInternet = true,
                bootstrapPercent = 100,
                circuitsEstablished = 1,
                hsPublisherStatus = "DegradedReachable"
            )
        )
    }

    @Test
    fun validatedInternetIsRequired() {
        assertFalse(
            TorConnectionReadiness.isPublished(
                hasValidatedInternet = false,
                bootstrapPercent = 100,
                circuitsEstablished = 1,
                hsPublisherStatus = "Running"
            )
        )
    }

    @Test
    fun fullBootstrapIsRequired() {
        assertFalse(
            TorConnectionReadiness.isPublished(
                hasValidatedInternet = true,
                bootstrapPercent = 99,
                circuitsEstablished = 1,
                hsPublisherStatus = "Running"
            )
        )
    }

    @Test
    fun establishedCircuitIsRequired() {
        assertFalse(
            TorConnectionReadiness.isPublished(
                hasValidatedInternet = true,
                bootstrapPercent = 100,
                circuitsEstablished = 0,
                hsPublisherStatus = "Running"
            )
        )
    }

    @Test
    fun publisherMustBeReachable() {
        listOf(null, "NotLaunched", "Bootstrapping", "Broken", "Shutdown").forEach { status ->
            assertFalse(
                TorConnectionReadiness.isPublished(
                    hasValidatedInternet = true,
                    bootstrapPercent = 100,
                    circuitsEstablished = 1,
                    hsPublisherStatus = status
                )
            )
        }
    }
}
