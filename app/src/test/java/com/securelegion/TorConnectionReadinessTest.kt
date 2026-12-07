package com.securelegion

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TorConnectionReadinessTest {
    @Test
    fun runningPublisherWithCompleteBootstrapAndCircuitIsConnected() {
        assertTrue(
            TorConnectionReadiness.isConnected(
                hasValidatedInternet = true,
                bootstrapPercent = 100,
                circuitsEstablished = 1,
                hsPublisherStatus = "Running"
            )
        )
    }

    @Test
    fun degradedReachablePublisherIsStillConnected() {
        assertTrue(
            TorConnectionReadiness.isConnected(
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
            TorConnectionReadiness.isConnected(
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
            TorConnectionReadiness.isConnected(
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
            TorConnectionReadiness.isConnected(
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
                TorConnectionReadiness.isConnected(
                    hasValidatedInternet = true,
                    bootstrapPercent = 100,
                    circuitsEstablished = 1,
                    hsPublisherStatus = status
                )
            )
        }
    }
}
