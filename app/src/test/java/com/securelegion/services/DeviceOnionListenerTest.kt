package com.securelegion.services

import org.junit.Assert.assertEquals
import org.junit.Test

class DeviceOnionListenerTest {
    @Test
    fun lockAndUnlockPreserveTheAdvertisedAddressAndItsPendingFrames() {
        val operations = mutableListOf<String>()
        val listener = DeviceOnionListener { operations.add("stop") }
        listener.whileLocked(true, 1)
        listener.open(byteArrayOf(1), "phone", 50) { operations.add("publish") }
        listener.whileLocked(true, 30)
        listener.open(byteArrayOf(1), "phone", 100) { operations.add("republish") }
        listener.whileLocked(true, 60)
        assertEquals(listOf("publish"), operations)
        listener.whileLocked(true, 100)
        listener.close()
        assertEquals(listOf("publish", "stop"), operations)
    }

    @Test
    fun changingProfileOrLosingConnectivityClosesThePreviousInbox() {
        val operations = mutableListOf<String>()
        val listener = DeviceOnionListener { operations.add("stop") }
        listener.open(byteArrayOf(1), "phone", 100) { operations.add("first") }
        listener.open(byteArrayOf(2), "phone", 100) { operations.add("second") }
        listener.whileLocked(false, 20)
        listener.open(byteArrayOf(2), "phone", 100) { operations.add("reconnect") }
        assertEquals(listOf("first", "stop", "second", "stop", "reconnect"), operations)
    }
}
