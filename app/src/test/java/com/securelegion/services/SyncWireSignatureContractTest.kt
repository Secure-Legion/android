package com.securelegion.services

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.fail
import org.junit.Test

class SyncWireSignatureContractTest {

    @Test
    fun `legacy sync signature covers body only`() {
        val senderX25519 = ByteArray(32) { (it + 1).toByte() }
        val body = byteArrayOf(0x02, 0x10, 0x20, 0x30, 0x40)
        val signature = ByteArray(64) { (0x80 + it).toByte() }
        val wire = byteArrayOf(0x32) + senderX25519 + body + signature

        assertArrayEquals(body, extractLegacySyncSignedBody(wire))
    }

    @Test
    fun `legacy sync signature rejects an empty body`() {
        val wire = ByteArray(SYNC_WIRE_PREFIX_SIZE + SYNC_WIRE_SIGNATURE_SIZE)

        try {
            extractLegacySyncSignedBody(wire)
            fail("Expected an empty sync body to be rejected")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }
}
