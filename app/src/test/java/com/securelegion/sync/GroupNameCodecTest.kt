package com.securelegion.sync

import org.junit.Assert.*
import org.junit.Test

class GroupNameCodecTest {
    private val nonce = ByteArray(32) { it.toByte() }
    private val salt = ByteArray(32) { (32 + it).toByte() }
    private fun hex(v: ByteArray) = v.joinToString("") { "%02x".format(it) }

    @Test fun crossPlatformVectorsAndOrder() {
        val q = GroupNameCodec.query(nonce,"invite-1","invite-2")
        assertEquals("534c474e3031000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f614a19bc55fb7bc2170579762111cf546e1c704a5a2d683be92304a0165a8cbf",hex(q))
        assertFalse(q.contentEquals(GroupNameCodec.query(nonce,"invite-2","invite-1")))
        val reply = GroupNameCodec.reply(nonce,salt,"Luna 🌙")
        assertEquals("534c474e3031000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f094c756e6120f09f8c9900000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",hex(reply))
        assertEquals("Luna 🌙",GroupNameCodec.read(reply,nonce))
    }

    @Test fun malformedPaddingNonceAndUnicodeAreRejected() {
        val p = GroupNameCodec.reply(nonce,salt,"a")
        for (bad in listOf(p.copyOf(134),p.copyOf(136),p.copyOf().apply { this[0]=0 },
                p.copyOf().apply { this[70]=65 },p.copyOf().apply { this[134]=1 },
                p.copyOf().apply { this[6]=99 },p.copyOf().apply { this[71]=-1 })) {
            assertTrue(runCatching { GroupNameCodec.read(bad,nonce) }.isFailure)
        }
        for (bad in listOf("a\nb","x\u202ey","Group member","a".repeat(65)," a","b ")) {
            assertTrue(runCatching { GroupNameCodec.reply(nonce,salt,bad) }.isFailure)
        }
    }

    @Test fun explicitClearAndMultibyteLimit() {
        for (name in listOf("", "🌙".repeat(16))) {
            assertEquals(name,GroupNameCodec.read(GroupNameCodec.reply(nonce,salt,name),nonce))
        }
    }
}
