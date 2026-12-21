package com.securelegion.models

import org.junit.Assert.*
import org.junit.Test

class FriendInviteQrTest {
    private val address = "a".repeat(56) + ".onion"
    private val token = "0123456789abcdef".repeat(2)

    @Test fun profileAndSharedCodesCarryBothCredentials() {
        val qr = requireNotNull(FriendInviteQr.encode("exp@home",address,"0123456789",token,1234))
        assertEquals("sl1:exp@home@$address@0123456789@exp1234@tok$token",qr)
        for (text in listOf(qr,qr.removePrefix("sl1:"))) {
            val result = FriendInviteQr.parse(" $text\n",1233)
            assertEquals("exp@home",result.username)
            assertEquals(address,result.onion)
            assertEquals("0123456789",result.pin)
            assertEquals(token,result.token)
        }
    }

    @Test fun formattedPinAndNoExpiry() {
        val qr = FriendInviteQr.parse("sl1:$address@012-345-6789@tok$token")
        assertEquals("0123456789",qr.pin)
        assertNull(qr.username)
        assertNull(qr.expiresAt)
    }

    @Test fun rejectIncompleteAndUnrelatedCodes() {
        assertNull(FriendInviteQr.encode("name",address,null,token,0))
        for (value in listOf("", "https://example.org", address, "$address@tok$token",
            "$address@0123456789", "$address@123456@tok$token", "sl2:$address@0123456789@tok$token",
            "$address@0123456789@tok" + "z".repeat(32), "invalid.onion@0123456789@tok$token")) {
            assertThrows(FriendInviteQr.Invalid::class.java) { FriendInviteQr.parse(value) }
        }
    }

    @Test fun rejectExpiredOrMalformedTimestamps() {
        for (expiry in listOf("999","1000","bad","-1")) {
            assertThrows(FriendInviteQr.Invalid::class.java) {
                FriendInviteQr.parse("sl1:name@$address@0123456789@exp$expiry@tok$token",1000)
            }
        }
    }
}
