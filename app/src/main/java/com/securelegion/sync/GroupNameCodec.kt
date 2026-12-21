package com.securelegion.sync

import java.security.MessageDigest

/** Fixed length inside C2. The salt keeps a public bundle digest from exposing a name. */
internal object GroupNameCodec {
    private val magic = "SLGN01".toByteArray(Charsets.US_ASCII)
    private fun valid(s: String): Boolean =
        s.encodeToByteArray().size <= 64 && !s.startsWith(' ') && !s.endsWith(' ') &&
        !s.equals("Group member", true) && !s.equals("unknown", true) &&
        s.none { it.code in 0..31 || it.code in 127..159 || it.code == 173 ||
            it.code == 0x61c || it.code in 0x200b..0x200f || it.code in 0x2028..0x202e ||
            it.code in 0x2060..0x206f || it.code == 0xfeff || it.code == 0xfffd }

    fun query(nonce: ByteArray, requester: String, owner: String): ByteArray {
        require(nonce.size == 32)
        return magic + nonce + MessageDigest.getInstance("SHA-256")
            .digest((requester + "\n" + owner).encodeToByteArray())
    }

    fun reply(nonce: ByteArray, salt: ByteArray, name: String): ByteArray {
        require(nonce.size == 32 && salt.size == 32 && valid(name))
        val text = name.encodeToByteArray(throwOnInvalidSequence = true)
        return magic + nonce + salt + byteArrayOf(text.size.toByte()) + text.copyOf(64)
    }

    fun read(data: ByteArray, nonce: ByteArray): String {
        require(data.size == 135 && data.copyOfRange(0, 6).contentEquals(magic) &&
            data.copyOfRange(6, 38).contentEquals(nonce))
        val len = data[70].toInt()
        require(len in 0..64 && (71 + len until 135).all { data[it] == 0.toByte() })
        return data.decodeToString(71, 71 + len, true).also { require(valid(it)) }
    }
}
