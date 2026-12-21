package com.securelegion.database

/** Pure decisions shared by the delegated chat and its JVM tests. */
internal object GroupReceiptRules {
    // A duplicate signed proof is harmless only when every byte matches.
    // This is a set union, not a substitute for native verification.
    fun mergeProofs(stored: List<ByteArray>, incoming: List<ByteArray>): List<ByteArray> {
        val byHash = LinkedHashMap<List<Byte>, ByteArray>()
        for (proof in stored.asSequence() + incoming.asSequence()) {
            require(proof.size == 134)
            val digest = proof.copyOfRange(6, 38).asList()
            val prior = byHash[digest]
            require(prior == null || prior.contentEquals(proof)) { "Conflicting group proofs" }
            byHash[digest] = proof
            require(byHash.size <= 4096)
        }
        return byHash.values.toList()
    }

    fun displayName(id: String, key: String, fallback: String, vararg choices: String?): String =
        choices.asSequence().filterNotNull().map { it.trim() }.firstOrNull { label ->
            label.isNotBlank() && !label.equals(fallback, true) &&
                !label.equals("Unknown", true) && listOf(id, key, id.take(8), key.take(8)).none {
                label.equals(it, ignoreCase = true)
            }
        } ?: fallback

    fun waiting(hash: String, receipts: Set<String>): Boolean = hash !in receipts

    fun stickerAsset(body: String): String? {
        if (!body.startsWith("[STICKER] ")) return null
        val path = body.removePrefix("[STICKER] ")
        return path.takeIf {
            (it.startsWith("stickers/") || it.startsWith("reactions/") || it.startsWith("gifs/")) &&
                ".." !in it && '\\' !in it && it.none(Char::isISOControl) &&
                it.substringAfterLast('.').lowercase() in setOf("gif", "json", "lottie")
        }
    }

    /** A device receipt never expands account coverage, even on a later account ACK. */
    data class Progress(val device: Set<String>, val account: Set<String>?)

    fun advance(device: Set<String>, account: Set<String>?, signedCoverage: Set<String>) =
        Progress(device + signedCoverage, account?.plus(signedCoverage))
}
