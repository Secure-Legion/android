package com.securelegion.services

import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.time.Instant

/** A bounded release diagnostic. Only event names, UTC times and per-message fingerprints are stored. */
internal object ChatDeliveryTrace {
    enum class Event {
        QUEUED, RECEIVED, STORED, REPLAY, SESSION_NEEDED, RECEIVE_FAILED,
        SEND_STARTED, SEND_WRITTEN, SEND_RETRY, RECEIPT_WRITTEN, RECEIPT_RETRY, RECEIPT_ACCEPTED,
        NOTIFICATION_POSTED, CHAT_OPEN, MUTED, NOTIFICATIONS_DISABLED, NO_UNREAD_MESSAGE, NOTIFICATION_RETRY
    }
    enum class ListenerEvent { BUFFERING_WHILE_LOCKED, APP_UNLOCKED }

    private const val FILE_NAME = "chat-delivery.trace"
    private const val MAX_BYTES = 64 * 1024L

    fun record(directory: File, event: Event, messageId: String) {
        val digest = MessageDigest.getInstance("SHA-256").digest(messageId.toByteArray(Charsets.UTF_8))
        val reference = digest.take(4).joinToString("") { "%02x".format(it) }
        append(directory, "${event.name} ref=$reference")
    }

    fun record(directory: File, event: ListenerEvent) = append(directory, event.name)

    @Synchronized
    private fun append(directory: File, entry: String) {
        try {
            val file = File(directory, FILE_NAME)
            if (file.length() >= MAX_BYTES) {
                val previous = File(directory, "$FILE_NAME.previous")
                if (!file.renameTo(previous)) return
            }
            file.appendText("${Instant.now()} $entry\n")
        } catch (_: IOException) {
            // A full cache cannot block message delivery or delay its receipt.
        }
    }

    @Synchronized
    fun snapshot(directory: File): String = buildString {
        for (name in listOf("$FILE_NAME.previous", FILE_NAME)) {
            val file = File(directory, name)
            try {
                if (file.isFile) append(file.readText())
            } catch (_: IOException) {
                // The OS can reclaim cache files during an export.
            }
        }
    }
}
