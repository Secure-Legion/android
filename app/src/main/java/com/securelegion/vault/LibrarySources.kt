package com.securelegion.vault

import android.content.Context
import android.util.Base64
import androidx.room.withTransaction
import com.securelegion.crypto.KeyManager
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.dao.LibraryCandidate
import com.securelegion.database.entities.Message
import java.io.File
import kotlinx.coroutines.CancellationException

internal fun LibraryCandidate.accepts(row: Message?) = row != null &&
    row.selfDestructAt == null && row.selfDestructTtl == null && row.status != Message.STATUS_EXPIRED &&
    row.id == id && row.messageId == messageId && row.contactId == contactId && row.timestamp == timestamp &&
    row.messageType == messageType && messageType in setOf(Message.MESSAGE_TYPE_IMAGE,Message.MESSAGE_TYPE_VOICE)

internal class LibrarySources(private val context: Context, private val library: EncryptedLibrary) {
    private val keys = KeyManager.getInstance(context)
    private val db = SecureLegionDatabase.getInstance(context,keys.getDatabasePassphrase())
    private val messages = db.messageDao()

    suspend fun candidates(offset: Int) = messages.libraryCandidates(offset)

    private fun readMedia(type: String, data: String): ByteArray {
        val image = type == "image"
        if (image && !data.startsWith("/")) {
            require(data.length <= 15_000_000)
            return Base64.decode(data,Base64.DEFAULT)
        }
        val path = File(data).canonicalFile
        val parent = File(context.filesDir,if (image) "image_messages" else "voice_messages")
        require(path.parentFile == parent.canonicalFile && path.length() in 1..EncryptedLibrary.OTHER + 128)
        val bytes = path.readBytes()
        if (path.extension != "enc") return bytes
        return if (image) keys.decryptImageFile(bytes) else keys.decryptVoiceFile(bytes)
    }

    suspend fun copyChat(item: LibraryCandidate): Boolean {
        library.checkSession()
        val row = messages.getMessageById(item.id)
        check(item.accepts(row))
        val image = item.messageType == Message.MESSAGE_TYPE_IMAGE
        val data = if (image) messages.getAttachmentData(item.id) else row?.voiceFilePath
        val bytes = readMedia(item.messageType.lowercase(),checkNotNull(data))
        try {
            return library.copy(if (image) "Photo.jpg" else "Voice note.m4a",
                if (image) "image/jpeg" else "audio/mp4",bytes.inputStream(),bytes.size.toLong(),
                "chat/" + item.contactId + "/" + item.messageId) { publish ->
                db.withTransaction {
                    val latest = messages.getMessageById(item.id)
                    check(item.accepts(latest))
                    check(data == if (image) messages.getAttachmentData(item.id) else latest?.voiceFilePath)
                    publish()
                }
            } != null
        } finally { bytes.fill(0) }
    }

    private fun originalSource(id: String) = "original/" + id

    suspend fun hasUncopiedOriginals(items: List<VaultFile>): Boolean {
        library.checkSession()
        val ids = db.vaultItemDao().importCandidateIds()
        library.checkSession()
        if (ids.isEmpty()) return false
        val copied = items.mapTo(HashSet()) { it.origin }
        return ids.any { library.originToken(originalSource(it)) !in copied }
    }

    suspend fun copyOriginal(pin: String): String {
        check(VaultManager.verifyPin(context,pin))
        val items = db.vaultItemDao().fetchAll()
        var copied = 0
        var duplicate = 0
        for (item in items) {
            library.checkSession()
            try {
                val data = checkNotNull(item.data)
                val token = originalSource(item.id)
                val result = if (item.type == "file") {
                    val file = File(data).canonicalFile
                    require(listOf(context.filesDir,context.cacheDir).any { file.startsWith(it.canonicalFile) })
                    file.inputStream().use { library.copy(item.fileName ?: file.name,
                        "application/octet-stream",it,file.length(),token) }
                } else {
                    require(item.type == "image" || item.type == "voice")
                    val image = item.type == "image"
                    val bytes = readMedia(item.type,data)
                    try {
                        library.copy(item.fileName ?: if (image) "Photo.jpg" else "Voice note.m4a",
                            if (image) "image/jpeg" else "audio/mp4",bytes.inputStream(),bytes.size.toLong(),token)
                    } finally { bytes.fill(0) }
                }
                if (result == null) duplicate++ else copied++
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { library.checkSession() }
        }
        return "$copied copied, $duplicate already present, " + (items.size - copied - duplicate) + " skipped. Originals kept."
    }
}
