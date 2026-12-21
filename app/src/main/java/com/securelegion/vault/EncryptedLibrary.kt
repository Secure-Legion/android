package com.securelegion.vault

import java.io.*
import java.nio.ByteBuffer
import java.util.UUID
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

internal data class VaultFile(val id: UUID, val name: String, val mime: String, val length: Long, val origin: String)

internal class EncryptedLibrary(
    private val dir: File, private val binding: ByteArray, private val key: ByteArray,
    private val valid: () -> Boolean = { true }
) : Closeable {
    companion object {
        const val BLOCK = 512 * 1024
        const val OTHER = 10_485_760L
        const val MOVIE = 1_000_000_000L
        private const val EXTRA = 28
        private val writer = Mutex()
        fun limit(mime: String) = when (mime.lowercase()) {
            "video/mp4", "video/quicktime", "video/x-m4v", "video/m4v" -> MOVIE
            else -> OTHER
        }
    }

    @Volatile private var closed = false
    @Volatile private var input: InputStream? = null
    fun checkSession() = check(!closed && valid())
    override fun close() {
        synchronized(key) {
            closed = true
            key.fill(0)
        }
        input?.let { stream -> Thread { runCatching { stream.close() } }.start() }
    }
    private fun context(id: UUID) = binding + ByteBuffer.allocate(16)
        .putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()
    private fun secret(id: UUID, purpose: String) = synchronized(key) {
        checkSession()
        LibraryCrypto.aes(LibraryCrypto.derive(key,context(id),("Secure.Vault.v1." + purpose).toByteArray()))
    }
    private fun aad(id: UUID, index: Int, size: Int) =
        context(id) + ByteBuffer.allocate(8).putInt(index).putInt(size).array()
    private fun metadata(folder: File,id: UUID): VaultFile {
        val header = File(folder,"index")
        check(header.length() in 28L..4096L)
        val bytes = LibraryCrypto.open(secret(id,"metadata"),context(id),header.readBytes())
        try {
            val data = DataInputStream(bytes.inputStream())
            check(data.readInt() == 1)
            val item = VaultFile(id,data.readUTF(),data.readUTF(),data.readLong(),data.readUTF())
            check(data.available() == 0 && item.length in 1..limit(item.mime))
            checkSize(folder,item)
            return item
        } finally { bytes.fill(0) }
    }
    private fun checkSize(folder: File,item: VaultFile) {
        val blocks = (item.length + BLOCK - 1) / BLOCK
        check(File(folder,"data").length() == item.length + EXTRA * blocks)
    }

    suspend fun recover() = writer.withLock {
        checkSession()
        dir.listFiles()?.filter { it.name.startsWith(".part-") &&
            runCatching { UUID.fromString(it.name.removePrefix(".part-")) }.isSuccess
        }?.forEach { it.deleteRecursively() }
    }
    fun entries(): List<VaultFile> {
        checkSession()
        return checkNotNull(dir.listFiles()).filter { it.isDirectory && !it.name.startsWith(".") }
            .sortedByDescending { it.lastModified() }.map { metadata(it,UUID.fromString(it.name)) }
    }

    /** The publisher can recheck the original record and rename inside one Room transaction. */
    suspend fun copy(name: String, mime: String, source: InputStream, expected: Long = -1,
                     origin: String = "", publish: suspend (() -> Unit) -> Unit = { it() }): VaultFile? =
        writer.withLock {
            checkSession()
            val max = limit(mime)
            require(expected == -1L || expected in 1..max)
            val token = originToken(origin)
            if (token.isNotEmpty() && entries().any { it.origin == token }) return@withLock null
            val id = UUID.randomUUID()
            val stage = File(dir,".part-$id")
            val target = File(dir,id.toString())
            check(stage.mkdir())
            input = source
            val buffer = ByteArray(BLOCK)
            try {
                val dataKey = secret(id,"block")
                var length = 0L
                var index = 0
                FileOutputStream(File(stage,"data")).use { out ->
                    while (true) {
                        var n = 0
                        while (n < BLOCK) {
                            checkSession()
                            val next = source.read(buffer,n,minOf(BLOCK - n,(max - length - n + 1).toInt()))
                            if (next < 0) break
                            check(next > 0)
                            n += next
                            require(length + n <= max)
                        }
                        if (n == 0) break
                        val plain = if (n == BLOCK) buffer else buffer.copyOf(n)
                        try { out.write(LibraryCrypto.seal(dataKey,aad(id,index++,n),plain)) }
                        finally { plain.fill(0) }
                        length += n
                        if (n < BLOCK) break
                    }
                    check(length > 0 && (expected == -1L || length == expected))
                    out.fd.sync()
                }
                val clean = name.filter { !it.isISOControl() && it != '/' && it != '\\' }
                    .trim().trim('.').take(180).ifBlank { "Document" }
                val item = VaultFile(id,clean,mime.take(100),length,token)
                val meta = ByteArrayOutputStream().apply {
                    DataOutputStream(this).use {
                        it.writeInt(1); it.writeUTF(clean); it.writeUTF(item.mime); it.writeLong(length); it.writeUTF(token)
                    }
                }.toByteArray()
                try {
                    FileOutputStream(File(stage,"index")).use {
                        it.write(LibraryCrypto.seal(secret(id,"metadata"),context(id),meta))
                        it.fd.sync()
                    }
                } finally { meta.fill(0) }
                check(metadata(stage,id) == item)
                visit(stage,item,0,length) { _,_,_ -> }
                publish {
                    synchronized(key) {
                        checkSession()
                        check(!target.exists() && stage.renameTo(target))
                    }
                }
                item
            } finally {
                input = null
                buffer.fill(0)
                if (stage.exists()) stage.deleteRecursively()
            }
        }

    fun originToken(origin: String) =
        if (origin.isBlank()) "" else LibraryCrypto.hex(LibraryCrypto.hash(binding + origin.toByteArray()))

    private fun visit(folder: File, item: VaultFile, start: Long, count: Long,
                      consume: (ByteArray, Int, Int) -> Unit) {
        checkSession()
        checkSize(folder,item)
        val blockKey = secret(item.id,"block")
        RandomAccessFile(File(folder,"data"),"r").use { file ->
            var cursor = start
            while (cursor < start + count) {
                checkSession()
                val index = (cursor / BLOCK).toInt()
                val skip = (cursor % BLOCK).toInt()
                val n = minOf(BLOCK.toLong(),item.length - index.toLong()*BLOCK).toInt()
                file.seek(index.toLong() * (BLOCK + EXTRA))
                val encrypted = ByteArray(n + EXTRA).also { file.readFully(it) }
                val block = LibraryCrypto.open(blockKey,aad(item.id,index,n),encrypted)
                try {
                    val take = minOf((n - skip).toLong(),start + count - cursor).toInt()
                    checkSession()
                    consume(block,skip,take)
                    cursor += take
                } finally { block.fill(0) }
            }
        }
        checkSession()
    }
    fun readAt(item: VaultFile, start: Long, dest: ByteArray, offset: Int, size: Int): Int {
        checkSession()
        require(start >= 0 && size >= 0 && offset >= 0 && offset <= dest.size - size)
        if (size == 0) return 0
        if (start >= item.length) return -1
        val count = minOf(size.toLong(),item.length - start)
        var at = offset
        visit(File(dir,item.id.toString()),item,start,count) { data, skip, n ->
            data.copyInto(dest,at,skip,skip+n)
            at += n
        }
        return at - offset
    }
    fun export(item: VaultFile, output: OutputStream) {
        val folder = File(dir,item.id.toString())
        check(metadata(folder,item.id) == item)
        visit(folder,item,0,item.length) { _,_,_ -> }
        visit(folder,item,0,item.length) { data, skip, n -> output.write(data,skip,n) }
    }
}
