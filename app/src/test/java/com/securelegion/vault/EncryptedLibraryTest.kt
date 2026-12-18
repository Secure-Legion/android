package com.securelegion.vault

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.*
import kotlinx.coroutines.runBlocking

class EncryptedLibraryTest {
    @get:Rule val temp = TemporaryFolder()
    private val key = LibraryCrypto.random(32)
    private val binding = LibraryCrypto.random(32)
    private fun library() = EncryptedLibrary(temp.root,binding,key.copyOf())

    @Test fun passwordValidation() {
        assertFalse(LibraryCrypto.validPassword("x".repeat(11)))
        assertTrue(LibraryCrypto.validPassword("x".repeat(12)))
        assertTrue(LibraryCrypto.validPassword("🔒".repeat(256)))
        assertFalse(LibraryCrypto.validPassword("🔒".repeat(257)))
        assertFalse(LibraryCrypto.validPassword(" ".repeat(12)))
        assertFalse(LibraryCrypto.validPassword("a".repeat(12) + 0.toChar()))
    }

    @Test fun rangesLimitsAndDuplicateRetries() = runBlocking {
        val library = library()
        val bytes = LibraryCrypto.random(EncryptedLibrary.BLOCK*2+17)
        for (mime in listOf("video/mp4","video/quicktime","video/x-m4v")) assertEquals(1_000_000_000L,EncryptedLibrary.limit(mime))
        assertEquals(10_485_760L,EncryptedLibrary.limit("image/gif"))
        val item = library.copy("image","image/jpeg",bytes.inputStream(),bytes.size.toLong(),"legacy/1")!!
        assertNull(library.copy("again","image/jpeg",bytes.inputStream(),origin="legacy/1"))
        for (pos in listOf(0,1,524280,524288,bytes.size-2,bytes.size)) {
            val out = ByteArray(64)
            val count = library.readAt(item,pos.toLong(),out,3,61)
            if (pos == bytes.size) assertEquals(-1,count)
            else assertArrayEquals(bytes.copyOfRange(pos,pos+count),out.copyOfRange(3,3+count))
        }
        val out = ByteArrayOutputStream()
        library.export(item,out)
        assertArrayEquals(bytes,out.toByteArray())
        assertEquals(listOf(item),library.entries())
        library.close()
        assertTrue(runCatching { library.readAt(item,0,ByteArray(1),0,1) }.isFailure)
    }

    @Test fun failedImportAndCancelledCommitDoNotPublish() = runBlocking {
        val library = library()
        val bytes = ByteArray(57)
        for (size in listOf(0L,12L,58L,10_485_761L)) {
            assertTrue(runCatching { library.copy("x","audio/mp4",bytes.inputStream(),size) }.isFailure)
        }
        assertTrue(runCatching { library.copy("x","video/mp4",bytes.inputStream(),1_000_000_001L) }.isFailure)
        assertTrue(runCatching { library.copy("x","image/png",bytes.inputStream()) { error("expired") } }.isFailure)
        assertTrue(runCatching { library.copy("x","image/png",bytes.inputStream()) { library.close(); it() } }.isFailure)
        assertTrue(temp.root.listFiles()!!.isEmpty())
    }

    @Test fun tamperReorderAndTruncation() = runBlocking {
        val library = library()
        val bytes = LibraryCrypto.random(EncryptedLibrary.BLOCK * 2)
        val file = library.copy("a","video/mp4",bytes.inputStream())!!
        val folder = File(temp.root,file.id.toString())
        val data = File(folder,"data")
        val sealed = data.readBytes()
        val half = sealed.size/2
        data.writeBytes(sealed.copyOfRange(half,2*half) + sealed.copyOfRange(0,half))
        assertTrue(runCatching { library.export(file,ByteArrayOutputStream()) }.isFailure)
        data.writeBytes(sealed.copyOf(sealed.size-1))
        assertTrue(runCatching { library.entries() }.isFailure)
        data.writeBytes(sealed)
        assertTrue(runCatching { EncryptedLibrary(temp.root,ByteArray(32),key).entries() }.isFailure)
        val meta = File(folder,"index")
        val b = meta.readBytes()
        b[22]++
        meta.writeBytes(b)
        assertTrue(runCatching { library.entries() }.isFailure)
    }
}
