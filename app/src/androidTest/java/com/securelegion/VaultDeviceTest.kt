package com.securelegion

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.RustBridge
import com.securelegion.vault.*
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.*
import org.bouncycastle.pqc.crypto.mlkem.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import kotlinx.coroutines.runBlocking

@RunWith(AndroidJUnit4::class)
class VaultDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private fun hex(value: String) = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    @Test fun publishedAnswers() {
        val actual = LibraryCrypto.derive(ByteArray(22){11},ByteArray(13){it.toByte()},ByteArray(10){(240+it).toByte()})
        assertArrayEquals(hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"),actual)
        val gcm = hex("000000000000000000000000cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919")
        assertArrayEquals(ByteArray(16),LibraryCrypto.open(LibraryCrypto.aes(ByteArray(32)),byteArrayOf(),gcm))
    }

    @Test fun independentHybrid() {
        val pair = RustBridge.generateHybridKEMKeypairFromSeed(ByteArray(32) { it.toByte() })
        val enc = RustBridge.hybridEncapsulate(pair.copyOfRange(0,32),pair.copyOfRange(64,1632))
        val x = ByteArray(32)
        X25519PrivateKeyParameters(pair,32).generateSecret(X25519PublicKeyParameters(enc,64),x,0)
        val kem = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_1024,pair.copyOfRange(1632,4800))
        val pq = MLKEMExtractor(kem).extractSecret(enc.copyOfRange(96,1664))
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(x + pq,null,"SecureLegion-Hybrid-KEM-v2".toByteArray()))
        val expected = ByteArray(64)
        hkdf.generateBytes(expected,0,64)
        assertArrayEquals(expected,enc.copyOfRange(0,64))
    }

    @Test fun passwordRewrapWrongAccountAndTamper() {
        val dir = File(context.noBackupFilesDir,UUID.randomUUID().toString())
        val binding = LibraryCrypto.random(32)
        val key = LibraryCrypto.aes(LibraryCrypto.random(32))
        try {
            val envelope = LibraryEnvelope(dir,binding,key)
            val password = UUID.randomUUID().toString()
            val secret = envelope.create(null) { true }
            assertFalse(LibraryEnvelope.requiresPassword(dir))
            assertTrue(runCatching { envelope.create(null) { true } }.isFailure)
            assertTrue(runCatching { LibraryEnvelope(dir,ByteArray(32),key).unlock(null) }.isFailure)
            assertTrue(runCatching { LibraryEnvelope(dir,binding,LibraryCrypto.aes(ByteArray(32))).unlock(null) }.isFailure)
            envelope.change(null,password) { true }
            assertTrue(LibraryEnvelope.requiresPassword(dir))
            assertTrue(runCatching { envelope.unlock(password + "!") }.isFailure)
            assertTrue(runCatching { envelope.change(password,null) { false } }.isFailure)
            assertArrayEquals(secret,envelope.unlock(password))
            envelope.change(password,null) { true }
            assertArrayEquals(secret,envelope.unlock(null))
            val file = File(dir,"library.v1")
            val bytes = file.readBytes()
            bytes[120]++
            file.writeBytes(bytes)
            assertTrue(runCatching { envelope.unlock(null) }.isFailure)
            assertArrayEquals(bytes,file.readBytes())
        } finally { dir.deleteRecursively() }
    }

    @Test fun blockBoundariesAndRevoke() = runBlocking {
        val dir = File(context.noBackupFilesDir,UUID.randomUUID().toString())
        check(dir.mkdir())
        val library = EncryptedLibrary(dir,LibraryCrypto.random(32),LibraryCrypto.random(32))
        try {
            val data = LibraryCrypto.random(EncryptedLibrary.BLOCK*2+83)
            for (mime in listOf("video/mp4","video/quicktime","video/x-m4v")) {
                val item = library.copy("Movie",mime,data.inputStream(),data.size.toLong())!!
                val source = LibraryMediaSource(library,item)
                val out = ByteArray(181)
                assertEquals(181,source.readAt(524220,out,0,181))
                assertArrayEquals(data.copyOfRange(524220,524401),out)
                assertEquals(2,source.readAt(data.size-2L,out,0,out.size))
                source.close()
            }
            val item = library.entries().first()
            val file = File(dir,item.id.toString()+"/data")
            java.io.RandomAccessFile(file,"rw").use { it.seek(11); it.write(1 xor it.read().also { itRead -> it.seek(11) }) }
            assertTrue(runCatching { library.readAt(item,0,ByteArray(1),0,1) }.isFailure)
            library.close()
            assertTrue(runCatching { library.entries() }.isFailure)
        } finally { library.close(); dir.deleteRecursively() }
    }
}
