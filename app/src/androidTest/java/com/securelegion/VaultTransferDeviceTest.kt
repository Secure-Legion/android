package com.securelegion

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.vault.*
import java.io.*
import java.util.UUID
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VaultTransferDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private fun disposableDir(): File {
        assumeTrue(context.packageName.endsWith(".pqtest"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        return File(context.noBackupFilesDir,UUID.randomUUID().toString()).apply { check(mkdir()) }
    }

    @Test fun maximumMovie() = runBlocking {
        val dir = disposableDir()
        val library = EncryptedLibrary(dir,LibraryCrypto.random(32),LibraryCrypto.random(32))
        val repeat = LibraryCrypto.random(EncryptedLibrary.BLOCK)
        val before = MessageDigest.getInstance("SHA-256")
        val after = MessageDigest.getInstance("SHA-256")
        val input = object : InputStream() {
            var remaining = EncryptedLibrary.MOVIE
            override fun read(): Int = error("Expected block reads")
            override fun read(buf: ByteArray, off: Int, len: Int): Int {
                if (remaining == 0L) return -1
                val n = minOf(len,remaining.toInt())
                repeat.copyInto(buf,off,0,n)
                before.update(buf,off,n)
                remaining -= n
                return n
            }
        }
        try {
            val item = library.copy("Maximum.mp4","video/mp4",input,EncryptedLibrary.MOVIE)!!
            val part = ByteArray(37)
            val pos = EncryptedLibrary.MOVIE - part.size
            assertEquals(part.size,library.readAt(item,pos,part,0,part.size))
            val start = (pos % repeat.size).toInt()
            assertArrayEquals(repeat.copyOfRange(start,start+part.size),part)
            library.export(item,object : OutputStream() {
                override fun write(b: Int) = error("Expected block writes")
                override fun write(b: ByteArray,off: Int,len: Int) { after.update(b,off,len) }
            })
            assertArrayEquals(before.digest(),after.digest())
        } finally { library.close(); dir.deleteRecursively() }
    }

    @Test fun mediaPlayback() = runBlocking {
        val dir = disposableDir()
        val library = EncryptedLibrary(dir,LibraryCrypto.random(32),LibraryCrypto.random(32))
        try {
            for ((extension,mime) in mapOf("mp4" to "video/mp4","mov" to "video/quicktime","m4v" to "video/x-m4v")) {
                val file = File(context.cacheDir,"fixture.$extension")
                assumeTrue(file.exists())
                val item = file.inputStream().use { library.copy(file.name,mime,it,file.length())!! }
                val player = android.media.MediaPlayer()
                try {
                    player.setDataSource(LibraryMediaSource(library,item))
                    player.prepare()
                    assertTrue(player.duration > 0)
                    val ready = java.util.concurrent.CountDownLatch(1)
                    player.setOnSeekCompleteListener { ready.countDown() }
                    player.start()
                    player.seekTo(player.duration / 2)
                    assertTrue(ready.await(10,java.util.concurrent.TimeUnit.SECONDS))
                    player.pause()
                } finally { player.release() }
            }
        } finally { library.close(); dir.deleteRecursively() }
    }
}
