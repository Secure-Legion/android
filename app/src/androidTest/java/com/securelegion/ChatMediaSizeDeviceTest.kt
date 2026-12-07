package com.securelegion

import android.app.Activity
import android.content.ContentValues
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import android.os.Environment
import android.os.SystemClock
import android.provider.MediaStore
import android.util.Base64
import android.view.View
import androidx.core.content.FileProvider
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.utils.ChatPhoto
import com.shakster.gifkt.GifEncoder
import kotlinx.coroutines.runBlocking
import kotlinx.io.asSink
import kotlinx.io.buffered
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import pl.droidsonroids.gif.GifAnimationMetaData
import pl.droidsonroids.gif.GifDecoder
import pl.droidsonroids.gif.InputSource
import java.io.File
import java.util.Random
import kotlin.time.Duration.Companion.milliseconds

@RunWith(AndroidJUnit4::class)
class ChatMediaSizeDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun oversizedGalleryGifReturnsAnAnimatedAttachment() {
        val original = File.createTempFile("gallery-", ".gif", context.cacheDir)
        try {
            val random = Random(55)
            val palette = IntArray(64) { Color.rgb(it / 16 * 85, it / 4 % 4 * 85, it % 4 * 85) }
            val pixels = IntArray(240 * 160)
            original.outputStream().use { stream ->
                GifEncoder(stream.asSink().buffered(), loopCount = 2, maxColors = 64).use { encoder ->
                    while (original.length() < 5_031_758) {
                        for (i in pixels.indices) pixels[i] = palette[random.nextInt(palette.size)]
                        encoder.writeFrame(pixels, 240, 160, 60.milliseconds)
                    }
                }
            }
            exportFixture("busy.gif", original)
            val resolver = context.contentResolver
            val values = ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, original.name)
                put(MediaStore.Images.Media.MIME_TYPE, "image/gif")
                put(MediaStore.Images.Media.IS_PENDING, 1)
            }
            val uri = requireNotNull(resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values))
            try {
                requireNotNull(resolver.openOutputStream(uri)).use { out -> original.inputStream().use { it.copyTo(out) } }
                values.clear()
                values.put(MediaStore.Images.Media.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
                val source = GifAnimationMetaData(original)
                val result = confirmedPreview(uri)
                try {
                    val sent = GifAnimationMetaData(result)
                    assertTrue(result.length() in 1..ChatPhoto.RESIZE_TARGET_BYTES.toLong())
                    assertTrue("GIF should still animate", sent.numberOfFrames > 1)
                    assertEquals(source.numberOfFrames, sent.numberOfFrames)
                    assertEquals(source.loopCount, sent.loopCount)
                    assertEquals(source.duration, sent.duration)
                    assertTrue(sent.width < source.width || sent.numberOfFrames < source.numberOfFrames)
                    android.util.Log.i("ChatMediaSizeTest", "GIF ${original.length()} -> ${result.length()} bytes, " +
                        "${source.numberOfFrames} -> ${sent.numberOfFrames} frames, ${sent.duration} ms")
                } finally { result.delete() }
            } finally { resolver.delete(uri, null, null) }
        } finally { original.delete() }
    }

    @Test fun gifTransparencyAndVariableDelaysSurvivePreparation() = runBlocking {
        // Independent three-frame GIF with disposal-to-background, transparency and finite looping.
        val gif = Base64.decode("R0lGODlhGAAQAIEAAAAAAP8AAAAAAAAAACH/C05FVFNDQVBFMi4wAwECAAAh+QQJCAAAACwAAAAAGAAQAAAIPAABCBxIsKDBgwgTKlyoMIDDhxAjBkAoseJDihYrYswYcSPHiwc/dgwpEqTBkiYLonToUSTDlzBjyjQYEAAh+QQJDAAAACwFAAMADwAKAIEAAAAAgAAAAAAAAAAIFgADCBxIsKDBgwgTKlzIsKHDhxAdBgQAIfkECRQAAAAsBgADAA4ACgCBAAAAAAD/AAAAAAAACBYAAwgcSLCgwYMIEypcyLChw4cQCQYEADs=", Base64.DEFAULT)
        val file = File.createTempFile("timing-", ".gif", context.cacheDir)
        try {
            file.writeBytes(gif)
            assertArrayEquals(gif, ChatPhoto.prepare(file))
            // A legal comment extension makes the original exceed the test's transport budget.
            file.outputStream().use { out ->
                out.write(gif, 0, gif.size - 1)
                out.write(byteArrayOf(0x21, 0xfe.toByte()))
                repeat(32) { out.write(255); out.write(ByteArray(255)) }
                out.write(0)
                out.write(0x3b)
            }
            val prepared = ChatPhoto.prepare(file, 4096)
            assertTrue(prepared.size <= 4096)
            val decoded = GifDecoder(InputSource.ByteArraySource(prepared))
            val bitmap = Bitmap.createBitmap(decoded.width, decoded.height, Bitmap.Config.ARGB_8888)
            try {
                assertEquals(3, decoded.numberOfFrames)
                assertEquals(3, decoded.loopCount)
                assertEquals(listOf(80, 120, 200), (0..2).map { decoded.getFrameDuration(it) })
                for (i in 0..2) {
                    decoded.seekToFrame(i, bitmap)
                    assertEquals(0, Color.alpha(bitmap.getPixel(0, 0)))
                    val center = bitmap.getPixel(bitmap.width / 2, bitmap.height / 2)
                    assertEquals(listOf(Color.RED, Color.rgb(0, 128, 0), Color.BLUE)[i], center)
                }
            } finally { bitmap.recycle(); decoded.recycle() }
        } finally { file.delete() }
    }

    @Test fun cameraPhotoResizesWithinBudgetAndKeepsOriginal(): Unit = runBlocking {
        val folder = requireNotNull(context.getExternalFilesDir(Environment.DIRECTORY_PICTURES))
        val photo = File.createTempFile("capture-", ".jpg", folder)
        try {
            val bitmap = Bitmap.createBitmap(3200, 2400, Bitmap.Config.ARGB_8888)
            val row = IntArray(bitmap.width)
            val random = Random(54)
            try {
                for (y in 0 until bitmap.height) {
                    for (x in row.indices) row[x] = random.nextInt() or Color.BLACK
                    bitmap.setPixels(row, 0, row.size, 0, y, row.size, 1)
                }
                photo.outputStream().use { assertTrue(bitmap.compress(Bitmap.CompressFormat.JPEG, 97, it)) }
            } finally { bitmap.recycle() }
            val originalSize = photo.length()
            exportFixture("camera.jpg", photo)
            assertTrue(originalSize > ChatPhoto.MAX_BYTES)
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", photo)
            val result = confirmedPreview(uri)
            try {
                assertTrue(result.length() in 1..ChatPhoto.RESIZE_TARGET_BYTES.toLong())
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeFile(result.path, bounds)
                assertEquals("image/jpeg", bounds.outMimeType)
                val smaller = ChatPhoto.prepare(photo, 32_768)
                assertTrue(smaller.size in 1..32_768)
                val compact = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(smaller, 0, smaller.size, compact)
                assertTrue(compact.outWidth in 1 until bounds.outWidth)
                assertEquals(originalSize, photo.length())
                android.util.Log.i("ChatMediaSizeTest", "Camera JPEG $originalSize -> ${result.length()} bytes")
            } finally { result.delete() }
        } finally { photo.delete() }
    }

    @Test fun exactIosGifLimitPassesUnchangedAndOneExtraByteResizes() = runBlocking {
        val file = File.createTempFile("limit-", ".gif", context.cacheDir)
        try {
            val boundary = sizedAnimatedGif(4_194_304)
            file.writeBytes(boundary)
            exportFixture("at-limit.gif", file)
            assertArrayEquals(boundary, ChatPhoto.prepare(file))
            file.writeBytes(sizedAnimatedGif(4_194_305))
            exportFixture("one-byte-over.gif", file)
            val prepared = ChatPhoto.prepare(file)
            val original = GifAnimationMetaData(file)
            val sent = GifAnimationMetaData(prepared)
            assertTrue(prepared.size in 1..3_900_000)
            assertEquals(original.numberOfFrames, sent.numberOfFrames)
            assertEquals(original.duration, sent.duration)
            assertEquals(original.loopCount, sent.loopCount)
            assertEquals(4_194_305L, file.length())
        } finally { file.delete() }
    }

    private fun exportFixture(name: String, file: File) {
        if (InstrumentationRegistry.getArguments().getString("exportMediaFixtures") == "yes") {
            val directory = File(context.cacheDir, "media-qa").apply { mkdirs() }
            file.copyTo(File(directory, name), overwrite = true)
        }
    }

    private fun confirmedPreview(uri: Uri): File {
        val intent = ImagePreviewActivity.createIntent(context, uri)
        return ActivityScenario.launchActivityForResult<ImagePreviewActivity>(intent).use { screen ->
            val readyBy = SystemClock.uptimeMillis() + 10_000
            var confirmed = false
            while (!confirmed && SystemClock.uptimeMillis() < readyBy) {
                screen.onActivity {
                    val send = it.findViewById<View>(R.id.btnSend)
                    if (send.isEnabled && it.hasWindowFocus()) confirmed = send.performClick()
                }
                if (!confirmed) SystemClock.sleep(50)
            }
            assertTrue("Preview must accept an explicit Send", confirmed)
            val finishBy = SystemClock.uptimeMillis() + 90_000
            while (screen.state != Lifecycle.State.DESTROYED && SystemClock.uptimeMillis() < finishBy) {
                SystemClock.sleep(100)
            }
            assertEquals(Lifecycle.State.DESTROYED, screen.state)
            val result = screen.result
            assertEquals(Activity.RESULT_OK, result.resultCode)
            requireNotNull(ImagePreviewActivity.resultFile(context, result.resultData))
        }
    }
}

/** A real two-frame GIF with legal comment blocks filling the exact boundary. */
internal fun sizedAnimatedGif(size: Int): ByteArray {
    val gif = Base64.decode("R0lGODlhBgAGAIEAAP8AAAAAAAAAAAAAACH/C05FVFNDQVBFMi4wAwECAAAh+QQACAAAACwAAAAABgAGAAAIDAABCBxIsKDBgwgDAgAh+QQBDAABACwAAAAABgAGAIEAAP8AAAAAAAAAAAAIDAABCBxIsKDBgwgDAgA7", Base64.DEFAULT)
    val result = ByteArray(size)
    gif.copyInto(result, endIndex = gif.lastIndex)
    var pos = gif.lastIndex
    result[pos++] = 0x21
    result[pos++] = 0xfe.toByte()
    val block = ByteArray(255).also { Random(56).nextBytes(it) }
    var index = 0
    while (pos < size - 2) {
        val remaining = size - 2 - pos
        val count = if (remaining == 257) 254 else minOf(255, remaining - 1)
        require(count > 0)
        result[pos++] = count.toByte()
        block[0] = index.toByte()
        block[1] = (index++ ushr 8).toByte()
        block.copyInto(result, pos, 0, count)
        pos += count
    }
    result[pos++] = 0
    result[pos] = 0x3b
    return result
}
