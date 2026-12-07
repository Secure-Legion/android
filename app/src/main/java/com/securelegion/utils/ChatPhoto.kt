package com.securelegion.utils

import android.content.Context
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.net.Uri
import java.io.ByteArrayOutputStream
import java.io.File
import kotlin.math.sqrt

internal object ChatPhoto {
    const val MAX_BYTES = 4 * 1024 * 1024
    const val RESIZE_TARGET_BYTES = 3_900_000

    fun preview(context: Context, uri: Uri): Bitmap =
        decode(ImageDecoder.createSource(context.contentResolver, uri), 2048, 2048)

    suspend fun prepare(file: File, limit: Int = MAX_BYTES): ByteArray {
        require(limit in 1..MAX_BYTES)
        val header = ByteArray(6)
        val gif = file.inputStream().use { it.read(header) == header.size } &&
            header.toString(Charsets.US_ASCII) in setOf("GIF87a", "GIF89a")
        if (gif) return ChatGif.prepare(file, limit)
        val target = if (file.length() > limit) minOf(limit, RESIZE_TARGET_BYTES) else limit
        var bitmap = decode(ImageDecoder.createSource(file), 1920, 1080)
        try {
            val output = ByteArrayOutputStream()
            while (true) {
                for (quality in intArrayOf(85, 70, 55)) {
                    output.reset()
                    check(bitmap.compress(Bitmap.CompressFormat.JPEG, quality, output)) { "Could not encode photo" }
                    if (output.size() <= target) return output.toByteArray()
                }
                check(bitmap.width > 1 || bitmap.height > 1) { "Could not encode photo" }
                val scale = (sqrt(target.toDouble() / output.size()) * 0.94).coerceAtMost(0.8)
                val smaller = Bitmap.createScaledBitmap(bitmap, (bitmap.width * scale).toInt().coerceAtLeast(1),
                    (bitmap.height * scale).toInt().coerceAtLeast(1), true)
                bitmap.recycle()
                bitmap = smaller
            }
        } finally {
            bitmap.recycle()
        }
    }

    private fun decode(source: ImageDecoder.Source, maxWidth: Int, maxHeight: Int): Bitmap =
        ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
            val size = info.size
            val scale = minOf(1.0, maxWidth.toDouble() / size.width, maxHeight.toDouble() / size.height)
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            decoder.setTargetSize((size.width * scale).toInt().coerceAtLeast(1),
                (size.height * scale).toInt().coerceAtLeast(1))
        }
}
