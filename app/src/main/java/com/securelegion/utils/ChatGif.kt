package com.securelegion.utils

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.Rect
import com.shakster.gifkt.GifEncoder
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import pl.droidsonroids.gif.GifAnimationMetaData
import pl.droidsonroids.gif.GifDecoder
import pl.droidsonroids.gif.GifOptions
import pl.droidsonroids.gif.InputSource
import java.io.File
import kotlin.math.roundToInt
import kotlin.math.sqrt
import kotlin.time.Duration.Companion.milliseconds

internal object ChatGif {
    suspend fun prepare(file: File, limit: Int): ByteArray {
        val metadata = GifAnimationMetaData(file)
        val longest = maxOf(metadata.width, metadata.height)
        require(metadata.numberOfFrames > 0 && minOf(metadata.width, metadata.height) > 0) { "Unreadable GIF" }
        if (file.length() <= limit && longest <= 8192) return file.readBytes()

        val target = minOf(limit, ChatPhoto.RESIZE_TARGET_BYTES)
        val ratio = sqrt(target.toDouble() / file.length())
        val firstEdge = (longest * minOf(1.0, ratio * 1.2)).roundToInt()
            .coerceIn(minOf(longest, 192), minOf(longest, 1920))
        var edge = firstEdge
        var frames = minOf(metadata.numberOfFrames, (target / 1024).coerceAtLeast(3))
        while (true) {
            encode(file, longest, edge, frames, target)?.let { return it }
            if (edge <= 96 && frames > 3) {
                frames = maxOf(3, (frames + 1) / 2)
            } else {
                check(edge > 1) { "Could not encode GIF" }
                val step = if (edge == firstEdge) ratio.coerceIn(0.6, 0.9) else 0.85
                edge = (edge * step).toInt().coerceAtLeast(1)
            }
        }
    }

    private suspend fun encode(file: File, longest: Int, edge: Int, frameCount: Int, limit: Int): ByteArray? {
        // Native subsampling bounds the decoder bitmap. Fractional scaling avoids throwing
        // away half the resolution when an animation is only slightly over budget.
        val options = GifOptions().apply { setInSampleSize(longest / edge) }
        val decoder = GifDecoder(InputSource.FileSource(file), options)
        try {
            val frame = Bitmap.createBitmap(decoder.width, decoder.height, Bitmap.Config.ARGB_8888)
            var scaled: Bitmap? = null
            try {
                val factor = minOf(1.0, edge.toDouble() / maxOf(frame.width, frame.height))
                val width = (frame.width * factor).roundToInt().coerceAtLeast(1)
                val height = (frame.height * factor).roundToInt().coerceAtLeast(1)
                if (width != frame.width || height != frame.height) {
                    scaled = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                }
                val canvas = scaled?.let { Canvas(it) }
                val bounds = Rect(0, 0, width, height)
                val paint = Paint(Paint.FILTER_BITMAP_FLAG).apply { xfermode = PorterDuffXfermode(PorterDuff.Mode.SRC) }
                val outputFrame = scaled ?: frame
                val pixels = IntArray(width * height)
                val output = Buffer()
                // The decoder counts total plays. The GIF extension stores additional repeats.
                val repeats = when (decoder.loopCount) { 0 -> 0; 1 -> -1; else -> decoder.loopCount - 1 }
                GifEncoder(output, loopCount = repeats, minimumFrameDurationCentiseconds = 1).use { encoder ->
                    val total = decoder.numberOfFrames
                    var index = 0
                    for (slot in 0 until frameCount) {
                        currentCoroutineContext().ensureActive()
                        val next = if (slot + 1 == frameCount) total
                            else ((slot + 1L) * (total - 1) / (frameCount - 1)).toInt()
                        var delayMs = 0L
                        for (i in index until next) delayMs += decoder.getFrameDuration(i)
                        decoder.seekToFrame(index, frame)
                        canvas?.drawBitmap(frame, null, bounds, paint)
                        outputFrame.getPixels(pixels, 0, width, 0, 0, width, height)
                        encoder.writeFrame(pixels, width, height, delayMs.milliseconds)
                        if (output.size > limit) return null
                        index = next
                    }
                }
                return if (output.size <= limit) output.readByteArray() else null
            } finally {
                scaled?.recycle()
                frame.recycle()
            }
        } finally { decoder.recycle() }
    }
}
