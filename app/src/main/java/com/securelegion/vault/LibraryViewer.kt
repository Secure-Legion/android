package com.securelegion.vault

import android.app.Dialog
import android.graphics.BitmapFactory
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.view.*
import android.widget.*
import androidx.lifecycle.lifecycleScope
import com.securelegion.LibraryActivity
import com.securelegion.design.*
import kotlinx.coroutines.*
import java.io.IOException

internal class LibraryMediaSource(private val library: EncryptedLibrary, private val item: VaultFile) : MediaDataSource() {
    @Volatile private var closed = false
    override fun getSize() = item.length
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        try {
            check(!closed)
            return library.readAt(item,position,buffer,offset,size)
        } catch (e: Exception) { throw IOException("Media unavailable",e) }
    }
    override fun close() { closed = true }
}

internal class LibraryViewer(private val activity: LibraryActivity, private val library: EncryptedLibrary,
                             private val item: VaultFile, private val touch: () -> Unit) {
    private var media: MediaPlayer? = null
    private var job: Job? = null
    private val dialog = object : Dialog(activity) {
        override fun dispatchTouchEvent(event: MotionEvent): Boolean {
            touch()
            return super.dispatchTouchEvent(event)
        }
        override fun dispatchKeyEvent(event: KeyEvent): Boolean {
            touch()
            return super.dispatchKeyEvent(event)
        }
    }
    fun close() {
        job?.cancel()
        media?.release()
        media = null
        dialog.dismiss()
    }

    fun open(): Unit = with(Design(activity)) {
        val body = column().apply { setPadding(d(12),d(12),d(12),d(12)); setBackgroundColor(panel) }
        val status = text(item.name,16,true)
        fun unavailable() { status.text = "Preview unavailable. You can export a copy." }
        body.line(status)
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        dialog.setContentView(body)
        dialog.setOnDismissListener { close() }
        dialog.show()
        dialog.window?.setLayout(WindowManager.LayoutParams.MATCH_PARENT,WindowManager.LayoutParams.WRAP_CONTENT)
        if (item.mime.startsWith("image/")) {
            val image = ImageView(ctx).apply { adjustViewBounds = true; maxHeight = ctx.resources.displayMetrics.heightPixels / 2 }
            body.line(image)
            job = activity.lifecycleScope.launch {
                try {
                    val bitmap = withContext(Dispatchers.IO) {
                        check(item.length <= EncryptedLibrary.OTHER)
                        val bytes = ByteArray(item.length.toInt())
                        try {
                            library.readAt(item,0,bytes,0,bytes.size)
                            val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                            BitmapFactory.decodeByteArray(bytes,0,bytes.size,options)
                            val max = maxOf(options.outWidth,options.outHeight)
                            while (max / options.inSampleSize.coerceAtLeast(1) > 2048)
                                options.inSampleSize = options.inSampleSize.coerceAtLeast(1)*2
                            options.inJustDecodeBounds = false
                            checkNotNull(BitmapFactory.decodeByteArray(bytes,0,bytes.size,options))
                        } finally { bytes.fill(0) }
                    }
                    library.checkSession()
                    image.setImageBitmap(bitmap)
                } catch (_: Exception) { unavailable() }
            }
        } else {
            val play = action("Play") {
                media?.let { if (it.isPlaying) it.pause() else it.start() }
            }.apply { isEnabled = false }
            val seek = SeekBar(ctx).apply { isEnabled = false }
            fun prepare(holder: SurfaceHolder?) {
                try {
                    val player = MediaPlayer()
                    media = player
                    player.setDataSource(LibraryMediaSource(library,item))
                    if (holder != null) player.setDisplay(holder)
                    player.setOnErrorListener { _,_,_ -> unavailable(); play.isEnabled = false; true }
                    player.setOnPreparedListener {
                        if (media !== it) return@setOnPreparedListener
                        play.isEnabled = true
                        seek.max = it.duration.coerceAtLeast(1)
                        seek.isEnabled = true
                        seek.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                            override fun onProgressChanged(bar: SeekBar, value: Int, fromUser: Boolean) {
                                if (fromUser) media?.seekTo(value)
                            }
                            override fun onStartTrackingTouch(bar: SeekBar) {}
                            override fun onStopTrackingTouch(bar: SeekBar) {}
                        })
                        job = activity.lifecycleScope.launch {
                            while (media === player && play.isEnabled) {
                                play.text = if (player.isPlaying) "Pause" else "Play"
                                if (!seek.isPressed) seek.progress = player.currentPosition
                                delay(250)
                            }
                        }
                    }
                    player.prepareAsync()
                } catch (_: Exception) { unavailable() }
            }
            if (item.mime.startsWith("video/")) {
                body.addView(SurfaceView(ctx).apply {
                    setSecure(true)
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) = prepare(holder)
                        override fun surfaceChanged(holder: SurfaceHolder,format: Int,w: Int,h: Int) {}
                        override fun surfaceDestroyed(holder: SurfaceHolder) { media?.release(); media = null }
                    })
                },-1,ctx.resources.displayMetrics.heightPixels / 3)
            } else prepare(null)
            body.line(seek)
            body.line(play)
        }
        body.line(action("Close") { close() })
    }
}
