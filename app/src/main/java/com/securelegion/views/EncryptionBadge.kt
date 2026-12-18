package com.securelegion.views

import android.app.Dialog
import android.content.Context
import android.content.res.Configuration
import android.graphics.Canvas
import android.graphics.Paint
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ProgressBar
import androidx.core.view.isVisible
import com.securelegion.BaseActivity
import com.securelegion.R
import com.securelegion.database.dao.DirectStatus

internal val DirectStatus.title get() = when (this) {
    DirectStatus.VERIFIED -> R.string.pqe_verified
    DirectStatus.AWAITING -> R.string.pqe_awaiting
    DirectStatus.UNKNOWN -> R.string.pqe_unknown
    DirectStatus.MISSING -> R.string.pqe_missing
    DirectStatus.UNAVAILABLE -> R.string.pqe_unavailable
}

internal fun DirectStatus.detail(device: Boolean) = when (this) {
    DirectStatus.VERIFIED -> if (device) R.string.pqe_device_verified_detail else R.string.pqe_verified_detail
    DirectStatus.AWAITING -> if (device) R.string.pqe_device_waiting_detail else R.string.pqe_awaiting_detail
    DirectStatus.UNKNOWN -> R.string.pqe_unknown_detail
    DirectStatus.MISSING -> R.string.pqe_missing_detail
    DirectStatus.UNAVAILABLE -> if (device) R.string.pqe_device_unavailable_detail else R.string.pqe_unavailable_detail
}

internal val DirectStatus.textColor get() = when (this) {
    DirectStatus.VERIFIED -> R.color.pqe_verified_text
    DirectStatus.AWAITING -> R.color.pqe_awaiting_text
    DirectStatus.UNKNOWN -> R.color.pqe_unknown_text
    else -> R.color.pqe_neutral_text
}

internal fun Context.dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()

/** The same mark is used on both entry points, inside the panel and on report rows. */
internal class SessionMark(context: Context) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    var ring = 0
    var status = DirectStatus.MISSING
        set(value) { field = value; invalidate() }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        canvas.save()
        canvas.translate(width / 2f, height / 2f)
        val scale = minOf(resources.displayMetrics.density, minOf(width, height) / 31f)
        canvas.scale(scale, scale)
        paint.style = Paint.Style.FILL
        if (ring != 0) {
            paint.color = ring
            canvas.drawCircle(0f, 0f, 18.5f, paint)
        }
        paint.color = context.getColor(when (status) {
            DirectStatus.VERIFIED -> R.color.pqe_mint
            DirectStatus.AWAITING -> R.color.pqe_blue
            DirectStatus.UNKNOWN -> R.color.pqe_amber
            else -> R.color.pqe_gray
        })
        canvas.drawCircle(0f, 0f, 15.5f, paint)
        paint.color = context.getColor(R.color.pqe_ink)
        // Open shackle extends to the right, leaving clear space above the body.
        val open = status != DirectStatus.VERIFIED
        val x = if (open) 3.75f else 0f
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = 2.05f
        paint.strokeCap = Paint.Cap.ROUND
        canvas.drawArc(x - 3.45f, -6.8f, x + 3.45f, 0.1f, 180f, 180f, false, paint)
        canvas.drawLine(x - 3.45f, -3.35f, x - 3.45f, 0f, paint)
        if (!open) canvas.drawLine(3.45f, -3.35f, 3.45f, 0f, paint)
        paint.style = Paint.Style.FILL
        val offset = if (open) -1.5f else 0f
        canvas.drawRoundRect(offset - 5.8f, -1.2f, offset + 5.8f, 7.6f, 1.8f, 1.8f, paint)
        canvas.restore()
    }
}

class EncryptionBadge @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) :
    FrameLayout(context, attrs) {
    private val mark = SessionMark(context)
    private val loading = ProgressBar(context, null, android.R.attr.progressBarStyleSmall)
    private var observer: DirectSessionObserver? = null
    private var panel: Dialog? = null
    private var status: DirectStatus? = null
    private var pending = false
    private var device = false
    private var openAfterRefresh = false

    init {
        addView(mark, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT))
        addView(loading, LayoutParams(context.dp(26), context.dp(26), Gravity.CENTER))
        loading.importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        mark.importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        isFocusable = true
        setOnClickListener {
            if (status != null && panel?.isShowing != true) {
                openAfterRefresh = true
                observer?.retry()
            }
        }
    }

    override fun getAccessibilityClassName(): CharSequence = Button::class.java.name

    fun bind(owner: BaseActivity, contactId: Long, ringColor: Int) {
        mark.ring = context.getColor(ringColor)
        observe(owner, contactId.takeIf { it > 0 }, null)
    }

    internal fun bindLinked(owner: androidx.appcompat.app.AppCompatActivity, peer: String?) {
        mark.ring = context.getColor(R.color.header_bg)
        observe(owner, null, peer)
    }

    private fun observe(owner: androidx.appcompat.app.AppCompatActivity, id: Long?, peer: String?) {
        val previous = observer
        observer = null
        previous?.stop()
        render(SessionRead.Hidden)
        if (id == null && peer == null) return
        lateinit var next: DirectSessionObserver
        next = DirectSessionObserver(owner, id, { if (observer === next) render(it) }, peer)
        observer = next
        next.start()
    }

    private fun render(read: SessionRead) {
        val session = (read as? SessionRead.Ready)?.report?.contacts?.singleOrNull()
        val next = when (read) {
            SessionRead.Unavailable -> DirectStatus.UNAVAILABLE
            is SessionRead.Linked -> read.status
            else -> session?.status
        }
        val changing = session?.pending == true
        val deviceRoute = read is SessionRead.Linked || session?.deviceSession == true
        if (next != status || pending != changing || deviceRoute != device || next == null) dismissPanel()
        if (next == null && read != SessionRead.Loading) openAfterRefresh = false
        status = next
        pending = changing
        device = deviceRoute
        loading.isVisible = read == SessionRead.Loading
        mark.isVisible = next != null
        isVisible = next != null || loading.isVisible
        isClickable = next != null
        contentDescription = if (next == null) context.getString(R.string.pqe_loading) else {
            mark.status = next
            val title = context.getString(next.title)
            context.getString(R.string.pqe_accessibility,
                if (pending) context.getString(R.string.pqe_with_pending, title) else title)
        }
        if (openAfterRefresh && next != null && isAttachedToWindow) {
            openAfterRefresh = false
            panel = showSessionPanel(this, next, pending, device) { observer?.retry() }
        }
    }

    private fun dismissPanel() {
        panel?.dismiss()
        panel = null
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        dismissPanel()
        super.onConfigurationChanged(newConfig)
    }

    override fun onDetachedFromWindow() {
        openAfterRefresh = false
        dismissPanel()
        super.onDetachedFromWindow()
    }
}
