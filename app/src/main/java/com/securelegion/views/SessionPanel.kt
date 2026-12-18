package com.securelegion.views

import android.app.Dialog
import android.content.Context
import android.graphics.Color
import android.graphics.Rect
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.Window
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.core.content.res.ResourcesCompat
import androidx.core.graphics.ColorUtils
import com.securelegion.R
import com.securelegion.database.dao.DirectStatus

internal fun Context.rounded(color: Int, radius: Int = 18) = GradientDrawable().apply {
    setColor(color)
    cornerRadius = dp(radius).toFloat()
}

internal fun Context.sessionText(size: Int, bold: Boolean = false, color: Int = R.color.text_primary) =
    TextView(this).apply {
        textSize = size.toFloat()
        setTextColor(context.getColor(color))
        typeface = ResourcesCompat.getFont(context, if (bold) R.font.space_grotesk_bold else R.font.poppins_regular)
        includeFontPadding = false
    }

internal fun Context.sessionAction(label: Int, color: Int, action: () -> Unit) =
    android.widget.Button(this).apply {
        setText(label)
        isAllCaps = false
        textSize = 16f
        setTextColor(context.getColor(color))
        typeface = ResourcesCompat.getFont(context, R.font.space_grotesk_bold)
        background = rounded(ColorUtils.setAlphaComponent(context.getColor(color), 30), 24)
        minHeight = dp(48)
        setOnClickListener { action() }
    }

/** A secure application dialog handles focus, outside taps and Back. Its content can scroll
 * even when accessibility sizing leaves little room below the header. */
internal fun showSessionPanel(anchor: View, state: DirectStatus, pending: Boolean, device: Boolean, retry: () -> Unit): Dialog {
    val context = anchor.context
    return with(context) {
        val dialog = Dialog(context)
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
        dialog.setCanceledOnTouchOutside(true)
        val window = requireNotNull(dialog.window)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
        window.setDimAmount(0.14f)

        val bounds = Rect()
        anchor.getWindowVisibleDisplayFrame(bounds)
        val position = IntArray(2)
        anchor.getLocationOnScreen(position)
        val width = minOf(dp(300), bounds.width() - dp(24)).coerceAtLeast(1)
        val center = position[0] + anchor.width / 2 - bounds.left
        val left = (center - width / 2).coerceIn(dp(12), maxOf(dp(12), bounds.width() - width - dp(12)))
        val below = position[1] + anchor.height - bounds.top
        val top = below.coerceIn(0, maxOf(0, bounds.height() - dp(216)))
        val height = (bounds.height() - top - dp(12)).coerceAtLeast(1)
        val root = FrameLayout(context)
        val panel = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(18), dp(20), dp(18))
        }
        val scroll = ScrollView(context).apply {
            background = rounded(getColor(R.color.pqe_panel), 24)
            clipToOutline = true
            addView(panel, MATCH_PARENT, WRAP_CONTENT)
        }
        root.addView(scroll, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(8) })
        if (top == below) {
            root.addView(View(context).apply {
                rotation = 45f
                background = rounded(getColor(R.color.pqe_panel), 2)
            }, FrameLayout.LayoutParams(dp(16), dp(16)).apply {
                leftMargin = (center - left - dp(8)).coerceIn(dp(16), maxOf(dp(16), width - dp(32)))
                topMargin = dp(4)
            })
        }
        val titleRow = LinearLayout(context).apply { gravity = Gravity.CENTER_VERTICAL }
        titleRow.addView(SessionMark(context).apply { status = state }, dp(28), dp(28))
        titleRow.addView(sessionText(18, true).apply {
            setText(state.title)
            isAccessibilityHeading = true
        }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dp(10) })
        panel.addView(titleRow, MATCH_PARENT, WRAP_CONTENT)
        fun line(text: Int, bold: Boolean = false, color: Int = R.color.text_settings) {
            panel.addView(sessionText(15, bold, color).apply { setText(text) },
                LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(12) })
        }
        line(state.detail(device))
        if (pending) {
            line(R.string.pqe_pending, true, R.color.text_primary)
            line(R.string.pqe_pending_detail)
        }
        val unavailable = state == DirectStatus.UNAVAILABLE
        panel.addView(sessionAction(if (unavailable) R.string.pqe_retry else R.string.pqe_done, state.textColor) {
            dialog.dismiss()
            if (unavailable) retry()
        }, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(14) })
        dialog.setContentView(root)
        root.measure(View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(height, View.MeasureSpec.AT_MOST))
        window.setGravity(Gravity.TOP or Gravity.CENTER_HORIZONTAL)
        window.attributes = window.attributes.apply {
            x = left + width / 2 - bounds.width() / 2
            y = top
        }
        window.setLayout(width, root.measuredHeight)
        dialog.show()
        dialog
    }
}
