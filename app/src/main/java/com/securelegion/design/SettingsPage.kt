package com.securelegion.design

import android.app.Activity
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.LayerDrawable
import android.graphics.drawable.RippleDrawable
import android.graphics.drawable.StateListDrawable
import android.view.Gravity
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import androidx.appcompat.widget.SwitchCompat
import androidx.core.view.children
import androidx.core.graphics.ColorUtils
import com.securelegion.R

/** Shared settings controls. The host activity still owns the state and click handlers. */
internal class SettingsPage(
    activity: Activity,
    title: String,
    symbol: Int,
    summary: String = "",
    val design: Design = Design(activity)
) {
    val body: LinearLayout = with(design) {
        // Security uses the compact, centered header from the device reference.
        if (symbol == 0) page(activity, title)
        else {
            val (root, hero) = section(activity, title, symbol)
            if (summary.isNotEmpty()) hero.line(text(summary, 15, false, onContour), 8)
            column().also {
                it.setPadding(d(4), 0, d(4), 0)
                root.line(it, 8)
            }
        }
    }

    /** Legal copy lives in XML, one block per heading. */
    fun sections(@androidx.annotation.LayoutRes layout: Int) {
        android.view.LayoutInflater.from(body.context).inflate(layout, body, true)
        body.children.forEach { it.background = design.shape(design.panel, 22) }
    }

    fun heading(label: String) = with(design) {
        body.line(text(label, 19, true).apply { isAccessibilityHeading = true }, 18)
    }

    fun card() = with(design) {
        column().apply {
            background = shape(panel, 23)
            setPadding(d(16), d(16), d(16), d(16))
            body.line(this, 12)
        }
    }

    fun item(
        rowId: Int, icon: Int, label: String, note: String = "",
        toggle: SwitchCompat? = null, labelId: Int = View.NO_ID, noteId: Int = View.NO_ID,
        danger: Boolean = false
    ) = with(design) {
        val tint = if (danger) warning else highlight
        row().apply {
            id = rowId
            minimumHeight = d(if (toggle == null && note.isEmpty()) 68 else 76)
            background = shape(panel, 20)
            setPadding(d(14), d(12), d(14), d(12))
            val config = resources.configuration
            val showIcon = config.fontScale <= 1.3f && config.screenWidthDp >= 340
            if (showIcon) addView(badge(icon, tint), d(40), d(40))
            flex(column().apply {
                setPadding(0, 0, d(8), 0)
                line(text(label, 16, true, if (danger) warning else ink).apply { id = labelId }, 0)
                if (note.isNotEmpty() || noteId != View.NO_ID) {
                    line(text(note, 13, false, muted).apply { id = noteId }, 3)
                }
            }, if (showIcon) 12 else 0)
            if (toggle == null) {
                isFocusable = true
                foreground = RippleDrawable(ColorStateList.valueOf(0x22777777), null, shape(Color.WHITE, 20))
                addView(ImageView(ctx).apply {
                    setImageResource(R.drawable.ic_arrow_forward)
                    setColorFilter(if (danger) warning else muted)
                    setPadding(d(8), d(8), d(8), d(8))
                }, d(32), d(32))
            } else {
                toggle.contentDescription = label
                addView(toggle)
            }
            body.line(this, 10)
        }
    }

    fun toggle(id: Int, icon: Int, label: String, note: String = "", rowId: Int = View.NO_ID,
               danger: Boolean = false) = with(design) {
        settingSwitch(id).also { control ->
            item(rowId, icon, label, note, toggle = control, danger = danger)
        }
    }

    fun button(id: Int, label: String, primary: Boolean = false, danger: Boolean = false) = with(design) {
        action(label, primary) {}.also {
            it.id = id
            if (danger) {
                it.setTextColor(warning)
                it.background = RippleDrawable(ColorStateList.valueOf(0x22777777),
                    shape(ColorUtils.setAlphaComponent(warning, 30), 24), null)
            }
            body.line(it, if (primary) 18 else 10)
        }
    }

    fun field(parent: LinearLayout, fieldId: Int, label: String, hint: String, numeric: Boolean = false) = with(design) {
        parent.line(text(label, 15, true).apply { labelFor = fieldId }, if (parent.childCount == 0) 0 else 16)
        secretInput(hint, numeric).also {
            it.id = fieldId
            it.minimumHeight = d(54)
            parent.line(it, 7)
        }
    }
}

internal val Design.warning: Int
    get() = if (dark) 0xFFFF9895.toInt() else 0xFFA8222B.toInt()

internal fun Design.badge(symbol: Int, tint: Int = highlight) = ImageView(ctx).apply {
    setImageResource(symbol)
    setColorFilter(tint)
    background = shape(ColorUtils.setAlphaComponent(tint, if (dark) 24 else 18), 16)
    setPadding(d(10), d(10), d(10), d(10))
    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
}

internal fun Design.settingSwitch(viewId: Int) = SwitchCompat(ctx).apply {
    id = viewId
    isSaveEnabled = false
    showText = false
    minHeight = d(48)
    switchMinWidth = d(52)
    thumbTintList = null
    trackTintList = null
    val thumb = StateListDrawable().apply {
        addState(intArrayOf(android.R.attr.state_checked), shape(if (dark) darkPanel else Color.WHITE, 12))
        addState(intArrayOf(), shape(Color.WHITE, 12))
    }
    thumbDrawable = LayerDrawable(arrayOf(thumb)).apply {
        setLayerSize(0, d(22), d(22))
        setLayerInset(0, d(3), d(3), d(3), d(3))
    }
    trackDrawable = StateListDrawable().apply {
        addState(intArrayOf(android.R.attr.state_checked), shape(highlight, 16))
        addState(intArrayOf(-android.R.attr.state_enabled), shape(0x40777777, 16))
        addState(intArrayOf(), shape(if (dark) 0xFF62646B.toInt() else 0xFF787D85.toInt(), 16))
    }
    splitTrack = false
    gravity = Gravity.CENTER_VERTICAL
}
