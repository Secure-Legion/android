package com.securelegion.design

import android.app.Activity
import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Outline
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.ViewOutlineProvider
import android.widget.*
import androidx.activity.ComponentActivity
import androidx.core.content.res.ResourcesCompat
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.recyclerview.widget.RecyclerView
import com.securelegion.R
import com.securelegion.views.dp

internal class Design(val ctx: Context) {
    companion object {
        fun readPalette(context: Context): String {
            val prefs = context.getSharedPreferences("app_settings", Context.MODE_PRIVATE)
            return when (val saved = prefs.getString("secure_palette", null)) {
                "navy", "lime", "gray" -> saved
                else -> "gray"
            }
        }
    }

    private val prefs = ctx.getSharedPreferences("app_settings", Context.MODE_PRIVATE)
    val palette = readPalette(ctx)
    val lime = palette == "lime"
    val gray = palette == "gray"
    val dark = ctx.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
    private fun tone(navy: Int, lime: Int, gray: Int) = when (palette) {
        "gray" -> gray
        "lime" -> lime
        else -> navy
    }
    val accent = ctx.getColor(tone(R.color.secure_navy_accent, R.color.secure_lime_accent, R.color.secure_gray_accent))
    val highlight = if (dark) accent else Color.BLACK or tone(0x00664F, 0x476208, 0x48494D)
    val glow = ctx.getColor(tone(R.color.secure_navy_glow, R.color.secure_lime_glow, R.color.secure_gray_glow))
    val darkPanel = ctx.getColor(tone(R.color.secure_navy_panel, R.color.secure_lime_panel, R.color.secure_gray_panel))
    val panel = if (dark) darkPanel else if (gray) Color.rgb(240,240,241) else Color.rgb(239,242,246)
    val ink = ctx.getColor(R.color.text_primary)
    val muted = ctx.getColor(R.color.pqe_neutral_text)
    val canvas = ctx.getColor(R.color.surface_black)

    fun d(n: Int) = ctx.dp(n)
    fun shape(color: Int, radius: Int = 20, border: Int? = null) = GradientDrawable().apply {
        cornerRadius = d(radius).toFloat()
        setColor(color)
        border?.let { setStroke(d(1), it) }
    }
    fun gradient(start: Int, end: Int, radius: Int = 0) =
        GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(start, end)).apply {
            cornerRadius = d(radius).toFloat()
        }
    fun header() = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(glow, Color.BLACK))
    fun column() = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
    fun row() = LinearLayout(ctx).apply { gravity = Gravity.CENTER_VERTICAL; isBaselineAligned = false }
    fun text(value: CharSequence, size: Int = 15, bold: Boolean = false, tint: Int = ink) =
        TextView(ctx).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(tint)
            typeface = ResourcesCompat.getFont(context, if (bold) R.font.space_grotesk_bold else R.font.poppins_regular)
            includeFontPadding = false
        }
    fun action(label: String, primary: Boolean = false, click: () -> Unit) = Button(ctx).apply {
        text = label
        textSize = 16f
        isAllCaps = false
        setTextColor(if (primary) Color.rgb(10,23,21) else ink)
        typeface = ResourcesCompat.getFont(context, R.font.space_grotesk_bold)
        minHeight = d(52)
        stateListAnimator = null
        background = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(0x22777777),
            shape(if (primary) accent else panel, if (primary) 26 else 16), null)
        setPadding(d(14),d(12),d(14),d(12))
        setOnClickListener { click() }
    }
    fun icon(drawable: Int, description: String, tint: Int = ink, click: () -> Unit) =
        ImageButton(ctx).apply {
            setImageResource(drawable)
            contentDescription = description
            setColorFilter(tint)
            scaleType = ImageView.ScaleType.FIT_CENTER
            setPadding(d(13),d(13),d(13),d(13))
            background = shape(0x22777777, 24)
            setOnClickListener { click() }
        }

    val onContour get() = if (lime) Color.rgb(20,29,11) else Color.WHITE

    fun accountHeader(activity: Activity, title: String, subtitle: String) {
        activity.findViewById<View>(R.id.accountHeader).background = ContourPanel(this,36)
        activity.findViewById<ImageButton>(R.id.backButton).apply {
            background = shape(0x22777777,24)
            setColorFilter(onContour)
            setOnClickListener { activity.finish() }
        }
        activity.findViewById<TextView>(R.id.titleText).apply {
            text = title
            isAccessibilityHeading = true
            setTextColor(onContour)
        }
        activity.findViewById<TextView>(R.id.accountSubtitle).apply { text = subtitle; setTextColor(onContour) }
    }

    fun section(activity: Activity, title: String, symbol: Int, centered: Boolean = false): Pair<LinearLayout,LinearLayout> {
        val body = column().apply { setPadding(d(14),d(8),d(14),d(30)) }
        val hero = column().apply {
            background = ContourPanel(this@Design,38)
            setPadding(d(18),d(16),d(18),d(22))
        }
        hero.line(row().apply {
            addView(icon(R.drawable.ic_back_arrow,"Back",onContour) { activity.finish() }.apply {
                id = R.id.backButton
            },d(48),d(48))
            flex(text(if (centered) title else "",17,true,onContour).apply { gravity = Gravity.CENTER })
            if (centered) addView(Space(ctx),d(48),1)
            else addView(ImageView(ctx).apply {
                setImageResource(symbol)
                if (symbol == R.drawable.secure_shield) {
                    background = shape(Color.BLACK,14)
                    setPadding(d(9),d(9),d(9),d(9))
                } else {
                    setColorFilter(onContour)
                    background = shape(0x22777777,24)
                    setPadding(d(12),d(12),d(12),d(12))
                }
            },d(44),d(44))
        },0)
        if (!centered) hero.line(text(title,31,true,onContour).apply { isAccessibilityHeading = true },14)
        body.line(hero,0)
        activity.setContentView(ScrollView(ctx).apply {
            setBackgroundColor(canvas)
            isFillViewport = true
            addView(body,MATCH_PARENT,WRAP_CONTENT)
        })
        return body to hero
    }

    fun page(activity: Activity, title: String, emblem: Int = 0, back: () -> Unit = { activity.finish() }): LinearLayout {
        val root = column().apply { setBackgroundColor(canvas) }
        val bar = row().apply {
            setPadding(d(16),d(12),d(16),d(14))
            background = header()
            addView(icon(R.drawable.ic_back_arrow,"Back",Color.WHITE,back).apply { id = R.id.backButton }, d(48), d(48))
            val center = row().apply {
                gravity = Gravity.CENTER
                if (emblem != 0) addView(ImageView(ctx).apply {
                    setImageResource(emblem)
                    setColorFilter(ctx.getColor(R.color.secure_premium_gold))
                },d(21),d(21))
                addView(text(title,if (emblem == 0) 20 else 22,true,Color.WHITE).apply {
                    gravity = Gravity.CENTER
                    isAccessibilityHeading = true
                    if (emblem != 0) setPadding(d(7),0,0,0)
                })
            }
            addView(center,LinearLayout.LayoutParams(0,WRAP_CONTENT,1f))
            addView(Space(ctx), d(48), d(1))
        }
        root.addView(bar, MATCH_PARENT, WRAP_CONTENT)
        val body = column().apply { setPadding(d(20),d(14),d(20),d(32)) }
        root.addView(ScrollView(ctx).apply {
            isFillViewport = true
            addView(body, MATCH_PARENT, WRAP_CONTENT)
        }, LinearLayout.LayoutParams(MATCH_PARENT,0,1f))
        activity.setContentView(root)
        return body
    }

    fun thread(activity: ComponentActivity, updateBubbles: (ChatTints) -> Unit) {
        val paper = activity.findViewById<ImageView>(R.id.threadPaper)
        paper.outlineProvider = object : ViewOutlineProvider() {
            override fun getOutline(view: View, outline: Outline) {
                outline.setRoundRect(0, 0, view.width, view.height, d(34).toFloat())
            }
        }
        paper.clipToOutline = true
        val list = activity.findViewById<RecyclerView>(R.id.messagesRecyclerView)
        var current = ChatAppearance.read(prefs)
        current.paint(paper)
        updateBubbles(current.tints(dark))
        activity.lifecycle.addObserver(object : DefaultLifecycleObserver {
            override fun onResume(owner: LifecycleOwner) {
                val next = ChatAppearance.read(prefs)
                if (next == current) return
                next.paint(paper)
                if (current.sent != next.sent || current.received != next.received) {
                    updateBubbles(next.tints(dark))
                    list.adapter?.run { notifyItemRangeChanged(0, itemCount) }
                }
                current = next
            }
        })
    }
}

internal fun LinearLayout.line(child: View, gap: Int = 12) {
    addView(child, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = child.context.dp(gap) })
}

internal fun LinearLayout.flex(child: View, margin: Int = 0) {
    addView(child, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = child.context.dp(margin) })
}
