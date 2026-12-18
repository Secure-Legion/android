package com.securelegion.design

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.view.Gravity
import android.view.View
import android.view.accessibility.AccessibilityManager
import android.widget.*
import androidx.appcompat.widget.AppCompatTextView
import androidx.lifecycle.lifecycleScope
import com.securelegion.R
import com.securelegion.WelcomeActivity
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private const val LAST_FRAME = 16
private const val ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789+/"

// Only draw over the local welcome samples. Measurement and accessibility always use the final line.
internal class SampleLine(context: Context, private val message: String) : AppCompatTextView(context) {
    private val count = message.codePointCount(0,message.length)
    private val glyphs = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = Typeface.MONOSPACE
        color = 0xCCFFFFFF.toInt()
    }
    var frame = LAST_FRAME
        set(value) { field = value; invalidate() }

    override fun onDraw(canvas: Canvas) {
        if (frame >= LAST_FRAME || lineCount != 1) return super.onDraw(canvas)
        val prefix = message.offsetByCodePoints(0,count * (frame - 3).coerceAtLeast(0) / (LAST_FRAME - 3))
        val scrambled = buildString {
            repeat(count + 4) { i -> append(ALPHABET[(i*i*13 + frame*(i+17) + count) % ALPHABET.length]) }
        }
        val x = paddingLeft.toFloat()
        val y = baseline.toFloat()
        canvas.save()
        canvas.clipRect(paddingLeft,0,width - paddingRight,height)
        glyphs.textSize = textSize * .92f
        paint.color = currentTextColor
        canvas.drawText(message,0,prefix,x,y,paint)
        canvas.drawText(scrambled,x + paint.measureText(message,0,prefix),y,glyphs)
        canvas.restore()
    }
}

internal fun WelcomeActivity.welcomeSequence() = with(Design(this)) {
    val activity = this@welcomeSequence
    val small = resources.configuration.screenHeightDp < 820
    val body = findViewById<LinearLayout>(R.id.welcomeBody)
    val inset = d(maxOf(if (small) 22 else 26,(resources.configuration.screenWidthDp - 500) / 2))
    body.setPadding(inset,d(if (small) 12 else 24),inset,d(6))
    // The artwork fills the window. Only the interactive content is inset for system bars.
    val light = GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,intArrayOf(glow,Color.BLACK)).apply {
        gradientType = GradientDrawable.RADIAL_GRADIENT
        setGradientCenter(.5f,.10f)
        gradientRadius = d(340).toFloat()
    }
    val contours = requireNotNull(activity.getDrawable(R.drawable.welcome_contours))
    findViewById<View>(android.R.id.content).background = LayerDrawable(arrayOf(light,contours))
    findViewById<View>(R.id.newAccountButton).background = shape(accent,28)
    findViewById<View>(R.id.importText).background = shape(0x0CFFFFFF,28,0x40FFFFFF)
    val logo = findViewById<ImageView>(R.id.logoImage)
    logo.background = shape(Color.BLACK,24)
    if (small) logo.layoutParams = logo.layoutParams.apply { width = d(80); height = d(80) }
    val title = findViewById<TextView>(R.id.appNameText)
    title.isAccessibilityHeading = true
    title.textSize = if (small) 29f else 32f
    val samples = findViewById<LinearLayout>(R.id.welcomeSamples)
    val copy = listOf("Welcome to Secure 👋","Another encrypted messenger?","No.",
        "We protect your identity, too.","How?","No phone number, No servers.","No Trace.")
    val instant = !ValueAnimator.areAnimatorsEnabled() || resources.configuration.fontScale > 1.3f ||
        getSystemService(AccessibilityManager::class.java).isTouchExplorationEnabled
    fun bubble(right: Boolean) = shape(if (right) 0xFF087CFE.toInt() else 0xFF353537.toInt(),21,0x10FFFFFF).apply {
        val r = d(21).toFloat()
        val tail = d(6).toFloat()
        cornerRadii = if (right) floatArrayOf(r,r,r,r,tail,tail,r,r) else floatArrayOf(r,r,r,r,r,r,tail,tail)
    }
    // Reserve the final positions up front, so buttons and earlier lines never jump.
    val lines = copy.mapIndexed { index, line ->
        val right = index == 1 || index == 4
        val cell = FrameLayout(activity)
        samples.line(cell,if (small) 8 else 10)
        val view = SampleLine(activity,line).apply {
            text = line
            textSize = 16f
            setTextColor(Color.WHITE)
            if (index == copy.lastIndex) setTypeface(Typeface.DEFAULT_BOLD)
            contentDescription = (if (right) "You. " else "Secure. ") + line
            background = bubble(right)
            val v = d(if (small) 9 else 11)
            setPadding(d(15),v,d(15),v)
            if (!instant) { visibility = View.INVISIBLE; frame = 0 }
        }
        cell.addView(view,FrameLayout.LayoutParams(-2,-2,if (right) Gravity.END else Gravity.START))
        view
    }
    if (instant) return@with
    logo.translationY = d(36).toFloat()
    logo.scaleX = 1.18f
    logo.scaleY = 1.18f
    logo.animate().translationY(0f).scaleX(1f).scaleY(1f).setDuration(420).start()
    title.alpha = 0f
    title.animate().alpha(1f).setDuration(420).start()
    lifecycleScope.launch {
        for ((index,line) in lines.withIndex()) {
            delay(if (index == 0) 360L else 240L)
            line.visibility = View.VISIBLE
            line.alpha = 0f
            line.translationY = d(14).toFloat()
            line.scaleX = .94f
            line.scaleY = .94f
            line.animate().alpha(1f).translationY(0f).scaleX(1f).scaleY(1f).setDuration(420).start()
            for (frame in 1..LAST_FRAME) {
                delay(56)
                line.frame = frame
            }
        }
    }
}
