package com.securelegion.design

import android.graphics.*
import android.graphics.drawable.Drawable

/** A shared portrait panel. The four curves scale with the panel, independently of chat wallpaper. */
internal class ContourPanel(style: Design, radius: Int, slot: Int = 0) : Drawable() {
    private val curveRadius = style.d(radius).toFloat()
    private val density = style.ctx.resources.displayMetrics.density
    private val boundsF = RectF()
    private val outline = Path()
    private val paths = Path()
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply { this.style = Paint.Style.STROKE }
    private val darkLines = style.lime && slot == 0
    private val colors = when {
        darkLines -> intArrayOf(0xD5F64B,0xEFFFA3,0xD0F43D)
        style.gray && slot == 0 -> intArrayOf(0x303136,0x52545A,0x202125)
        style.gray -> intArrayOf(0x414248,0x1A1B1D)
        slot == 0 -> intArrayOf(0x162E48,0x285269,0x0D1D32)
        style.lime -> when (slot % 4) {
            1 -> intArrayOf(0x2B4636,0x101B16)
            2 -> intArrayOf(0x47522C,0x171E10)
            3 -> intArrayOf(0x26391E,0x10190A)
            else -> intArrayOf(0x38482A,0x151A10)
        }
        else -> when (slot % 4) {
            1 -> intArrayOf(0x174153,0x0D1B2A)
            2 -> intArrayOf(0x334774,0x111E33)
            3 -> intArrayOf(0x203858,0x0D192A)
            else -> intArrayOf(0x193553,0x0C1727)
        }
    }.apply { for (i in indices) this[i] = this[i] or Color.BLACK }

    override fun onBoundsChange(bounds: Rect) {
        val w = bounds.width().toFloat()
        val h = bounds.height().toFloat()
        if (w <= 0 || h <= 0) return
        boundsF.set(0f,0f,w,h)
        outline.rewind()
        outline.addRoundRect(boundsF,curveRadius,curveRadius,Path.Direction.CW)
        fill.shader = LinearGradient(0f,0f,w,h,colors,null,Shader.TileMode.CLAMP)
        paths.rewind()
        for (x in floatArrayOf(.32f,.47f,.86f,1.04f)) {
            val a = w*x
            paths.moveTo(a,-1f)
            paths.cubicTo(a-w*.03f,h*.33f,a-w*.13f,h*.42f,a-w*.23f,h*.65f)
            paths.cubicTo(a-w*.39f,h,a+w*.10f,h*.85f,a-w*.19f,h*1.28f)
        }
    }

    override fun draw(canvas: Canvas) {
        val saved = canvas.save()
        canvas.translate(bounds.left.toFloat(),bounds.top.toFloat())
        canvas.clipPath(outline)
        canvas.drawPath(outline,fill)
        line.strokeWidth = 1.2f*density
        line.color = if (darkLines) 0x18000000 else 0x18FFFFFF
        canvas.drawPath(paths,line)
        line.strokeWidth = 1.4f*density
        line.color = 0x12FFFFFF
        canvas.drawPath(outline,line)
        canvas.restoreToCount(saved)
    }
    override fun setAlpha(alpha: Int) { fill.alpha = alpha; invalidateSelf() }
    override fun setColorFilter(filter: ColorFilter?) { fill.colorFilter = filter; invalidateSelf() }
    @Deprecated("Deprecated on Android")
    override fun getOpacity() = PixelFormat.TRANSLUCENT
}
