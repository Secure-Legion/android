package com.securelegion.views

import android.content.Context
import android.graphics.*
import android.util.AttributeSet
import android.view.View
import com.google.android.material.color.MaterialColors
import com.securelegion.R
import com.securelegion.design.Design
import com.securelegion.utils.ImagePicker
import kotlin.math.min

/**
 * AvatarView - Custom view that displays profile photos or colored initials
 * Automatically generates color from name if no photo is set
 */
class AvatarView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    internal var portraitRadius: Float = .5f
        set(value) { field = value.coerceIn(0f,.5f); invalidate() }
    private var bitmap: Bitmap? = null
    private var initials: String = "?"
    private var backgroundColor: Int = 0
    private var customTextColor: Int? = null
    private var isGroupDefault: Boolean = false
    private val gray = Design.readPalette(context) == "gray"
    private val avatarStart = if (gray) Color.rgb(96,97,103) else context.getColor(R.color.secure_avatar_start)
    private val avatarEnd = if (gray) Color.rgb(43,44,48) else context.getColor(R.color.secure_avatar_end)
    private var groupIconDrawable: android.graphics.drawable.Drawable? = null

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        color = Color.WHITE
        textAlign = Paint.Align.CENTER
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
    }
    private val bitmapPaint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rectF = RectF()

    /**
     * Set profile photo from Base64 string
     */
    fun setPhotoBase64(base64: String?) {
        bitmap = ImagePicker.decodeBase64ToBitmap(base64,384)
        invalidate()
    }

    /**
     * Set profile photo from file path
     */
    fun setPhotoPath(path: String?) {
        bitmap = ImagePicker.loadBitmapFromFile(path)
        invalidate()
    }

    /**
     * Set profile photo from Bitmap
     */
    fun setPhotoBitmap(bmp: Bitmap?) {
        bitmap = bmp
        invalidate()
    }

    /**
     * Set name (generates initials and color)
     */
    fun setName(name: String?) {
        if (name.isNullOrEmpty()) {
            initials = "?"
            backgroundColor = androidx.core.content.ContextCompat.getColor(context, R.color.profile_circle)
        } else {
            initials = generateInitials(name.removePrefix("@"))
            backgroundColor = androidx.core.content.ContextCompat.getColor(context, R.color.profile_circle)
        }
        invalidate()
    }

    /**
     * Clear photo (shows initials only)
     */
    fun clearPhoto() {
        bitmap = null
        isGroupDefault = false
        groupIconDrawable = null
        invalidate()
    }

    /**
     * Set group default avatar (people silhouette instead of initials).
     * Call after setName() so the background color is already set.
     */
    fun setGroupDefault() {
        bitmap = null
        isGroupDefault = true
        groupIconDrawable = androidx.core.content.ContextCompat.getDrawable(context, R.drawable.ic_group_default)
        invalidate()
    }

    /**
     * Override the text color for the initials.
     * Call after setName() to force a specific color (e.g. white on dark avatars).
     */
    fun setTextColor(color: Int) {
        customTextColor = color
        invalidate()
    }

    /**
     * Override the background circle color.
     * Call after setName() to force a specific bg color.
     */
    fun setBgColor(color: Int) {
        backgroundColor = color
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)

        val size = min(width, height)
        rectF.set(0f, 0f, size.toFloat(), size.toFloat())

        if (bitmap != null && !bitmap!!.isRecycled) {
            // Draw photo in square
            val shader = BitmapShader(bitmap!!, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP)
            val scale = size.toFloat() / min(bitmap!!.width, bitmap!!.height)
            val matrix = Matrix()
            matrix.setScale(scale, scale)
            matrix.postTranslate((size - bitmap!!.width * scale) / 2f,(size - bitmap!!.height * scale) / 2f)
            shader.setLocalMatrix(matrix)

            bitmapPaint.shader = shader
            canvas.drawRoundRect(rectF,size*portraitRadius,size*portraitRadius,bitmapPaint)
        } else {
            bitmapPaint.shader = null
            paint.shader = android.graphics.LinearGradient(0f,0f,size.toFloat(),size.toFloat(),
                avatarStart, avatarEnd, Shader.TileMode.CLAMP)
            canvas.drawRoundRect(rectF,size*portraitRadius,size*portraitRadius,paint)

            if (isGroupDefault && groupIconDrawable != null) {
                // Draw people silhouette icon centered in the circle
                val iconSize = (size * 0.58f).toInt()
                val left = (size - iconSize) / 2
                val top = (size - iconSize) / 2
                groupIconDrawable!!.setBounds(left, top, left + iconSize, top + iconSize)
                groupIconDrawable!!.setTint(Color.argb(217, 255, 255, 255)) // rgba(255,255,255,0.85)
                groupIconDrawable!!.draw(canvas)
            } else {
                // Draw initials on top
                textPaint.textSize = size * 0.4f
                textPaint.color = customTextColor
                    ?: Color.WHITE
                val yPos = (height / 2f) - ((textPaint.descent() + textPaint.ascent()) / 2f)
                canvas.drawText(initials, width / 2f, yPos, textPaint)
            }
        }
    }

    /**
     * Generate initials from name (e.g., "John Doe" -> "JD")
     */
    private fun generateInitials(name: String): String {
        val parts = name.trim().split(" ")
        return when {
            parts.isEmpty() -> "?"
            parts.size == 1 -> parts[0].take(1).uppercase()
            else -> "${parts[0].take(1)}${parts.last().take(1)}".uppercase()
        }
    }

    /**
     * Generate consistent color from name
     */
    private fun generateColor(name: String): Int {
        val colors = arrayOf(
            "#E57373", "#F06292", "#BA68C8", "#9575CD",
            "#7986CB", "#64B5F6", "#4FC3F7", "#4DD0E1",
            "#4DB6AC", "#81C784", "#AED581", "#FF8A65",
            "#A1887F", "#90A4AE"
        )

        val hash = name.hashCode()
        val index = (hash and 0x7FFFFFFF) % colors.size
        return Color.parseColor(colors[index])
    }
}
