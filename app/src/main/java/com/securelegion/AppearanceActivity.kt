package com.securelegion

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.graphics.ColorUtils
import com.securelegion.design.ChatAppearance
import com.securelegion.design.ChatColor
import com.securelegion.design.Design
import com.securelegion.design.flex
import com.securelegion.design.line

class AppearanceActivity : BaseActivity() {
    private val prefs by lazy { getSharedPreferences("app_settings", MODE_PRIVATE) }
    private val style by lazy { Design(this) }
    private lateinit var chat: ChatAppearance
    private val render = mutableListOf<() -> Unit>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        chat = ChatAppearance.read(prefs)
        with(style) {
            val body = page(this@AppearanceActivity, "Appearance")
            layoutInflater.inflate(R.layout.activity_appearance, body, true)
            val display = findViewById<LinearLayout>(R.id.displayOptions)
            display.line(text("Display mode", 16, true), 0)
            display.line(choices(listOf("system" to "System", "light" to "Light", "dark" to "Dark"),
                { prefs.getString("app_theme_mode", "system") ?: "system" }, ::changeMode), 6)
            display.line(text("Color theme", 16, true), 14)
            display.line(choices(listOf("navy" to "Navy", "lime" to "Lime", "gray" to "Gray"), { palette }) { key ->
                prefs.edit().putString("secure_palette", key).apply()
                recreate()
            }, 6)

            display.line(row().apply {
                flex(text("Chat appearance", 21, true).apply { isAccessibilityHeading = true })
                addView(text("Reset", 15, true, highlight).apply {
                    minHeight = d(48)
                    minWidth = d(58)
                    gravity = Gravity.CENTER
                    contentDescription = "Reset chat appearance"
                    setOnClickListener { update(ChatAppearance()) }
                })
            }, 12)
            findViewById<View>(R.id.chatPreview).background = shape(canvas, 22)
            val paper = findViewById<ImageView>(R.id.previewPaper)
            val sent = findViewById<View>(R.id.previewSent)
            val received = findViewById<View>(R.id.previewReceived)
            render += {
                val colors = chat.tints(dark)
                sent.backgroundTintList = colors.outgoing
                received.backgroundTintList = colors.incoming
                chat.paint(paper)
            }

            val options = findViewById<LinearLayout>(R.id.chatOptions)
            swatches(options, "Sent bubbles", { chat.sent }, { it.sent }) {
                update(chat.copy(sent = it))
            }
            swatches(options, "Received bubbles", { chat.received }, { it.received(dark) }) {
                update(chat.copy(received = it))
            }
            options.line(text("Chat background", 16, true), 10)
            options.line(choices(listOf(false to "Default pattern", true to "Solid color"), { chat.solid }) { solid ->
                update(chat.copy(solid = solid))
            }, 6)
            val solids = column()
            options.line(solids, 0)
            swatches(solids, "Background color", { chat.background }, { it.wallpaper }) {
                update(chat.copy(background = it))
            }
            render += { solids.visibility = if (chat.solid) View.VISIBLE else View.GONE }
            if (BuildConfig.APPLICATION_ID == "com.securelegion.fdroid.pqtest") {
                options.line(action("App icon and name") {
                    startActivity(Intent(this@AppearanceActivity, AppIconActivity::class.java))
                }, 18)
            }
            render.forEach { it() }
        }
    }

    private fun update(next: ChatAppearance) {
        chat = next
        chat.save(prefs)
        render.forEach { it() }
    }

    private fun changeMode(mode: String) {
        prefs.edit().putString("app_theme_mode", mode).apply()
        render.forEach { it() }
        AppCompatDelegate.setDefaultNightMode(when (mode) {
            "light" -> AppCompatDelegate.MODE_NIGHT_NO
            "dark" -> AppCompatDelegate.MODE_NIGHT_YES
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        })
    }

    private fun <K> choices(options: List<Pair<K, String>>, value: () -> K, choose: (K) -> Unit) = with(style) {
        val strip = row().apply {
            background = shape(panel, 18)
            setPadding(d(3), d(3), d(3), d(3))
        }
        for ((key, label) in options) {
            val button = text(label, 15, true).apply {
                gravity = Gravity.CENTER
                minHeight = d(48)
                setOnClickListener { if (!isSelected) choose(key) }
            }
            strip.flex(button)
            render += {
                button.isSelected = value() == key
                button.background = if (button.isSelected) shape(accent, 15) else null
                button.setTextColor(if (button.isSelected) Color.BLACK else ink)
            }
        }
        strip
    }

    private fun swatches(
        parent: LinearLayout,
        title: String,
        selected: () -> ChatColor,
        fill: (ChatColor) -> Int,
        choose: (ChatColor) -> Unit
    ) = with(style) {
        val name = text("", 14, tint = muted)
        parent.line(row().apply {
            flex(text(title, 16, true))
            addView(name)
        }, 12)
        render += { name.text = selected().label }
        val strip = row()
        parent.line(strip, 3)
        for (color in ChatColor.entries) {
            val swatch = fill(color)
            val ring = FrameLayout(ctx)
            val chip = ImageView(ctx).apply {
                background = shape(swatch, 18, 0x667F7F7F)
                setPadding(d(7), d(7), d(7), d(7))
                setColorFilter(if (ColorUtils.calculateLuminance(swatch) > 0.4) Color.BLACK else Color.WHITE)
            }
            ring.addView(chip, FrameLayout.LayoutParams(d(34), d(34), Gravity.CENTER))
            strip.flex(FrameLayout(ctx).apply {
                addView(ring, FrameLayout.LayoutParams(d(44), d(44), Gravity.CENTER))
                minimumHeight = d(48)
                contentDescription = title + ", " + color.label
                setOnClickListener { choose(color) }
                val target = this
                render += {
                    target.isSelected = selected() == color
                    ring.background = if (target.isSelected) shape(Color.TRANSPARENT, 22).apply {
                        setStroke(d(2), highlight)
                    } else null
                    chip.setImageResource(if (target.isSelected) R.drawable.ic_check else 0)
                }
            })
        }
    }
}
