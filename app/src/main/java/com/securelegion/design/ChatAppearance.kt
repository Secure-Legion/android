package com.securelegion.design

import android.content.SharedPreferences
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.widget.ImageView
import androidx.core.graphics.ColorUtils
import com.securelegion.R

// Sent text stays white. Received text follows the device's light/dark text color.
internal enum class ChatColor(
    val label: String,
    outgoing: Int,
    private val night: Int,
    private val day: Int,
    paper: Int
) {
    BLUE("Blue",     0x078DFA, 0x254D77, 0xD5E7FF, 0x101E30),
    TEAL("Teal",     0x007569, 0x16584C, 0xC8F0E4, 0x0B2422),
    PURPLE("Purple", 0x6F47BF, 0x513B79, 0xE9DCFF, 0x211B32),
    ROSE("Rose",     0xAD365F, 0x733047, 0xFFDBE7, 0x311C25),
    AMBER("Amber",   0xA44D12, 0x6A4122, 0xFFE3C4, 0x2E2219),
    GRAY("Gray",     0x5C6069, 0x424244, 0xE8E8ED, 0x161717);

    val sent = Color.BLACK or outgoing
    val wallpaper = Color.BLACK or paper
    fun received(dark: Boolean) = Color.BLACK or (if (dark) night else day)
}

internal class ChatTints(sent: Int, received: Int) {
    val outgoing = ColorStateList.valueOf(sent)
    val incoming = ColorStateList.valueOf(received)

    fun senderName(color: Int): Int {
        val fill = incoming.defaultColor
        val ink = if (ColorUtils.calculateLuminance(fill) < 0.5) Color.WHITE else Color.BLACK
        for (step in 0..10) {
            val candidate = ColorUtils.blendARGB(color, ink, step / 10f)
            if (ColorUtils.calculateContrast(candidate, fill) >= 4.5) return candidate
        }
        return ink
    }
}

internal data class ChatAppearance(
    val sent: ChatColor = ChatColor.BLUE,
    val received: ChatColor = ChatColor.GRAY,
    val solid: Boolean = false,
    val background: ChatColor = ChatColor.GRAY
) {
    fun tints(dark: Boolean) = ChatTints(sent.sent, received.received(dark))

    fun paint(paper: ImageView) {
        if (solid) paper.setImageDrawable(ColorDrawable(background.wallpaper))
        else paper.setImageResource(R.drawable.secure_wallpaper)
    }

    fun save(prefs: SharedPreferences) {
        prefs.edit().putString("chat_sent_color", sent.name)
            .putString("chat_received_color", received.name)
            .putBoolean("chat_solid", solid)
            .putString("chat_background_color", background.name).apply()
    }

    companion object {
        fun read(prefs: SharedPreferences): ChatAppearance {
            fun color(key: String, fallback: ChatColor): ChatColor {
                val saved = prefs.getString(key, null)
                return ChatColor.entries.firstOrNull { it.name == saved } ?: fallback
            }
            return ChatAppearance(
                color("chat_sent_color", ChatColor.BLUE),
                color("chat_received_color", ChatColor.GRAY),
                prefs.getBoolean("chat_solid", false),
                color("chat_background_color", ChatColor.GRAY)
            )
        }
    }
}
