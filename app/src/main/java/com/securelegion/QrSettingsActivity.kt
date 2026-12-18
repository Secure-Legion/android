package com.securelegion

import android.os.Bundle
import com.securelegion.design.*
import android.widget.LinearLayout
import android.view.View
import android.widget.TextView
import androidx.appcompat.widget.SwitchCompat
import com.google.android.material.slider.Slider

class QrSettingsActivity : BaseActivity() {

    private val expiryLabels = arrayOf("15 min", "1 hour", "6 hours", "24 hours", "48 hours", "3 days", "5 days", "7 days")
    private val expiryValuesMs = longArrayOf(
        15 * 60 * 1000L,
        60 * 60 * 1000L,
        6 * 60 * 60 * 1000L,
        24 * 60 * 60 * 1000L,
        48 * 60 * 60 * 1000L,
        3 * 24 * 60 * 60 * 1000L,
        5 * 24 * 60 * 60 * 1000L,
        7 * 24 * 60 * 60 * 1000L
    )

    private val usesLabels = arrayOf("1 use", "3 uses", "5 uses", "10 uses", "25 uses", "50 uses", "Unlimited")
    private val usesValues = intArrayOf(1, 3, 5, 10, 25, 50, 0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences("security_prefs", MODE_PRIVATE)
        with(Design(this)) {
            val (body,hero) = section(this@QrSettingsActivity,"QR code settings",R.drawable.ic_qr_code)
            hero.line(text("Choose when Secure should refresh your friend code.",16,false,onContour))
            fun options(title: String, subtitle: String, labels: Array<String>, selected: Int, save: (Int) -> Unit) {
                val card = column().apply {
                    background = shape(panel,24)
                    setPadding(d(14),d(16),d(14),d(14))
                }
                card.line(text(title,19,true),0)
                card.line(text(subtitle,14,false,muted),4)
                val buttons = mutableListOf<android.widget.Button>()
                fun show(i: Int) {
                    buttons.forEachIndexed { n, button ->
                        button.isSelected = i == n
                        button.setTextColor(if (i == n) android.graphics.Color.BLACK else ink)
                        button.background = shape(if (i == n) accent else 0x17777777,24)
                    }
                }
                val cols = if (resources.configuration.fontScale > 1.25 || resources.configuration.screenWidthDp < 360) 2 else 3
                labels.indices.chunked(cols).forEach { group ->
                    val row = row()
                    group.forEach { index ->
                        val button = action(labels[index]) { save(index); show(index) }
                        button.textSize = 14f
                        button.setPadding(d(3),d(8),d(3),d(8))
                        buttons.add(button)
                        row.flex(button,4)
                    }
                    repeat(cols-group.size) { row.flex(android.widget.Space(ctx),4) }
                    card.line(row,8)
                }
                show(selected)
                body.line(card,20)
            }
            options("Expiry time","Refresh after this much time.",expiryLabels,
                expiryValuesMs.indexOf(prefs.getLong("pin_rotation_interval_ms",expiryValuesMs[3])).let { if (it < 0) 3 else it }
            ) { prefs.edit().putLong("pin_rotation_interval_ms",expiryValuesMs[it]).apply() }
            options("Scan limit","Refresh after this many uses.",usesLabels,
                usesValues.indexOf(prefs.getInt("pin_max_uses",5)).let { if (it < 0) 2 else it }
            ) { prefs.edit().putInt("pin_max_uses",usesValues[it]).apply() }
            body.line(text("Changes save automatically. Unlimited removes the scan limit. Your code still expires on time.",14,false,muted))
        }
    }
}
