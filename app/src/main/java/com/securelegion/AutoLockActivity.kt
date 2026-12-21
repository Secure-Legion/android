package com.securelegion

import com.securelegion.design.SettingsPage
import com.securelegion.design.line
import android.os.Bundle
import android.widget.RadioButton
import android.widget.RadioGroup

/**
 * Activity for configuring auto-lock timer
 * User can select how long before the app automatically locks after inactivity
 */
class AutoLockActivity : BaseActivity() {

    companion object {
        const val PREF_AUTO_LOCK_TIMEOUT = "auto_lock_timeout_ms"

        // Timeout values in milliseconds
        const val TIMEOUT_30_SECONDS = 30_000L
        const val TIMEOUT_1_MINUTE = 60_000L
        const val TIMEOUT_5_MINUTES = 300_000L
        const val TIMEOUT_15_MINUTES = 900_000L
        const val TIMEOUT_30_MINUTES = 1_800_000L
        const val TIMEOUT_NEVER = -1L

        // Default is 5 minutes
        const val DEFAULT_TIMEOUT = TIMEOUT_5_MINUTES
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val page = SettingsPage(this, "Auto-Lock", R.drawable.ic_timer,
            "Choose how long Secure waits to lock after your last interaction.")
        val timerGroup = RadioGroup(this).apply { id = R.id.autoLockTimerGroup }
        page.body.line(timerGroup, 6)
        fun option(viewId: Int, label: String) = with(page.design) {
            RadioButton(ctx).apply {
                id = viewId
                text = label
                textSize = 16f
                typeface = resources.getFont(R.font.space_grotesk_bold)
                setTextColor(ink)
                setPadding(d(12), d(12), d(12), d(12))
                buttonDrawable = android.graphics.drawable.InsetDrawable(buttonDrawable, d(8), 0, 0, 0)
                buttonTintList = android.content.res.ColorStateList.valueOf(highlight)
                background = android.graphics.drawable.StateListDrawable().apply {
                    addState(intArrayOf(android.R.attr.state_checked), shape(panel, 20, highlight))
                    addState(intArrayOf(), shape(panel, 20))
                }
                minimumHeight = d(58)
                timerGroup.addView(this, RadioGroup.LayoutParams(-1, -2).apply { topMargin = d(8) })
            }
        }
        val timer30s = option(R.id.timer30Seconds, "30 seconds")
        val timer1m = option(R.id.timer1Minute, "1 minute")
        val timer5m = option(R.id.timer5Minutes, "5 minutes")
        val timer15m = option(R.id.timer15Minutes, "15 minutes")
        val timer30m = option(R.id.timer30Minutes, "30 minutes")
        val timerNever = option(R.id.timerNever, "Never")

        // Load current setting
        val prefs = getSharedPreferences("security", MODE_PRIVATE)
        val currentTimeout = prefs.getLong(PREF_AUTO_LOCK_TIMEOUT, DEFAULT_TIMEOUT)

        // Select current option
        when (currentTimeout) {
            TIMEOUT_30_SECONDS -> timer30s.isChecked = true
            TIMEOUT_1_MINUTE -> timer1m.isChecked = true
            TIMEOUT_5_MINUTES -> timer5m.isChecked = true
            TIMEOUT_15_MINUTES -> timer15m.isChecked = true
            TIMEOUT_30_MINUTES -> timer30m.isChecked = true
            TIMEOUT_NEVER -> timerNever.isChecked = true
            else -> timer5m.isChecked = true // Default
        }

        // Handle selection changes
        timerGroup.setOnCheckedChangeListener { _, checkedId ->
            val selectedTimeout = when (checkedId) {
                R.id.timer30Seconds -> TIMEOUT_30_SECONDS
                R.id.timer1Minute -> TIMEOUT_1_MINUTE
                R.id.timer5Minutes -> TIMEOUT_5_MINUTES
                R.id.timer15Minutes -> TIMEOUT_15_MINUTES
                R.id.timer30Minutes -> TIMEOUT_30_MINUTES
                R.id.timerNever -> TIMEOUT_NEVER
                else -> DEFAULT_TIMEOUT
            }

            // Save selection
            prefs.edit().apply {
                putLong(PREF_AUTO_LOCK_TIMEOUT, selectedTimeout)
                apply()
            }

            // Show confirmation
            val timeoutText = when (selectedTimeout) {
                TIMEOUT_30_SECONDS -> "30 seconds"
                TIMEOUT_1_MINUTE -> "1 minute"
                TIMEOUT_5_MINUTES -> "5 minutes"
                TIMEOUT_15_MINUTES -> "15 minutes"
                TIMEOUT_30_MINUTES -> "30 minutes"
                TIMEOUT_NEVER -> "Never"
                else -> "Unknown"
            }

            com.securelegion.utils.ThemedToast.show(this, "Auto-lock set to $timeoutText")

            // Close activity after selection
            android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
                finish()
            }, 500)
        }
    }
}
