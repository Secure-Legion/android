package com.securelegion

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.*
import com.securelegion.design.*
import com.securelegion.privacy.Discreet

internal object LauncherIcon {
    private fun component(context: Context, calculator: Boolean) = ComponentName(context.packageName,
        if (calculator) "com.securelegion.CalculatorLauncher" else "com.securelegion.SecureLauncher")

    fun selected(context: Context) = context.packageManager.getComponentEnabledSetting(component(context,true)) ==
        PackageManager.COMPONENT_ENABLED_STATE_ENABLED

    fun select(context: Context, calculator: Boolean) {
        check(BuildConfig.APPLICATION_ID == "com.securelegion.fdroid.pqtest")
        check(!calculator || Discreet.active(context))
        val pm = context.packageManager
        val enable = component(context,calculator)
        val disable = component(context,!calculator)
        val flags = PackageManager.DONT_KILL_APP
        if (Build.VERSION.SDK_INT >= 33) {
            pm.setComponentEnabledSettings(listOf(
                PackageManager.ComponentEnabledSetting(enable,PackageManager.COMPONENT_ENABLED_STATE_ENABLED,flags),
                PackageManager.ComponentEnabledSetting(disable,PackageManager.COMPONENT_ENABLED_STATE_DISABLED,flags)
            ))
        } else {
            // Always leave a launcher entry available, including if the process is interrupted.
            pm.setComponentEnabledSetting(enable,PackageManager.COMPONENT_ENABLED_STATE_ENABLED,flags)
            pm.setComponentEnabledSetting(disable,PackageManager.COMPONENT_ENABLED_STATE_DISABLED,flags)
        }
        check(selected(context) == calculator)
    }
}

class AppIconActivity : BaseActivity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (BuildConfig.APPLICATION_ID != "com.securelegion.fdroid.pqtest") { finish(); return }
        with(Design(this)) {
            val (body, _) = section(this@AppIconActivity, "App icon and name", R.drawable.ic_phone_device)
            var active = LauncherIcon.selected(ctx)
            var choice = active || (intent.getBooleanExtra("chooseCalculator",false) && Discreet.active(ctx))
            body.line(text("Choose a Home screen look",22,true))
            body.line(text("Choose the icon and name shown in your launcher. Both open the same protected app. Android Settings and notifications can still identify Secure.",15,false,muted))
            val options = row()
            val tiles = listOf(false,true).map { calculator ->
                val tile = column().apply {
                    gravity = Gravity.CENTER
                    setPadding(d(6),d(20),d(6),d(16))
                    isFocusable = true
                    val icon = ImageView(ctx).apply {
                        setImageResource(if (calculator) R.mipmap.secure_calculator_launcher else R.mipmap.ic_launcher_secure)
                    }
                    addView(icon,d(84),d(84))
                    line(text(if (calculator) "Calculator" else "Secure PQ Test",16,true).apply { gravity = Gravity.CENTER })
                    line(text("",13,true,highlight).apply { gravity = Gravity.CENTER },4)
                }
                options.flex(tile,if (calculator) 12 else 0)
                tile
            }
            body.line(options,24)
            val note = text("Calculator requires Discreet Mode so it opens a working calculator. Your launcher may move the icon when you switch.",14,false,muted)
            body.line(note,18)
            val applyButton = action("Apply icon",true) {}
            body.line(applyButton,24)
            fun update() {
                tiles.forEachIndexed { index,tile ->
                    val selected = choice == (index == 1)
                    tile.isSelected = selected
                    tile.background = shape(panel,22,if (selected) highlight else null)
                    (tile.getChildAt(2) as TextView).text = when {
                        active == (index == 1) -> "Current"
                        selected -> "Selected"
                        else -> " "
                    }
                }
                applyButton.isEnabled = choice != active
                applyButton.text = if (choice && !Discreet.active(ctx)) "Set up Discreet Mode" else "Apply icon and name"
                applyButton.alpha = if (applyButton.isEnabled) 1f else .45f
            }
            tiles.forEachIndexed { index,tile -> tile.setOnClickListener { choice = index == 1; update() } }
            applyButton.setOnClickListener {
                if (choice && !Discreet.active(ctx)) {
                    startActivity(Intent(ctx,DiscreetActivity::class.java).putExtra("fromIconPicker",true))
                    finish()
                    return@setOnClickListener
                }
                try {
                    LauncherIcon.select(ctx,choice)
                    active = choice
                    note.text = "Launcher icon and name changed. You can switch back here at any time."
                } catch (_: Exception) {
                    note.text = "Android could not apply the icon. Please try again."
                    active = LauncherIcon.selected(ctx)
                }
                update()
            }
            update()
        }
    }
}
