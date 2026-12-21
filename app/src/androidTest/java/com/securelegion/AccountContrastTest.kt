package com.securelegion

import android.content.Intent
import android.content.res.Configuration
import android.graphics.drawable.GradientDrawable
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.graphics.ColorUtils
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AccountContrastTest {
    @Test fun accountFieldsStayReadable() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val app = instrumentation.targetContext
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone") && app.packageName.endsWith(".pqtest"))
        val prefs = app.getSharedPreferences("app_settings", 0)
        val palette = prefs.getString("secure_palette", null)
        val mode = AppCompatDelegate.getDefaultNightMode()
        try {
            for (dark in listOf(false, true)) {
                instrumentation.runOnMainSync {
                    AppCompatDelegate.setDefaultNightMode(if (dark) AppCompatDelegate.MODE_NIGHT_YES
                        else AppCompatDelegate.MODE_NIGHT_NO)
                }
                for (theme in listOf("gray", "navy", "lime")) {
                    prefs.edit().putString("secure_palette", theme).apply()
                    for (restore in listOf(false, true)) {
                        val intent = Intent(app, CreateAccountActivity::class.java)
                            .putExtra("is_restore", restore).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        ActivityScenario.launch<CreateAccountActivity>(intent).use { scenario ->
                            scenario.onActivity { screen ->
                                val night = screen.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
                                assertEquals(dark, night == Configuration.UI_MODE_NIGHT_YES)
                                fun checkContrast(label: String, color: Int, surface: Int) {
                                    val ratio = ColorUtils.calculateContrast(color, surface)
                                    assertTrue("$label $theme dark=$dark restore=$restore contrast=$ratio", ratio >= 4.5)
                                }
                                fun field(id: Int, sample: String) {
                                    val input = screen.findViewById<EditText>(id)
                                    val panel = (input.parent as android.view.View).background as GradientDrawable
                                    val surface = checkNotNull(panel.color).defaultColor
                                    assertTrue(input.isShown)
                                    checkContrast(input.hint.toString(), input.currentHintTextColor, surface)
                                    input.requestFocus()
                                    input.setText(sample)
                                    checkContrast(input.hint.toString(), input.currentTextColor, surface)
                                }
                                field(R.id.usernameInput, "TestUser")
                                screen.findViewById<android.view.View>(R.id.customPasswordSwitch).performClick()
                                field(R.id.passwordInput, "Sample1!")
                                field(R.id.confirmPasswordInput, "Sample2!")
                                val message = screen.findViewById<TextView>(R.id.passwordMatchText)
                                assertTrue(message.isShown)
                                checkContrast("Mismatch", message.currentTextColor, screen.getColor(R.color.surface_black))
                            }
                        }
                    }
                }
            }
        } finally {
            prefs.edit().putString("secure_palette", palette).apply()
            instrumentation.runOnMainSync { AppCompatDelegate.setDefaultNightMode(mode) }
        }
    }
}
