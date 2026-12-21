package com.securelegion

import android.content.res.Configuration
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.view.descendants
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.design.Design
import com.securelegion.design.DisplayMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DisplayModeTest {
    // Run in separate processes so the startup preference must survive a cold launch.
    @Test fun startupMode() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone") && app.packageName.endsWith(".pqtest"))
        val expected = args.getString("expectedMode") ?: "dark"
        val prefs = app.getSharedPreferences("app_settings", 0)
        assertEquals(expected, prefs.getString("app_theme_mode", null))
        assertEquals(expected, DisplayMode.current(prefs))
        val delegate = when (expected) {
            "dark" -> AppCompatDelegate.MODE_NIGHT_YES
            "light" -> AppCompatDelegate.MODE_NIGHT_NO
            else -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
        }
        assertEquals(delegate, AppCompatDelegate.getDefaultNightMode())
        val systemNight = android.content.res.Resources.getSystem().configuration.uiMode and
            Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        val dark = expected == "dark" || (expected == "system" && systemNight)
        ActivityScenario.launch(WelcomeActivity::class.java).use { scenario ->
            scenario.onActivity {
                assertEquals(dark, Design(it).dark)
                assertEquals("gray", Design.readPalette(it))
            }
        }
        ActivityScenario.launch(CreateAccountActivity::class.java).use { scenario ->
            scenario.onActivity { assertEquals(dark, Design(it).dark) }
        }
        ActivityScenario.launch(AppearanceActivity::class.java).use { scenario ->
            scenario.onActivity { screen ->
                assertEquals(dark, Design(screen).dark)
                fun button(mode: String) = (screen.window.decorView as ViewGroup).descendants
                    .filterIsInstance<TextView>().single { it.text.toString().equals(mode, ignoreCase = true) }
                assertTrue(button(expected).isSelected)
                args.getString("chooseMode")?.let { next ->
                    assertTrue(button(next).performClick())
                    assertEquals(next, DisplayMode.current(prefs))
                }
            }
        }
    }
}
