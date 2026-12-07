package com.securelegion

import android.content.Context
import android.content.Intent
import android.widget.RadioButton
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.doesNotExist
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.services.TorConnectionUiStatus
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class TorBridgeStatusDeviceTest {
    @Test fun savedBridgeChoiceCannotChangeTheStatusOrOfferAWorkingPicker() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val prefs = context.getSharedPreferences("tor_settings", Context.MODE_PRIVATE)
        val oldChoice = prefs.getString("bridge_type", null)
        val oldTestnet = prefs.all["testnet_mode"] as? Boolean
        val oldRestart = prefs.all["bridge_config_changed"] as? Boolean
        try {
            prefs.edit().putString("bridge_type", "obfs4").remove("bridge_config_changed").commit()
            assertTrue(TorConnectionUiStatus.connectedBanner(receivable = false) in
                setOf(R.string.tor_connected_direct, R.string.tor_connected_bridge_unknown))
            assertTrue(TorConnectionUiStatus.connectedBanner(receivable = true) in
                setOf(R.string.tor_receivable_direct, R.string.tor_receivable_bridge_unknown))

            val intent = Intent(context, BridgeActivity::class.java).putExtra("FROM_SPLASH", true)
            ActivityScenario.launch<BridgeActivity>(intent).use {
                onView(withText(R.string.tor_bridges_unavailable)).check(matches(isDisplayed()))
                onView(isAssignableFrom(RadioButton::class.java)).check(doesNotExist())
                onView(withId(R.id.saveButton)).perform(click())
            }
            assertFalse(prefs.getBoolean("bridge_config_changed", false))
        } finally {
            prefs.edit().apply {
                putString("bridge_type", oldChoice)
                if (oldTestnet == null) remove("testnet_mode") else putBoolean("testnet_mode", oldTestnet)
                if (oldRestart == null) remove("bridge_config_changed") else putBoolean("bridge_config_changed", oldRestart)
            }.commit()
        }
    }
}
