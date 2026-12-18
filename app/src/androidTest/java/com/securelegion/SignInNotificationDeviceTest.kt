package com.securelegion

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.action.ViewActions.replaceText
import androidx.test.espresso.assertion.ViewAssertions.doesNotExist
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isDisplayed
import androidx.test.espresso.matcher.ViewMatchers.isSelected
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.KeyManager
import com.securelegion.services.SignInNotification
import com.securelegion.services.TorService
import com.securelegion.utils.SessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.hamcrest.CoreMatchers.startsWith
import org.web3j.crypto.MnemonicUtils
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class SignInNotificationDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val manager = context.getSystemService(NotificationManager::class.java)

    private fun reminders() = manager.activeNotifications.filter { it.id == SignInNotification.BOOT_ID }

    private fun awaitReminder(title: String?) {
        fun matches(): Boolean {
            val active = reminders()
            if (title == null) return active.isEmpty()
            return active.singleOrNull()?.notification?.extras?.getString(Notification.EXTRA_TITLE) == title
        }
        val deadline = SystemClock.elapsedRealtime() + 5000
        while (!matches() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
        assertTrue("Expected reminder title $title", matches())
    }

    @Test fun silentReminderRoutesToLockAndClearsOnSignIn() {
        // Exercise synthetic session transitions only on a blank test installation.
        assumeFalse(KeyManager.getInstance(context).isInitialized())
        assumeFalse(TorService.isUserDisabled(context))
        assumeTrue(manager.areNotificationsEnabled())

        try {
            SessionManager.setLocked(context, promptForSignIn = false)
            assertFalse(SessionManager.needsSignIn)
            awaitReminder(null)
            SessionManager.setLocked(context)
            SessionManager.setLocked(context)
            awaitReminder("Signed out of Secure")
            assertTrue(SessionManager.isLocked(context))
            val notification = reminders().single().notification
            assertEquals("Signed out of Secure", notification.extras.getString(Notification.EXTRA_TITLE))
            assertEquals("Tap to sign back in", notification.extras.getString(Notification.EXTRA_TEXT))
            assertEquals(Notification.VISIBILITY_PRIVATE, notification.visibility)
            assertTrue(notification.flags and Notification.FLAG_ONLY_ALERT_ONCE != 0)
            assertTrue(notification.flags and Notification.FLAG_ONGOING_EVENT != 0)
            val expected = PendingIntent.getActivity(
                context, SignInNotification.BOOT_ID, Intent(context, LockActivity::class.java),
                PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE
            )
            assertTrue(expected != null)
            assertEquals(expected, notification.contentIntent)
            SessionManager.setUnlocked(context)
            awaitReminder(null)
            assertFalse(SessionManager.needsSignIn)
        } finally {
            SessionManager.setLocked(context, promptForSignIn = false)
        }
    }

    @Test fun disabledTunnelStaysOffAcrossSessionChanges() {
        assumeFalse(KeyManager.getInstance(context).isInitialized())
        assumeFalse(TorService.isUserDisabled(context))
        assumeTrue(manager.areNotificationsEnabled())
        try {
            SessionManager.setUnlocked(context)
            TorService.setUserDisabled(context, true)
            awaitReminder("Secure Disconnected")
            val reminder = reminders().single().notification
            assertEquals("Tap to connect and receive messages",
                reminder.extras.getString(Notification.EXTRA_TEXT))
            assertEquals(Notification.VISIBILITY_PRIVATE, reminder.visibility)
            SessionManager.setLocked(context)
            awaitReminder("Signed out of Secure")
            SessionManager.setUnlocked(context)
            awaitReminder("Secure Disconnected")
            assertTrue(TorService.isUserDisabled(context))
            assertFalse(TorService.isRunning())
            TorService.setUserDisabled(context, false)
            awaitReminder(null)
        } finally {
            TorService.setUserDisabled(context, false)
            SessionManager.setLocked(context, promptForSignIn = false)
        }
    }

    // Opt in only on a disposable emulator. Each profile test starts with a blank install.
    private fun createTestProfile(password: String? = null): KeyManager {
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        val keys = KeyManager.getInstance(context)
        assumeFalse(keys.isInitialized())
        assumeTrue(manager.areNotificationsEnabled())
        assumeFalse(TorService.isUserDisabled(context))
        keys.initializeFromSeed(MnemonicUtils.generateMnemonic(SecureRandom().generateSeed(32)))
        keys.setupAccountPassword(password ?: keys.generateSystemPasswordPublic(), isUserDefined = password != null)
        keys.precomputeAllOnionAddresses()
        keys.storeUsernameFromDeviceSync("TunnelTest")
        keys.storeIPFSCID("local-test")
        keys.storeContactPin("012345")
        SessionManager.setUnlocked(context)
        return keys
    }

    private fun startCooldown() {
        // Exercise a stop while startup is still waiting for the previous tunnel to shut down.
        val dir = context.filesDir.resolve("tor").apply { mkdirs() }
        dir.resolve("last_shutdown_time").writeText(System.currentTimeMillis().toString())
    }

    private fun awaitTunnelStart() {
        val deadline = SystemClock.elapsedRealtime() + 10000
        while (!TorService.isRunning() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
        instrumentation.waitForIdleSync()
        assertTrue(SessionManager.isUnlocked(context))
        assertTrue(TorService.isRunning())
        assertFalse(TorService.isUserDisabled(context))
        awaitReminder(null)
    }

    private fun turnOff() {
        onView(withId(R.id.networkToggle)).perform(click())
        onView(withId(android.R.id.button1)).perform(click())
        awaitReminder("Secure Disconnected")
        instrumentation.waitForIdleSync()
        assertTrue(TorService.isUserDisabled(context))
        assertFalse(TorService.isRunning())
    }

    private fun assertConnectingInMessages() {
        onView(withId(R.id.chatListContainer)).check(matches(isDisplayed()))
        onView(withId(R.id.tabMessages)).check(matches(isSelected()))
        onView(withId(R.id.torStatusText)).check(matches(withText(startsWith("Connecting"))))
        onView(withId(R.id.networkToggle)).check(doesNotExist())
    }

    private fun openNetworkSettings() {
        instrumentation.startActivitySync(Intent(context, TorHealthActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        })
    }

    @Test fun passwordlessNotificationReconnectsColdAndWarm() {
        val keys = createTestProfile()
        ActivityScenario.launch(TorHealthActivity::class.java).use {
            turnOff()
            keys.clearSeedCache()
            SessionManager.setLocked(context, promptForSignIn = false)
            repeat(2) { attempt ->
                // The first tap creates MainActivity. The second must reuse it and leave Groups.
                startCooldown()
                reminders().single().notification.contentIntent.send()
                awaitTunnelStart()
                assertConnectingInMessages()
                if (attempt == 0) {
                    onView(withId(R.id.tabGroups)).perform(click())
                    onView(withId(R.id.groupsView)).check(matches(isDisplayed()))
                }
                openNetworkSettings()
                turnOff()
                SystemClock.sleep(1500)
                assertFalse(TorService.isRunning())
                awaitReminder("Secure Disconnected")
            }
        }
    }

    @Test fun notificationWaitsForSuccessfulAuthentication() {
        val password = java.util.UUID.randomUUID().toString()
        val keys = createTestProfile(password)
        ActivityScenario.launch(TorHealthActivity::class.java).use {
            turnOff()
            keys.clearSeedCache()
            SessionManager.setLocked(context)
            awaitReminder("Signed out of Secure")
            val monitor = instrumentation.addMonitor(LockActivity::class.java.name, null, false)
            try {
                reminders().single().notification.contentIntent.send()
                val lock = instrumentation.waitForMonitorWithTimeout(monitor, 10000)
                assertTrue(lock is LockActivity)
                instrumentation.waitForIdleSync()
                assertTrue(TorService.isUserDisabled(context))
                assertFalse(TorService.isRunning())
                startCooldown()
                onView(withId(R.id.passwordInput)).perform(replaceText(password))
                onView(withId(R.id.unlockButton)).perform(click())
                awaitTunnelStart()
                assertConnectingInMessages()
                openNetworkSettings()
                turnOff()
            } finally {
                instrumentation.removeMonitor(monitor)
            }
        }
    }

    @Test fun inAppConnectStartsTunnelWithoutOpeningSettings() {
        createTestProfile()
        TorService.setUserDisabled(context, true)
        ActivityScenario.launch(MainActivity::class.java).use { screen ->
            val monitor = instrumentation.addMonitor(TorHealthActivity::class.java.name, null, false)
            try {
                awaitReminder("Secure Disconnected")
                assertFalse(TorService.isRunning())
                onView(withId(R.id.torStatusText)).check(matches(withText("Disconnected")))
                startCooldown()
                onView(withId(R.id.torStatusPill)).perform(click())
                awaitTunnelStart()
                assertConnectingInMessages()
                screen.onActivity {
                    TorService.setUserDisabled(it, true)
                    it.stopService(Intent(it, TorService::class.java))
                }
                awaitReminder("Secure Disconnected")
                startCooldown()
                onView(withId(R.id.torStatusPill)).perform(click())
                awaitTunnelStart()
                assertConnectingInMessages()
                assertEquals(0, monitor.hits)
            } finally {
                instrumentation.removeMonitor(monitor)
                TorService.setUserDisabled(context, true)
                context.stopService(Intent(context, TorService::class.java))
            }
        }
    }
}
