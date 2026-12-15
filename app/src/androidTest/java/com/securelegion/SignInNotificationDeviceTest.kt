package com.securelegion

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.KeyManager
import com.securelegion.services.SignInNotification
import com.securelegion.utils.SessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeFalse
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SignInNotificationDeviceTest {
    @Test fun silentReminderRoutesToLockAndClearsOnSignIn() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        // Exercise synthetic session transitions only on a blank test installation.
        assumeFalse(KeyManager.getInstance(context).isInitialized())
        val manager = context.getSystemService(NotificationManager::class.java)
        assumeTrue(manager.areNotificationsEnabled())
        fun reminders() = manager.activeNotifications.filter { it.id == SignInNotification.BOOT_ID }
        fun awaitCount(expected: Int) {
            val deadline = SystemClock.elapsedRealtime() + 3000
            while (reminders().size != expected && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(50)
            }
            assertEquals(expected, reminders().size)
        }

        try {
            SessionManager.setLocked(context, promptForSignIn = false)
            assertFalse(SessionManager.needsSignIn)
            awaitCount(0)
            SessionManager.setLocked(context)
            SessionManager.setLocked(context)
            awaitCount(1)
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
            awaitCount(0)
            assertFalse(SessionManager.needsSignIn)
        } finally {
            SessionManager.setLocked(context, promptForSignIn = false)
        }
    }
}
