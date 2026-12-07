package com.securelegion

import android.app.Activity
import android.app.UiAutomation
import android.content.Intent
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.graphics.Rect
import android.os.SystemClock
import android.provider.Settings
import android.view.Surface
import android.view.View
import android.widget.EditText
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.scrollTo
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.LinkedProfileCredentialStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WindowLayoutDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun welcomeActionsAreReachable() {
        ActivityScenario.launch(WelcomeActivity::class.java).use { screen ->
            for (id in listOf(R.id.newAccountButton, R.id.importText, R.id.linkExistingDeviceButton)) {
                onView(withId(id)).perform(scrollTo())
                screen.onActivity { assertInsideWindow(it, id) }
            }
        }
    }

    @Test fun groupComposerClearsKeyboard() {
        ActivityScenario.launch(GroupChatActivity::class.java).use { checkComposer(it) }
    }

    @Test fun groupDraftSurvivesRotation() {
        val ui = InstrumentationRegistry.getInstrumentation().uiAutomation
        val autoRotate = Settings.System.getInt(context.contentResolver, Settings.System.ACCELEROMETER_ROTATION, 1)
        val userRotation = Settings.System.getInt(context.contentResolver, Settings.System.USER_ROTATION, Surface.ROTATION_0)
        ActivityScenario.launch(GroupChatActivity::class.java).use { screen ->
            val initial = screen.resultOrientation()
            var displayRotation = Surface.ROTATION_0
            screen.onActivity {
                displayRotation = it.window.decorView.display.rotation
                it.findViewById<EditText>(R.id.messageInput).setText("Draft before rotation")
            }
            try {
                val turn = if (displayRotation % 2 == 0) Surface.ROTATION_90 else Surface.ROTATION_0
                ui.setRotation(turn)
                val deadline = SystemClock.uptimeMillis() + 5_000
                while (screen.resultOrientation() == initial && SystemClock.uptimeMillis() < deadline) {
                    SystemClock.sleep(50)
                }
                screen.onActivity {
                    assertTrue("The chat must rotate", it.resources.configuration.orientation != initial)
                    assertEquals("Draft before rotation", it.findViewById<EditText>(R.id.messageInput).text.toString())
                    assertInsideWindow(it, R.id.messageInput, checkOrientation = false)
                }
            } finally {
                ui.setRotation(userRotation)
                if (autoRotate != 0) ui.setRotation(UiAutomation.ROTATION_UNFREEZE)
            }
        }
    }

    private fun ActivityScenario<GroupChatActivity>.resultOrientation(): Int {
        var orientation = Configuration.ORIENTATION_UNDEFINED
        onActivity { orientation = it.resources.configuration.orientation }
        return orientation
    }

    @Test fun primaryComposerClearsKeyboard() {
        assumeTrue("Requires a primary profile", KeyManager.getInstance(context).isInitialized())
        val intent = Intent(context, ChatActivity::class.java)
            .putExtra(ChatActivity.EXTRA_CONTACT_ID, Long.MAX_VALUE)
            .putExtra(ChatActivity.EXTRA_CONTACT_NAME, "Layout test")
        ActivityScenario.launch<ChatActivity>(intent).use { checkComposer(it) }
    }

    @Test fun linkedComposerClearsKeyboard() {
        assumeTrue("Requires a linked profile", LinkedProfileCredentialStore(context).activeProfile() != null)
        ActivityScenario.launch(LinkedMessengerActivity::class.java).use { checkComposer(it) }
    }

    @Test fun passwordUnlockStaysReachableWithKeyboard() {
        val keys = KeyManager.getInstance(context)
        assumeTrue("Requires a primary profile with a password", keys.isInitialized() && keys.hasUserDefinedPassword())
        ActivityScenario.launch(LockActivity::class.java).use { screen ->
            onView(withId(R.id.passwordInput)).perform(scrollTo())
            showKeyboard(screen, R.id.passwordInput)
            onView(withId(R.id.unlockButton)).perform(scrollTo())
            screen.onActivity { assertInsideWindow(it, R.id.unlockButton) }
        }
    }

    private fun <T : Activity> checkComposer(screen: ActivityScenario<T>) {
        screen.onActivity { activity ->
            assertInsideWindow(activity, R.id.messageInput)
            activity.findViewById<EditText>(R.id.messageInput).setText("Unsent draft")
        }
        showKeyboard(screen, R.id.messageInput)
        screen.onActivity { activity ->
            assertInsideWindow(activity, R.id.messageInput)
            assertInsideWindow(activity, R.id.sendButton)
            assertEquals("Unsent draft", activity.findViewById<EditText>(R.id.messageInput).text.toString())
        }
    }

    private fun <T : Activity> showKeyboard(screen: ActivityScenario<T>, input: Int) {
        screen.onActivity { activity ->
            val editor = activity.findViewById<EditText>(input)
            editor.requestFocus()
            WindowCompat.getInsetsController(activity.window, editor).show(WindowInsetsCompat.Type.ime())
        }
        val deadline = SystemClock.uptimeMillis() + 5_000
        var keyboardShown = false
        while (!keyboardShown && SystemClock.uptimeMillis() < deadline) {
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()
            screen.onActivity { activity ->
                val content = activity.findViewById<View>(android.R.id.content)
                val insets = ViewCompat.getRootWindowInsets(content) ?: return@onActivity
                keyboardShown = insets.isVisible(WindowInsetsCompat.Type.ime()) &&
                    insets.getInsets(WindowInsetsCompat.Type.ime()).bottom > 0
            }
            if (!keyboardShown) SystemClock.sleep(50)
        }
        assertTrue("Software keyboard must be visible", keyboardShown)
    }

    private fun assertInsideWindow(activity: Activity, id: Int, checkOrientation: Boolean = true) {
        assertEquals(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED, activity.requestedOrientation)
        val decor = activity.window.decorView
        if (checkOrientation) {
            when (InstrumentationRegistry.getArguments().getString("windowOrientation")) {
                "landscape" -> assertTrue("Landscape window expected", decor.width > decor.height)
                "portrait" -> assertTrue("Portrait window expected", decor.height > decor.width)
            }
        }
        val insets = requireNotNull(ViewCompat.getRootWindowInsets(decor)).getInsets(
            WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or
                WindowInsetsCompat.Type.ime()
        )
        val safe = Rect(insets.left, insets.top, decor.width - insets.right, decor.height - insets.bottom)
        val view = activity.findViewById<View>(id)
        val visible = Rect()
        assertTrue("Control is visible", view.getGlobalVisibleRect(visible))
        assertEquals("Control is fully visible", view.height, visible.height())
        assertEquals("Control is fully visible", view.width, visible.width())
        assertTrue("Control $visible must fit inside $safe", safe.contains(visible))
    }
}
