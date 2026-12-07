package com.securelegion

import android.app.Activity
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.os.SystemClock
import android.view.View
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.action.GeneralLocation
import androidx.test.espresso.action.GeneralSwipeAction
import androidx.test.espresso.action.Press
import androidx.test.espresso.action.Swipe
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class PhotoPreviewDeviceTest {
    @Test fun cancelAndConfirmEditedPhoto() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val original = File.createTempFile("preview-test-", ".png", context.cacheDir)
        try {
            val bitmap = Bitmap.createBitmap(640, 480, Bitmap.Config.ARGB_8888)
            bitmap.eraseColor(Color.WHITE)
            original.outputStream().use { assertTrue(bitmap.compress(Bitmap.CompressFormat.PNG, 100, it)) }
            bitmap.recycle()
            val intent = ImagePreviewActivity.createIntent(context, Uri.fromFile(original))
            ActivityScenario.launchActivityForResult<ImagePreviewActivity>(intent).use { screen ->
                waitForPreview(screen)
                onView(withId(R.id.btnClose)).perform(click())
                assertEquals(Activity.RESULT_CANCELED, finishedResult(screen).resultCode)
            }
            ActivityScenario.launchActivityForResult<ImagePreviewActivity>(intent).use { screen ->
                waitForPreview(screen)
                onView(withId(R.id.btnDraw)).perform(click())
                screen.onActivity { assertTrue("Draw tools should open", it.findViewById<View>(R.id.colorPickerStrip).isShown) }
                onView(withId(R.id.photoEditorView)).perform(GeneralSwipeAction(Swipe.SLOW,
                    GeneralLocation.translate(GeneralLocation.CENTER, -0.15f, 0f),
                    GeneralLocation.translate(GeneralLocation.CENTER, 0.15f, 0f), Press.FINGER))
                screen.onActivity { activity ->
                    val view = activity.findViewById<View>(R.id.photoEditorView)
                    val preview = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
                    try {
                        view.draw(Canvas(preview))
                        assertTrue("The stroke should be visible before Send", containsRedStroke(preview))
                    } finally { preview.recycle() }
                }
                onView(withId(R.id.btnSend)).perform(click())
                val result = finishedResult(screen)
                assertEquals(Activity.RESULT_OK, result.resultCode)
                val edited = requireNotNull(ImagePreviewActivity.resultFile(context, result.resultData))
                try {
                    assertFalse(original.readBytes().contentEquals(edited.readBytes()))
                    val output = edited.readBytes()
                    val sent = android.graphics.BitmapFactory.decodeByteArray(output, 0, output.size)
                    try {
                        assertTrue("Drawing must be present in the outgoing photo", containsRedStroke(sent))
                    } finally { sent.recycle() }
                } finally { edited.delete() }
            }
        } finally { original.delete() }
    }

    private fun containsRedStroke(bitmap: Bitmap): Boolean {
        val pixels = IntArray(bitmap.width * bitmap.height)
        bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
        return pixels.any { Color.red(it) > Color.green(it) + 70 && Color.red(it) > Color.blue(it) + 70 }
    }

    private fun waitForPreview(screen: ActivityScenario<ImagePreviewActivity>) {
        val deadline = SystemClock.uptimeMillis() + 5_000
        var ready = false
        while (!ready && SystemClock.uptimeMillis() < deadline) {
            screen.onActivity { ready = it.hasWindowFocus() && it.findViewById<View>(R.id.btnSend).isEnabled }
            if (!ready) SystemClock.sleep(50)
        }
        assertTrue("Photo should stay in the editor until the user confirms", ready)
        InstrumentationRegistry.getInstrumentation().uiAutomation.waitForIdle(350, 5_000)
    }

    private fun finishedResult(screen: ActivityScenario<ImagePreviewActivity>): android.app.Instrumentation.ActivityResult {
        val deadline = SystemClock.uptimeMillis() + 8_000
        while (screen.state != Lifecycle.State.DESTROYED && SystemClock.uptimeMillis() < deadline) {
            SystemClock.sleep(50)
        }
        assertEquals("The editor must finish saving before reading its result", Lifecycle.State.DESTROYED, screen.state)
        return screen.result
    }
}
