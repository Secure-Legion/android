package com.securelegion

import android.graphics.Color
import android.view.View
import android.view.Window
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

internal interface KeyboardVisibilityListener {
    fun onKeyboardVisibilityChanged(visible: Boolean)
}

/** Keep interactive content inside the bars, cutout and keyboard on every window size. */
internal fun Window.applyContentInsets(keyboardListener: KeyboardVisibilityListener? = null) {
    WindowCompat.enableEdgeToEdge(this)
    val content = findViewById<View>(android.R.id.content) ?: return
    if (content.background == null) content.setBackgroundColor(Color.BLACK)
    WindowCompat.getInsetsController(this, decorView).apply {
        isAppearanceLightStatusBars = false
        isAppearanceLightNavigationBars = false
    }
    val types = WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or
        WindowInsetsCompat.Type.ime()
    var keyboardVisible = false
    ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
        val safe = insets.getInsets(types)
        view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
        val visible = insets.isVisible(WindowInsetsCompat.Type.ime())
        if (keyboardVisible != visible) {
            keyboardVisible = visible
            keyboardListener?.onKeyboardVisibilityChanged(visible)
        }
        WindowInsetsCompat.CONSUMED
    }
    ViewCompat.requestApplyInsets(content)
}
