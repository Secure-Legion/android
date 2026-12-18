package com.securelegion.utils

import android.content.Context
import com.google.android.material.bottomsheet.BottomSheetDialog

/**
 * BottomSheetDialog with glassmorphic blur behind.
 * Automatically applies window blur on API 31+ via GlassEffect.
 */
class GlassBottomSheetDialog(context: Context) : BottomSheetDialog(context) {

    companion object {
        private val open = java.util.WeakHashMap<GlassBottomSheetDialog,Boolean>()
        internal fun dismissForLock() {
            open.keys.toList().forEach { if (it.isShowing) it.dismiss() }
        }
    }

    override fun onStart() {
        super.onStart()
        window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        open[this] = true
        GlassEffect.applyToBottomSheet(this)
    }

    override fun onStop() {
        open.remove(this)
        super.onStop()
    }
}
