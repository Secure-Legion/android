package com.securelegion.design

import android.content.Context
import android.content.SharedPreferences
import androidx.appcompat.app.AppCompatDelegate

internal object DisplayMode {
    private const val KEY = "app_theme_mode"

    fun initialize(context: Context) {
        val prefs = context.getSharedPreferences("app_settings", Context.MODE_PRIVATE)
        if (!prefs.contains(KEY)) {
            // Older installs followed Android until a mode was chosen. Record that
            // choice once, and persist Dark on first launch so updates keep it.
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            val initial = if (info.lastUpdateTime > info.firstInstallTime) "system" else "dark"
            prefs.edit().putString(KEY, initial).apply()
        }
        applyMode(current(prefs))
    }

    fun current(prefs: SharedPreferences): String = prefs.getString(KEY, null) ?: "dark"

    fun select(prefs: SharedPreferences, mode: String) {
        prefs.edit().putString(KEY, mode).apply()
        applyMode(mode)
    }

    private fun applyMode(mode: String) {
        val target = when (mode) {
            "light" -> AppCompatDelegate.MODE_NIGHT_NO
            "system" -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            else -> AppCompatDelegate.MODE_NIGHT_YES
        }
        if (AppCompatDelegate.getDefaultNightMode() != target) {
            AppCompatDelegate.setDefaultNightMode(target)
        }
    }
}
