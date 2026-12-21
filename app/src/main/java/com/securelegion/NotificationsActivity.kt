package com.securelegion

import com.securelegion.design.SettingsPage
import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.content.ContextCompat

class NotificationsActivity : AppCompatActivity() {

    private lateinit var toggleNotifications: SwitchCompat
    private lateinit var toggleMessageContent: SwitchCompat
    private lateinit var toggleSound: SwitchCompat

    private val requestPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted: Boolean ->
        if (isGranted) {
            Log.i("Notifications", "POST_NOTIFICATIONS permission granted")
            toggleNotifications.isChecked = true
            saveSettings()
        } else {
            Log.w("Notifications", "POST_NOTIFICATIONS permission denied")
            toggleNotifications.isChecked = false
            saveSettings()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val page = SettingsPage(this, "Notifications", R.drawable.ic_notification_bell)
        page.heading("Message alerts")
        toggleNotifications = page.toggle(R.id.toggleNotifications, R.drawable.ic_bell,
            "Enable Notifications", "Show alerts for new messages")
        toggleMessageContent = page.toggle(R.id.toggleMessageContent, R.drawable.ic_nav_chat,
            "Show Message Content", "Include message text in notifications")
        toggleSound = page.toggle(R.id.toggleSound, R.drawable.ic_speaker,
            "Notification Sound", "Play a sound when a message arrives")

        setupBackButton()
        loadSettings()
        // setupBottomNavigation() // REMOVED: This layout doesn't have bottom nav
        setupToggleSwitches()
    }

    private fun setupBackButton() {
        findViewById<View>(R.id.backButton).setOnClickListener {
            finish()
        }
    }

    private fun setupToggleSwitches() {
        // Toggle Notifications
        toggleNotifications.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                // Trying to enable notifications
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    // Android 13+ requires permission
                    when {
                        ContextCompat.checkSelfPermission(
                            this,
                            Manifest.permission.POST_NOTIFICATIONS
                        ) == PackageManager.PERMISSION_GRANTED -> {
                            // Permission already granted
                            saveSettings()
                        }
                        else -> {
                            // Request permission
                            toggleNotifications.isChecked = false
                            requestPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                } else {
                    // Android 12 and below - no permission needed
                    saveSettings()
                }
            } else {
                // Disabling notifications
                saveSettings()
            }
        }

        // Toggle Message Content
        toggleMessageContent.setOnCheckedChangeListener { _, _ ->
            saveSettings()
        }

        // Toggle Sound
        toggleSound.setOnCheckedChangeListener { _, _ ->
            saveSettings()
        }
    }

    private fun loadSettings() {
        val prefs = getSharedPreferences("notifications_prefs", Context.MODE_PRIVATE)

        // Check if permission is granted for Android 13+
        val notificationsEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val hasPermission = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            prefs.getBoolean("notifications_enabled", true) && hasPermission
        } else {
            prefs.getBoolean("notifications_enabled", true)
        }

        val messageContentEnabled = prefs.getBoolean("message_content_enabled", false)
        val soundEnabled = prefs.getBoolean("sound_enabled", true)

        // Update UI to reflect loaded settings
        toggleNotifications.isChecked = notificationsEnabled
        toggleMessageContent.isChecked = messageContentEnabled
        toggleSound.isChecked = soundEnabled

        Log.i("Notifications", "Loaded settings - Notifications: $notificationsEnabled, Content: $messageContentEnabled, Sound: $soundEnabled")
    }

    private fun saveSettings() {
        val prefs = getSharedPreferences("notifications_prefs", Context.MODE_PRIVATE)
        prefs.edit().apply {
            putBoolean("notifications_enabled", toggleNotifications.isChecked)
            putBoolean("message_content_enabled", toggleMessageContent.isChecked)
            putBoolean("sound_enabled", toggleSound.isChecked)
            apply()
        }
        Log.i("Notifications", "Saved settings - Notifications: ${toggleNotifications.isChecked}, Content: ${toggleMessageContent.isChecked}, Sound: ${toggleSound.isChecked}")
    }

    private fun setupBottomNavigation() {
        BottomNavigationHelper.setupBottomNavigation(this)
    }
}
