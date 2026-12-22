package com.securelegion.services

import com.securelegion.privacy.Discreet
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.securelegion.LockActivity
import com.securelegion.R
import com.securelegion.utils.SessionManager

/** A standalone reminder survives a stopped tunnel. The foreground service replaces it on start. */
internal object SignInNotification {
    // IDs 6000..15999 are reserved for chat alerts and cleared when Chats resumes.
    const val BOOT_ID = 1002
    private const val LEGACY_BOOT_ID = 9901
    private const val BOOT_CHANNEL = "boot_restart_channel"

    fun clearLegacyReminder(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (manager.activeNotifications.any {
                it.id == LEGACY_BOOT_ID && it.notification.channelId == BOOT_CHANNEL
            }) {
            manager.cancel(LEGACY_BOOT_ID)
        }
    }

    fun tapIntent(context: Context, connect: Boolean): PendingIntent {
        val intent = Intent(context, LockActivity::class.java).apply {
            if (connect) action = LockActivity.ACTION_CONNECT
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        // Keep this distinct from chat notification intents carrying a contact or message.
        return PendingIntent.getActivity(
            context, BOOT_ID, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    fun build(context: Context, channel: String, tunnelOff: Boolean = false): Notification {
        val promptForSignIn = !tunnelOff || SessionManager.needsSignIn
        val locked = !tunnelOff && TorService.isRunning() && SessionManager.needsSignIn
        return NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(context.getString(
                if (locked) R.string.secure_locked_title
                else if (promptForSignIn) R.string.signed_out_title else R.string.tunnel_off_title
            ))
            .setContentText(context.getString(when {
                locked -> R.string.secure_locked_action
                !tunnelOff -> R.string.signed_out_action
                promptForSignIn -> R.string.tunnel_off_locked_action
                else -> R.string.tunnel_off_action
            }))
            .setContentIntent(tapIntent(context, connect = tunnelOff))
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setSilent(true)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .setShowWhen(false)
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                }
            }
            .build()
    }

    fun showWhileWaiting(context: Context, tunnelOff: Boolean = false) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!manager.areNotificationsEnabled()) return
        manager.createNotificationChannel(
            NotificationChannel(BOOT_CHANNEL, "Service Restart", NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
            }
        )
        if (!Discreet.handled(context,false)) manager.notify(BOOT_ID, build(context, BOOT_CHANNEL, tunnelOff))
    }

    fun clearBootReminder(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(BOOT_ID)
    }
}
