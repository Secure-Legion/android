package com.securelegion.services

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

/** The foreground notification takes over from the boot reminder when Tor starts. */
internal object SignInNotification {
    const val BOOT_ID = 9901
    private const val BOOT_CHANNEL = "boot_restart_channel"

    fun build(context: Context, channel: String): Notification {
        val intent = Intent(context, LockActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or
                Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        // Keep this distinct from chat notification intents carrying a contact or message.
        val tap = PendingIntent.getActivity(
            context, BOOT_ID, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(context, channel)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(context.getString(R.string.signed_out_title))
            .setContentText(context.getString(R.string.signed_out_action))
            .setContentIntent(tap)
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

    fun showWhileWaiting(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        if (!manager.areNotificationsEnabled()) return
        manager.createNotificationChannel(
            NotificationChannel(BOOT_CHANNEL, "Service Restart", NotificationManager.IMPORTANCE_LOW).apply {
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
            }
        )
        manager.notify(BOOT_ID, build(context, BOOT_CHANNEL))
    }

    fun clearBootReminder(context: Context) {
        context.getSystemService(NotificationManager::class.java).cancel(BOOT_ID)
    }
}
