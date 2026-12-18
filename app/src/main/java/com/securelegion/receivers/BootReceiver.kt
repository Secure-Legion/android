package com.securelegion.receivers

import com.securelegion.privacy.Discreet
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.os.UserManagerCompat
import com.securelegion.SecureRuntime
import com.securelegion.LockActivity
import com.securelegion.services.SignInNotification
import com.securelegion.utils.SessionManager
import com.securelegion.R
import com.securelegion.crypto.KeyManager
import com.securelegion.services.TorService
import com.securelegion.workers.MessageRetryWorker

/**
 * Boot receiver - starts TorService and background workers after device boot
 *
 * This ensures:
 * 1. TorService restarts automatically after reboot
 * 2. Message retry worker is scheduled
 * 3. User can receive messages without opening the app
 */
class BootReceiver : BroadcastReceiver() {

    companion object {
        private const val TAG = "BootReceiver"
        private const val CHANNEL_ID = "boot_restart_channel"
    }

    override fun onReceive(context: Context, intent: Intent) {
        // SECURITY: Validate intent action to prevent malicious broadcasts
        val action = intent.action
        if (action == null) {
            Log.w(TAG, "Ignoring broadcast with null action")
            return
        }

        // Only accept legitimate boot broadcast actions
        val validActions = setOf(
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_LOCKED_BOOT_COMPLETED,
            "android.intent.action.QUICKBOOT_POWERON"
        )

        if (action !in validActions) {
            Log.w(TAG, "Ignoring invalid intent action: $action")
            return
        }

        // NOTE: BOOT_COMPLETED is a protected broadcast — only the system can send it.
        // Android includes system extras (e.g. android.intent.extra.user_handle) so we
        // must not reject broadcasts with extras present.

        // Wait for Android to make encrypted account storage available.
        if (!UserManagerCompat.isUserUnlocked(context)) return
        SecureRuntime.initializeAfterUnlock(context)

        Log.i(TAG, "Device boot completed (action=$action) - initializing Secure Legion services")

        try {
            // Only start services if account is initialized
            val keyManager = KeyManager.getInstance(context)
            if (!keyManager.isInitialized()) {
                Log.d(TAG, "No account initialized - skipping service startup")
                return
            }

            // Don't publish the user's .onion address on boot if the seed is still wrapped.
            // Without an unlocked seed we cannot decrypt incoming messages, and publishing
            // the HS would leak reachability + crash every inbound handler on DB access.
            // TorService will be started by LockActivity after the user unlocks.
            if (keyManager.isSeedWrapped()) {
                Log.i(TAG, "Seed is wrapped - deferring TorService startup until user unlocks")
                // Still schedule the retry worker (it's a no-op while locked, idempotent to schedule)
                MessageRetryWorker.schedule(context)
                return
            }

            Log.i(TAG, "Account found - starting background services")

            // 1. Start TorService (foreground service) — respect the user's Secure Network kill-switch
            if (TorService.isUserDisabled(context)) {
                Log.i(TAG, "TorService auto-start skipped — user disabled Tor on Secure Network page")
            } else {
                if (!SessionManager.needsSignIn && !TorService.isRunning()) {
                    showBootNotification(context)
                }
                val torIntent = Intent(context, TorService::class.java)
                torIntent.action = TorService.ACTION_START_TOR
                context.startForegroundService(torIntent)
                Log.i(TAG, "TorService started")
            }

            // 2. Schedule MessageRetryWorker (periodic background task)
            MessageRetryWorker.schedule(context)
            Log.i(TAG, "MessageRetryWorker scheduled")

            Log.i(TAG, "All background services initialized successfully")

        } catch (e: Exception) {
            Log.e(TAG, "Failed to start services on boot", e)
        }
    }

    private fun showBootNotification(context: Context) {
        val notificationManager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

        // Create channel if needed
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Service Restart",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Notifies when Secure Legion restarts after device reboot"
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
            }
            notificationManager.createNotificationChannel(channel)
        }

        val tapIntent = Intent(context, LockActivity::class.java).apply {
            putExtra("TARGET_ACTIVITY", "MainActivity")
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context, 0, tapIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText("Reconnecting...")
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()

        if (!Discreet.handled(context,false)) notificationManager.notify(SignInNotification.BOOT_ID, notification)
    }
}
