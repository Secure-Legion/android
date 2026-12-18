package com.securelegion.privacy

import android.app.*
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.SystemClock
import android.util.Base64
import androidx.core.app.NotificationCompat
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.securelegion.*
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.RustBridge
import java.security.MessageDigest
import java.security.SecureRandom

internal object Discreet {
    private const val SHORTCUT = "calculator"
    private const val CHANNEL = "private_alerts_v1"
    private const val ID = 674301
    private fun mode(c: Context) = c.createDeviceProtectedStorageContext().getSharedPreferences("discreet_settings", Context.MODE_PRIVATE)
    fun active(c: Context) = mode(c).getBoolean("enabled",false)
    fun generic(c: Context) = mode(c).getBoolean("generic",false)
    private fun secrets(c: Context): SharedPreferences {
        val app = c.applicationContext
        val key = MasterKey.Builder(app,"calculator_local_v1").setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        return EncryptedSharedPreferences.create(app,"calculator_verifier",key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
    }
    private fun b64(v: ByteArray) = Base64.encodeToString(v,Base64.NO_WRAP)
    private fun checkPin(prefs: SharedPreferences,pin: String): Boolean {
        val salt = Base64.decode(prefs.getString("salt",null) ?: return false,Base64.NO_WRAP)
        val expected = Base64.decode(prefs.getString("hash",null) ?: return false,Base64.NO_WRAP)
        val actual = RustBridge.hashPassword(pin,salt)
        return try { MessageDigest.isEqual(expected,actual) } finally { actual.fill(0); expected.fill(0) }
    }
    fun collides(c: Context,pin: String): Boolean = active(c) && pin.length == 6 &&
        runCatching { checkPin(secrets(c),pin) }.getOrDefault(true)

    @Synchronized fun enable(c: Context, pin: String, epoch: Long) {
        require(pin.length == 6 && pin.all { it in '0'..'9' })
        require(!KeyManager.getInstance(c).verifyDevicePassword(pin) && !DuressPinActivity.verifyDuressPin(c,pin))
        val salt = SecureRandom().generateSeed(16)
        val hash = RustBridge.hashPassword(pin,salt)
        try {
            check(epoch == AppGuard.generation)
            check(secrets(c).edit().clear().putString("salt",b64(salt)).putString("hash",b64(hash)).commit())
            check(mode(c).edit().putBoolean("enabled",true).putBoolean("generic",false).commit())
        } finally { hash.fill(0) }
        resetNotices(c)
    }

    @Synchronized fun attempt(c: Context,pin: String): Boolean {
        if (!active(c) || pin.length != 6) return false
        val prefs = secrets(c)
        val now = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val previous = prefs.getLong("elapsed",0)
        val wait = Calculation.delaySeconds(prefs.getInt("failures",0)) * 1000L
        if (wait > 0 && (if (elapsed >= previous) elapsed - previous else now - prefs.getLong("wall",now)) < wait)
            return false
        val count = (prefs.getInt("failures",0)+1).coerceAtMost(10)
        // Persist before checking, including across a process death in the hash call.
        check(prefs.edit().putInt("failures",count).putLong("wall",now).putLong("elapsed",elapsed).commit())
        if (!checkPin(prefs,pin)) return false
        return prefs.edit().remove("failures").remove("wall").remove("elapsed").commit()
    }

    @Synchronized fun disable(c: Context) {
        check(mode(c).edit().clear().commit())
        runCatching { secrets(c).edit().clear().commit() }
        restoreLauncher(c)
        resetNotices(c)
    }

    private fun restoreLauncher(c: Context) {
        if (BuildConfig.APPLICATION_ID != "com.securelegion.fdroid.pqtest") return
        if (LauncherIcon.selected(c)) LauncherIcon.select(c,false)
        // Disable only a legacy pin from an earlier test build, if still present.
        runCatching { c.getSystemService(android.content.pm.ShortcutManager::class.java).disableShortcuts(listOf(SHORTCUT)) }
    }

    fun clearedAccount(c: Context) {
        mode(c).edit().clear().commit()
        restoreLauncher(c)
    }

    fun alerts(c: Context, enabled: Boolean) {
        check(mode(c).edit().putBoolean("generic",enabled).commit())
        resetNotices(c)
    }

    private fun resetNotices(c: Context) {
        val manager = c.getSystemService(NotificationManager::class.java)
        manager.cancelAll()
        if (active(c)) {
            for (posted in manager.activeNotifications) {
                if (posted.notification.flags and Notification.FLAG_FOREGROUND_SERVICE != 0) {
                    manager.notify(posted.tag,posted.id,neutral(c,true))
                }
            }
        }
        runCatching { com.securelegion.services.TorService.refreshSessionNotification(c.applicationContext) }
    }

    private fun neutral(c: Context,ongoing: Boolean): Notification {
        val manager = c.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL,"Private activity",NotificationManager.IMPORTANCE_LOW).apply {
            setShowBadge(false)
            setSound(null,null)
            enableVibration(false)
        })
        val pending = PendingIntent.getActivity(c,ID,Intent(c,SplashActivity::class.java)
            .setAction(Intent.ACTION_MAIN),PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(c,CHANNEL)
            .setSmallIcon(android.R.drawable.stat_notify_more)
            .setContentTitle(if (ongoing) "Background activity" else "New activity")
            .setSilent(true).setOnlyAlertOnce(true).setShowWhen(false).setNumber(0)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET).setOngoing(ongoing)
            .setAutoCancel(!ongoing).setContentIntent(pending).build()
    }

    fun foreground(c: Context,normal: Notification) = if (active(c)) neutral(c,true) else normal

    /** True means the caller must not publish the original notice. */
    fun handled(c: Context, message: Boolean = true): Boolean {
        if (!active(c)) return false
        if (message && generic(c) && c.getSharedPreferences("notifications_prefs",Context.MODE_PRIVATE)
                .getBoolean("notifications_enabled",true)) {
            c.getSystemService(NotificationManager::class.java).notify(ID,neutral(c,false))
        }
        return true
    }
}
