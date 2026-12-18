package com.securelegion.privacy

import android.app.Activity
import android.app.KeyguardManager
import android.content.*
import android.os.Build
import android.os.CancellationSignal
import android.os.PowerManager
import android.view.View
import android.view.WindowManager
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.withResumed
import com.securelegion.*
import com.securelegion.crypto.KeyManager
import com.securelegion.utils.BiometricAuthHelper
import com.securelegion.utils.SessionManager
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.launch

/** Counts visible activities, not focus changes. Switching screens inside the same task and
 * opening a biometric prompt must not trigger a second authentication flow. */
internal object AppGuard {
    const val SCREEN_PRIVACY = "screen_privacy"
    private val started = mutableSetOf<Activity>()
    private var prompt: Pair<Activity,CancellationSignal>? = null
    private var locked = false
    private var verifiedEntry = false
    @Volatile var generation = 0L
        private set

    fun install(context: Context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == Intent.ACTION_SCREEN_OFF) {
                    invalidate(context)
                    started.toList().forEach { activity ->
                        if (activity is CalculatorActivity) activity.clearDisplay()
                        else if (locked) activity.window.decorView.visibility = View.INVISIBLE
                    }
                }
            }
        }
        androidx.core.content.ContextCompat.registerReceiver(context,receiver,IntentFilter(Intent.ACTION_SCREEN_OFF),
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    fun applyPrivacy(activity: Activity) {
        val window = activity.window
        val normal = activity is MainActivity || activity is ChatActivity ||
            activity is GroupChatActivity || activity is ContactOptionsActivity
        val enabled = activity.getSharedPreferences("security_prefs", Context.MODE_PRIVATE)
            .getBoolean(SCREEN_PRIVACY,true)
        if (Build.VERSION.SDK_INT >= 33) activity.setRecentsScreenshotEnabled(false)
        if (normal && !enabled && Build.VERSION.SDK_INT >= 33 && !Discreet.active(activity)) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    fun protected(context: Context) = KeyManager.getInstance(context).hasUserDefinedPassword() ||
        BiometricAuthHelper(context).isBiometricEnabled()

    private fun invalidate(context: Context) {
        generation++
        verifiedEntry = false
        prompt?.second?.cancel()
        prompt = null
        com.securelegion.utils.GlassBottomSheetDialog.dismissForLock()
        started.filterIsInstance<LibraryActivity>().forEach { it.revoke() }
        val keys = KeyManager.getInstance(context)
        if (keys.isInitialized() && (protected(context) || Discreet.active(context))) {
            locked = true
            SessionManager.setLocked(context)
            keys.clearSeedCache()
        }
    }

    fun start(activity: Activity) {
        started.add(activity)
        applyPrivacy(activity)
    }

    fun resume(activity: Activity) {
        if (activity is CalculatorActivity || activity is SplashActivity || activity is LockActivity) {
            activity.window.decorView.visibility = View.VISIBLE
            return
        }
        val gated = locked || (SessionManager.isLocked(activity) &&
            (SessionManager.needsSignIn || Discreet.active(activity) ||
                (KeyManager.getInstance(activity).isInitialized() && protected(activity))))
        if (gated && activity !is WelcomeActivity && activity !is RestoreAccountActivity &&
            activity !is CreateAccountActivity && activity !is LinkDeviceActivity) {
            if (activity.isFinishing) return
            activity.window.decorView.visibility = View.INVISIBLE
            route(activity)
        }
    }

    fun stop(activity: Activity) {
        started.remove(activity)
        if (activity is LibraryActivity && prompt?.first !== activity) activity.revoke()
        if (activity is CalculatorActivity) activity.clearDisplay()
        if (started.isEmpty() && !activity.isChangingConfigurations && prompt?.first !== activity) {
            invalidate(activity.applicationContext)
        }
    }

    fun destroy(activity: Activity) {
        started.remove(activity)
        if (prompt?.first === activity) {
            prompt?.second?.cancel()
            prompt = null
        }
    }

    fun route(activity: Activity) {
        val destination = if (Discreet.active(activity)) CalculatorActivity::class.java else LockActivity::class.java
        activity.startActivity(Intent(activity,destination).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        })
    }

    fun lock(activity: Activity) {
        invalidate(activity)
        route(activity)
    }

    fun unlock() { locked = false }
    fun allowRegularEntry() { verifiedEntry = true }
    fun consumeEntry(): Boolean = verifiedEntry.also { verifiedEntry = false }

    fun verify(activity: AppCompatActivity, reason: String, cancel: () -> Unit = {}, success: () -> Unit) {
        if (prompt != null) return
        if (!activity.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            ThemedToast.showLong(activity,"Set up a device screen lock to continue.")
            cancel()
            return
        }
        val epoch = generation
        val signal = CancellationSignal()
        prompt = activity to signal
        fun complete(ok: Boolean) {
            if (prompt?.second !== signal) return
            activity.lifecycleScope.launch {
                activity.lifecycle.withResumed {
                    if (prompt?.second !== signal) return@withResumed
                    prompt = null
                    if (epoch == generation && ok && !activity.isFinishing &&
                        activity.getSystemService(PowerManager::class.java).isInteractive &&
                        !activity.getSystemService(KeyguardManager::class.java).isDeviceLocked) success()
                    else cancel()
                }
            }
        }
        try {
            val builder = android.hardware.biometrics.BiometricPrompt.Builder(activity).setTitle(reason)
            if (Build.VERSION.SDK_INT >= 30) {
                val strong = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                val device = android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
                builder.setAllowedAuthenticators(strong or device)
            } else {
                @Suppress("DEPRECATION")
                builder.setDeviceCredentialAllowed(true)
            }
            builder.build().authenticate(signal,activity.mainExecutor,
                object : android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: android.hardware.biometrics.BiometricPrompt.AuthenticationResult) =
                        complete(true)
                    override fun onAuthenticationError(code: Int, message: CharSequence) = complete(false)
                })
        } catch (_: Exception) { complete(false) }
    }
}
