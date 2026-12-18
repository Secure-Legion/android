package com.securelegion.utils

import android.content.Context
import android.util.Log
import com.securelegion.services.TorService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate

/**
 * SessionManager - Tracks whether the app is currently unlocked
 *
 * The app is considered "unlocked" when the user has successfully
 * entered their password in LockActivity and is using the app.
 *
 * The app is considered "locked" when:
 * - User hasn't unlocked yet (on LockActivity)
 * - Auto-lock timer expired
 * - User manually locked the app
 */
object SessionManager {
    // Never persist authentication state. A new process always starts locked,
    // and notification intents must route through the real unlock flow.
    // A cold process starts locked even during account creation and passwordless startup.
    // Only a session that actually requires authentication should show the reminder.
    internal enum class State { LOCKED, SIGN_IN_REQUIRED, UNLOCKED }
    private val state = MutableStateFlow(State.LOCKED)
    internal val changes = state.asStateFlow()

    internal val needsSignIn: Boolean get() = state.value == State.SIGN_IN_REQUIRED

    private fun transition(context: Context, next: State) {
        val previous = state.getAndUpdate { next }
        if (previous == next || (previous != State.SIGN_IN_REQUIRED && next != State.SIGN_IN_REQUIRED)) return
        try {
            TorService.refreshSessionNotification(context.applicationContext)
        } catch (e: Exception) {
            // A disabled channel or unavailable notification service must never block sign-in.
            Log.w("SessionManager", "Could not refresh sign-in notification", e)
        }
    }

    /**
     * Mark the app as unlocked (user successfully authenticated)
     */
    fun setUnlocked(context: Context) {
        transition(context, State.UNLOCKED)
    }

    /**
     * Mark the app as locked (user on lock screen or auto-lock triggered)
     */
    fun setLocked(context: Context, promptForSignIn: Boolean = true) {
        transition(context, if (promptForSignIn) State.SIGN_IN_REQUIRED else State.LOCKED)
    }

    /**
     * Check if the app is currently unlocked
     * Returns true if user has authenticated and is using the app
     */
    fun isUnlocked(@Suppress("UNUSED_PARAMETER") context: Context): Boolean {
        return state.value == State.UNLOCKED
    }

    /**
     * Check if the app is currently locked
     * Returns true if user needs to authenticate
     */
    fun isLocked(context: Context): Boolean {
        return !isUnlocked(context)
    }
}
