package com.securelegion.services

/** Only public routing state survives an app lock. The native inbox holds bounded wire frames. */
internal class DeviceOnionListener(private val stopNative: () -> Unit) {
    private var account: ByteArray? = null
    private var onion: String? = null
    private var expiresAt = 0L

    fun open(accountKey: ByteArray, address: String, expiry: Long, startNative: () -> Unit) {
        if (account?.contentEquals(accountKey) != true || onion != address) {
            close()
            try {
                startNative()
            } catch (e: Exception) {
                stopNative()
                throw e
            }
            account = accountKey.copyOf()
            onion = address
        }
        expiresAt = expiry
    }

    fun whileLocked(connected: Boolean, now: Long): Boolean {
        if (!connected || now >= expiresAt) close()
        return onion != null
    }

    fun close() {
        if (onion == null) return
        stopNative()
        account = null
        onion = null
        expiresAt = 0
    }
}
