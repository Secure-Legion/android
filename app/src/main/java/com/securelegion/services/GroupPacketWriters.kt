package com.securelegion.services

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch

/** Owned by one unlocked session. The caller joins before closing the identity.
 * No queue of extra copies. The next scan picks up anything left on disk. */
internal class GroupPacketWriters(private val scope: CoroutineScope) {
    private val jobs = mutableMapOf<String, Job>()

    // Only the session loop mutates jobs.
    fun offer(device: String, send: suspend CoroutineScope.() -> Unit): Boolean {
        jobs.entries.removeAll { it.value.isCompleted }
        if (device in jobs || jobs.size >= 4) return false
        jobs[device] = scope.launch(Dispatchers.IO, block = send)
        return true
    }

    suspend fun stop() {
        jobs.values.forEach { it.cancel() }
        jobs.values.forEach { it.cancelAndJoin() }
        jobs.clear()
    }
}
