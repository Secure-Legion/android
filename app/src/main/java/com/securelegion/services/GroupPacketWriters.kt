package com.securelegion.services

import com.securelegion.database.GroupNameExchange
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch

/** Owned by one unlocked session. The caller joins before closing the identity.
 * No queue of extra copies. The next scan picks up anything left on disk. */
internal class GroupPacketWriters(private val scope: CoroutineScope) {
    private val jobs = mutableMapOf<String, Job>()
    // A slow 35 s JNI write must not prevent receipt verification, chunk
    // staging or unrelated peers from making progress. Retries remain durable.
    private val responses = kotlinx.coroutines.channels.Channel<suspend () -> Unit>(16)
    private val responseJobs = List(3) {
        scope.launch(Dispatchers.IO) {
            for (work in responses) {
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                try { work() }
                catch (cancel: kotlinx.coroutines.CancellationException) { throw cancel }
                catch (_: Exception) { /* retained receipt can be returned on replay */ }
            }
        }
    }
    // Never let a profile lookup occupy a message or receipt writer.
    val groupNames = GroupNameExchange()
    private val names = kotlinx.coroutines.channels.Channel<suspend () -> Unit>(8)
    private val nameJobs = List(2) {
        scope.launch(Dispatchers.IO) {
            for (work in names) {
                kotlinx.coroutines.currentCoroutineContext().ensureActive()
                try { work() }
                catch (cancel: kotlinx.coroutines.CancellationException) { throw cancel }
                catch (_: Exception) { /* Discovery is best effort. */ }
            }
        }
    }
    fun profile(work: suspend () -> Unit) { names.trySend(work) }

    private var promotion: Job? = null

    fun reply(work: suspend () -> Unit): Boolean = responses.trySend(work).isSuccess
    fun promote(work: suspend CoroutineScope.() -> Unit) {
        if (promotion?.isCompleted != false) promotion = scope.launch(Dispatchers.IO, block = work)
    }

    // Only the session loop mutates jobs.
    fun offer(device: String, send: suspend CoroutineScope.() -> Unit): Boolean {
        jobs.entries.removeAll { it.value.isCompleted }
        if (device in jobs || jobs.size >= 4) return false
        jobs[device] = scope.launch(Dispatchers.IO, block = send)
        return true
    }

    suspend fun stop() {
        names.cancel()
        nameJobs.forEach { it.cancel() }
        responses.cancel()
        responseJobs.forEach { it.cancel() }
        promotion?.cancel()
        jobs.values.forEach { it.cancel() }
        nameJobs.forEach { it.cancelAndJoin() }
        responseJobs.forEach { it.cancelAndJoin() }
        promotion?.cancelAndJoin()
        jobs.values.forEach { it.cancelAndJoin() }
        jobs.clear()
    }
}
