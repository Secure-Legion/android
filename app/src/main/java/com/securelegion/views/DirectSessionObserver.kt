package com.securelegion.views

import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.sqlite.db.SimpleSQLiteQuery
import com.securelegion.R
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.LinkedProfileCredentialStore
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.database.DeviceChatPqeEvidence
import com.securelegion.database.DeviceChatPqeEvidence.Result
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.dao.*
import com.securelegion.utils.SessionManager
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import java.util.Base64
import java.util.concurrent.Callable

internal sealed interface SessionRead {
    object Hidden : SessionRead
    object Loading : SessionRead
    object Unavailable : SessionRead
    data class Ready(val report: DirectReport) : SessionRead
    data class Linked(val status: DirectStatus) : SessionRead
}

/** One fixed profile and selection. Only sanitized display data crosses to the UI. */
internal class DirectSessionObserver(
    private val owner: AppCompatActivity,
    private val contactId: Long?,
    private val render: (SessionRead) -> Unit,
    private val linkedPeer: String? = null
) {
    private val refresh = MutableStateFlow(0L)
    private val accounts = SecureLegionDatabase.accountChanges
    private val account = accounts.value
    private var job: Job? = null

    fun retry() { refresh.value++ }

    private fun allowed() = account == accounts.value && SessionManager.isUnlocked(owner)

    fun start() {
        job = owner.lifecycleScope.launch {
            owner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                try {
                    combine(SessionManager.changes, accounts, refresh) { state, current, request ->
                        if (state == SessionManager.State.UNLOCKED && account == current) request else null
                    }.collectLatest { request ->
                        if (request == null || (contactId != null && contactId <= 0L)) {
                            render(SessionRead.Hidden)
                            return@collectLatest
                        }
                        render(SessionRead.Loading)
                        read().collect { result ->
                            if (allowed() && request == refresh.value) render(result)
                        }
                    }
                } finally {
                    render(SessionRead.Hidden)
                }
            }
        }
    }

    fun stop() { job?.cancel() }

    private data class Snapshot(val state: SessionRead, val validUntil: Long)

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun read(): Flow<SessionRead> = flow {
        val context = owner.applicationContext
        val keys = KeyManager.getInstance(context)
        val linked = linkedPeer != null
        check(allowed() && keys.isInitialized() != linked)
        val credentials = if (linked) LinkedProfileCredentialStore(context) else null
        val profile = credentials?.activeProfile()
        val local = if (linked) requireNotNull(profile).accountEd else keys.getSigningPublicKey()
        val passphrase = if (linked) requireNotNull(credentials?.activeDatabaseKey()) else keys.getDatabasePassphrase()
        val room = try { SecureLegionDatabase.getInstance(context, passphrase) }
            finally { passphrase.fill(0) }
        val tables = room.invalidationTracker.createFlow("contacts", "contact_key_chains",
            "messages", "device_rosters", "authorized_devices")
        val unnamed = context.getString(R.string.pqe_unnamed)
        emitAll(combine(tables, DeviceChatPqeEvidence.changes) { _, revision -> revision }
            .conflate().transformLatest { revision ->
                while (allowed()) {
                    val device = existingDevice()
                    if (linked) check(device != null && device == profile?.deviceId)
                    val job = currentCoroutineContext().job
                    val snapshot = room.runInTransaction(Callable {
                        val db = room.openHelper.writableDatabase
                        val now = System.currentTimeMillis()
                        fun evidence(peer: ByteArray, id: Long?) = DeviceChatPqeEvidence.read(
                            db, local, device, peer, id, linked, now)
                        val state = if (linkedPeer != null) {
                            val peer = Base64.getDecoder().decode(linkedPeer)
                            check(Base64.getEncoder().encodeToString(peer) == linkedPeer)
                            SessionRead.Linked(evidence(peer, null).deviceStatus())
                        } else {
                            val sources = room.contactKeyChainDao().directSessionSources(contactId)
                            SessionRead.Ready(DirectReport(sources.map { source ->
                                job.ensureActive()
                                val session = source.row.display(unnamed)
                                val peer = try { Base64.getDecoder().decode(source.peer) }
                                    catch (_: IllegalArgumentException) { null }
                                if (!source.blocked && peer?.size != 32 && !source.row.hasSession) {
                                    return@map session // Legacy contact with no key or session.
                                }
                                val route = if (source.blocked || peer == null) Result.UNAVAILABLE
                                    else evidence(peer, session.contactId)
                                if (route == Result.ACCOUNT_ROUTE) session
                                else session.copy(status = route.deviceStatus(), deviceSession = true)
                            }))
                        }
                        // Re-evaluate at device activation and expiry even without a write.
                        val boundary = db.query(SimpleSQLiteQuery("""
                            SELECT MIN(atMs) FROM (
                                SELECT issuedAtMs AS atMs FROM authorized_devices WHERE issuedAtMs > ?
                                UNION ALL SELECT expiresAtMs FROM authorized_devices WHERE expiresAtMs > ?
                            )""", arrayOf(now, now))).use {
                            if (it.moveToFirst() && !it.isNull(0)) it.getLong(0) else Long.MAX_VALUE
                        }
                        Snapshot(state, boundary)
                    })
                    job.ensureActive()
                    if (!allowed() || revision != DeviceChatPqeEvidence.changes.value) break
                    if (linked) {
                        val active = credentials?.activeProfile()
                        check(active != null && active.deviceId == device && active.accountEd.contentEquals(local))
                    }
                    val remaining = snapshot.validUntil - System.currentTimeMillis()
                    if (remaining <= 0) continue
                    emit(snapshot.state)
                    // Bound staleness for raw history imports and system clock changes.
                    delay(minOf(remaining, 30_000L))
                }
            }.buffer(0))
    }.flowOn(Dispatchers.IO).catch { failure ->
        if (failure is CancellationException) throw failure
        if (failure !is Exception && failure !is LinkageError) throw failure
        emit(SessionRead.Unavailable)
    }

    private fun existingDevice(): String? = try {
        LocalDeviceIdentity.loadExisting(owner.applicationContext).use { it.deviceId }
    } catch (_: IllegalStateException) {
        null // Account-only profiles need not have a device identity.
    }
}
