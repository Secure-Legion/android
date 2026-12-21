package com.securelegion

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.*
import android.provider.OpenableColumns
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import androidx.appcompat.widget.SwitchCompat
import android.widget.*
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.lifecycleScope
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.design.*
import com.securelegion.privacy.AppGuard
import com.securelegion.vault.*
import kotlinx.coroutines.*
import java.util.UUID
import java.util.function.Consumer

class LibraryActivity : BaseActivity() {
    private val ui by lazy { Design(this) }
    private val timer = Handler(Looper.getMainLooper())
    private val timeout = Runnable { revoke() }
    private var session: EncryptedLibrary? = null
    private var hasOlderItems = false
    private var player: LibraryViewer? = null
    private var work: Job? = null
    private var owner: ByteArray? = null
    private var fields = mutableListOf<EditText>()
    private var recording = false
    @Volatile private var epoch = 0L
    private val account = SecureLegionDatabase.accountChanges.value
    private var pickerExport: UUID? = null
    private data class Transfer(val uri: Uri, val export: UUID?, val binding: ByteArray,
                                val created: Long = SystemClock.elapsedRealtime())
    // Only the selected URI and opaque IDs survive the app lock. Never keep a key,
    // password or open stream alive while the system picker is in front.
    companion object {
        private var waiting: Transfer? = null
        internal fun awaitingSignIn(): Boolean {
            val request = waiting ?: return false
            if (SystemClock.elapsedRealtime() - request.created < 120_000L) return true
            waiting = null
            return false
        }
    }
    private var pending: Transfer? = null
    private val picker = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val uri = result.data?.data
        val binding = owner
        if (result.resultCode == RESULT_OK && uri?.scheme == "content" && binding != null) {
            pending = Transfer(uri,pickerExport,binding)
            if (com.securelegion.utils.SessionManager.needsSignIn) waiting = pending
        }
        pickerExport = null
        revoke()
    }
    private val video = Consumer<Int> { state ->
        if (Build.VERSION.SDK_INT >= 35) {
            recording = state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE
            if (recording) revoke() else if (session == null) locked()
        }
    }
    private var capture: Any? = null
    override fun onStart() {
        super.onStart()
        if (Build.VERSION.SDK_INT >= 34) {
            val listener = Activity.ScreenCaptureCallback { revoke() }
            registerScreenCaptureCallback(mainExecutor,listener)
            capture = listener
        }
        if (Build.VERSION.SDK_INT >= 35) {
            val state = windowManager.addScreenRecordingCallback(mainExecutor,video)
            if (state == WindowManager.SCREEN_RECORDING_STATE_VISIBLE || recording) video.accept(state)
        }
    }
    override fun onStop() {
        if (Build.VERSION.SDK_INT >= 35) windowManager.removeScreenRecordingCallback(video)
        if (Build.VERSION.SDK_INT >= 34) (capture as? Activity.ScreenCaptureCallback)?.let(::unregisterScreenCaptureCallback)
        capture = null
        super.onStop()
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (BuildConfig.APPLICATION_ID != "com.securelegion.fdroid.pqtest") { finish(); return }
        if (awaitingSignIn() && com.securelegion.utils.SessionManager.isUnlocked(this)) {
            pending = waiting
            waiting = null
        }
        locked()
        lifecycleScope.launch {
            SecureLegionDatabase.accountChanges.collect {
                if (it != account) { pending = null; revoke(); finish() }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        if (session != null || fields.isNotEmpty() || work?.isActive == true) arm()
    }
    private fun arm() {
        timer.removeCallbacks(timeout)
        timer.postDelayed(timeout,60_000)
    }
    private fun erase() { fields.forEach { it.text.clear() }; fields.clear() }
    internal fun revoke() {
        epoch++
        timer.removeCallbacks(timeout)
        session?.close()
        session = null
        hasOlderItems = false
        work?.cancel()
        work = null
        player?.close()
        player = null
        erase()
        if (!isFinishing && !isDestroyed) locked()
    }
    override fun onDestroy() {
        pending = null
        revoke()
        super.onDestroy()
    }
    private fun locked(message: String = ""): Unit = with(ui) {
        erase()
        val body = page(this@LibraryActivity,"On this device")
        body.line(row().apply {
            gravity = Gravity.CENTER
            addView(ImageView(ctx).apply {
                setImageResource(R.drawable.ic_lock)
                setColorFilter(ink)
                setPadding(d(23),d(23),d(23),d(23))
                background = shape(panel,40,highlight)
            },d(74),d(74))
        })
        body.line(text("Secure Vault",30,true).apply { gravity = Gravity.CENTER },16)
        body.line(text("A private library on this device.",14,false,muted).apply { gravity = Gravity.CENTER },5)
        if (message.isNotEmpty()) body.line(text(message,15,true,highlight))
        if (recording) {
            body.line(text("Stop screen recording to continue."))
            return@with
        }
        try {
            val binding = LibraryEnvelope.account(ctx)
            owner = binding
            val dir = LibraryEnvelope.directory(ctx,binding)
            val create = !dir.exists()
            val need = !create && LibraryEnvelope.requiresPassword(dir)
            val card = vaultPanel()
            body.line(card,22)
            card.line(text("Device authentication",17,true),0)
            card.line(text("Use biometrics or your device screen lock each time you open the Vault.",14,false,muted),6)
            val separate = SwitchCompat(ctx).apply {
                text = "Separate Vault password"
                setTextColor(ink)
                minHeight = d(48)
                isChecked = need
            }
            if (create) {
                card.line(separate,6)
                card.line(text("Anyone who can unlock this device can pass the device check.",13,false,muted),0)
            }
            val password = if (create || need) secretInput("Vault password")
                .also { fields.add(it); card.line(it) } else null
            val repeat = if (create) secretInput("Confirm Vault password").also { fields.add(it); card.line(it) } else null
            val hint = text(if (create) "Use a separate password of 12–256 characters."
                else if (pending != null) "Verify again to finish your transfer." else "Verify your identity to open.",14,false,muted)
            card.line(hint)
            if (create) {
                fun updateFields(on: Boolean) {
                    listOfNotNull(password,repeat,hint).forEach { it.visibility = if (on) View.VISIBLE else View.GONE }
                    if (!on) fields.forEach { it.text.clear() }
                }
                updateFields(false)
                separate.setOnCheckedChangeListener { _,on -> updateFields(on) }
            }
            val consent = CheckBox(ctx).apply {
                text = "I understand there’s no backup or recovery."
                setTextColor(ink)
                minHeight = d(48)
                buttonTintList = android.content.res.ColorStateList.valueOf(highlight)
            }
            if (create) {
                body.line(consent,16)
                body.line(text("Losing your device, removing its screen lock, forgetting your Vault password, deleting Secure or wiping your account can permanently lose these files.",13,false,muted),2)
            }
            val submit = action(if (create) "Create Vault" else "Unlock Vault",true) {
                if (create && !consent.isChecked) return@action
                val pass = password?.text?.toString()?.ifEmpty { null }
                if ((create && repeat?.text?.toString()?.ifEmpty { null } != pass) ||
                    (pass != null && !LibraryCrypto.validPassword(pass)) || (separate.isChecked && pass == null)) {
                    hint.text = "Check your password. Use 12–256 characters and match both fields when creating it."
                    return@action
                }
                verify("Verify to open Vault",binding) { valid ->
                    val envelope = LibraryEnvelope.device(dir,binding,create)
                    val raw = if (create) envelope.create(pass,valid) else envelope.unlock(pass)
                    EncryptedLibrary(dir,binding,raw,valid)
                }
            }
            fun enableSubmit(enabled: Boolean) {
                submit.isEnabled = enabled
                submit.alpha = if (enabled) 1f else .4f
            }
            enableSubmit(!create)
            consent.setOnCheckedChangeListener { _,checked -> enableSubmit(checked) }
            body.line(submit,20)
            if (create) body.line(text("Recovery words cannot restore Vault files.",12,false,muted).apply {
                gravity = Gravity.CENTER
            })
            if (pending != null) body.line(action("Cancel transfer") { pending = null; locked() })
        } catch (_: Exception) {
            body.line(text("This library is unavailable. Its files have been kept."))
        }
    }

    private fun verify(reason: String, binding: ByteArray, open: (() -> Boolean) -> EncryptedLibrary) {
        if (work?.isActive == true) return
        erase()
        session?.close()
        session = null
        val id = ++epoch
        val generation = AppGuard.generation
        val valid = { epoch == id && generation == AppGuard.generation &&
            SecureLegionDatabase.accountChanges.value == account }
        arm()
        AppGuard.verify(this,reason,{ if (valid()) revoke() }) {
            if (valid()) work = lifecycleScope.launch {
                var opened: EncryptedLibrary? = null
                try {
                    withContext(Dispatchers.IO) {
                        check(valid() && binding.contentEquals(LibraryEnvelope.account(applicationContext)))
                        opened = open(valid)
                        opened!!.recover()
                    }
                    check(valid() && !recording)
                    session = opened
                    opened = null
                    refreshLibrary(checkNotNull(session))
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) {
                    if (valid()) {
                        revoke()
                        locked("Unable to open. Check the password and device lock. Existing files were kept.")
                    }
                } finally { opened?.close() }
            }
        }
    }

    private fun perform(task: suspend (EncryptedLibrary) -> String) {
        val library = session ?: return
        if (work?.isActive == true) return
        erase()
        ui.page(this,"Secure Vault").line(ui.text("Working… Keep Vault open."))
        work = lifecycleScope.launch {
            try {
                val message = withContext(Dispatchers.IO) { task(library) }
                refreshLibrary(library,message)
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) {
                if (session === library) {
                    revoke()
                    locked("Could not complete the operation. Check access, file size and available storage.")
                }
            }
        }
    }

    private suspend fun refreshLibrary(library: EncryptedLibrary, note: String = "") {
        val (items, available) = withContext(Dispatchers.IO) {
            val entries = library.entries()
            val older = try {
                LibrarySources(applicationContext,library).hasUncopiedOriginals(entries)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // The separate chat database may be unavailable. Keep the local library usable.
                false
            }
            entries to older
        }
        library.checkSession()
        if (session !== library) return
        hasOlderItems = available
        show(items,note)
    }

    private fun Design.vaultPanel() = column().apply {
        background = shape(panel,20)
        setPadding(d(16),d(16),d(16),d(16))
    }

    private fun category(file: VaultFile) = when (file.mime.substringBefore('/')) {
        "image","video" -> "Media"
        "audio" -> "Audio"
        else -> "Files"
    }

    private fun show(items: List<VaultFile>, note: String = ""): Unit = with(ui) {
        val library = session ?: return@with
        library.checkSession()
        erase()
        arm()
        val body = page(this@LibraryActivity,"Secure Vault")
        body.line(row().apply {
            flex(text("Encrypted on this device",14,true,highlight))
            addView(icon(R.drawable.ic_settings_cog,"Vault protection") { change(items) },d(48),d(48))
            addView(action("Lock") { revoke() })
        },0)
        if (note.isNotEmpty()) body.line(text(note,15,true,highlight))
        pending?.let { request ->
            if (request.binding.contentEquals(owner) && SystemClock.elapsedRealtime() - request.created < 120_000) {
                val file = request.export?.let { id -> items.firstOrNull { it.id == id } }
                if (request.export == null || file != null) {
                    body.line(action(if (file == null) "Import selected file" else "Export unencrypted copy of " + file.name,true) {
                        pending = null
                        perform { transfer(it,request.uri,file) }
                    })
                }
            }
            body.line(action("Cancel transfer") { pending = null; show(items) })
            return@with
        }
        body.line(row().apply {
            flex(action("Photos    +") { choose(null,media = true) })
            flex(action("Files    +") { choose(null) },10)
        })
        body.line(text("MP4, MOV and M4V up to 1 GB. Other files up to 10 MiB. Originals stay in place. Verify again after using Files.",13,false,muted))
        val tabs = row().apply { background = shape(panel,24) }
        body.line(tabs,18)
        val rows = column()
        body.line(rows,4)
        val choices = listOf("All","Media","Audio","Files")
        fun filter(which: String) {
            for (i in choices.indices) {
                val label = tabs.getChildAt(i) as TextView
                label.isSelected = choices[i] == which
                label.background = if (label.isSelected) shape(0x55777777,24) else null
            }
            rows.removeAllViews()
            for (item in items) {
                val type = category(item)
                if (which != "All" && type != which) continue
                rows.line(row().apply {
                    addView(ImageView(ctx).apply {
                        setImageResource(when (type) {
                            "Media" -> R.drawable.ic_image
                            "Audio" -> R.drawable.ic_mic
                            else -> R.drawable.ic_folder
                        })
                        setColorFilter(highlight)
                        background = shape(panel,12)
                        setPadding(d(10),d(10),d(10),d(10))
                    },d(44),d(44))
                    flex(column().apply {
                        minimumHeight = d(54)
                        gravity = Gravity.CENTER_VERTICAL
                        line(text(item.name,15,true).apply {
                            maxLines = 2
                            ellipsize = android.text.TextUtils.TruncateAt.END
                        },0)
                        line(text(android.text.format.Formatter.formatShortFileSize(ctx,item.length),12,false,muted),2)
                        isFocusable = true
                        setOnClickListener {
                            if (type != "Files") {
                                player?.close()
                                player = LibraryViewer(this@LibraryActivity,library,item,::arm).also { it.open() }
                            } else Toast.makeText(ctx,"Export this document to open it.",Toast.LENGTH_SHORT).show()
                        }
                    },10)
                    addView(action("Export") { choose(item) }.apply { contentDescription = "Export " + item.name })
                })
            }
            if (rows.childCount == 0) rows.line(text(if (items.isEmpty()) "Your library is empty."
                else "No items in this category.",15,false,muted).apply { gravity = Gravity.CENTER },20)
        }
        for (choice in choices) tabs.flex(text(choice,14,true).apply {
            minHeight = d(48)
            gravity = Gravity.CENTER
            isFocusable = true
            setOnClickListener { filter(choice) }
        })
        filter("All")
        body.line(action("Copy from chats") { chat(0,items) },24)
        if (hasOlderItems) body.line(action("Import older items") { original(items) })
    }

    private fun choose(item: VaultFile?, media: Boolean = false) {
        pickerExport = item?.id
        val intent = Intent(if (item == null) Intent.ACTION_OPEN_DOCUMENT else Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType(item?.mime ?: "*/*")
        if (media) intent.putExtra(Intent.EXTRA_MIME_TYPES,arrayOf("image/*","video/*"))
        if (item != null) intent.putExtra(Intent.EXTRA_TITLE,item.name)
        revoke()
        try { picker.launch(intent) } catch (_: Exception) { locked("Files is unavailable.") }
    }

    private suspend fun transfer(library: EncryptedLibrary, uri: Uri, item: VaultFile?): String {
        if (item != null) {
            checkNotNull(contentResolver.openFileDescriptor(uri,"rw")).use { fd ->
                check(fd.statSize == 0L)
                ParcelFileDescriptor.AutoCloseOutputStream(fd).use { out ->
                    check(out.channel.size() == 0L)
                    try { library.export(item,out); out.fd.sync() }
                    catch (e: Exception) { out.channel.truncate(0); throw e }
                }
            }
            return "Unencrypted copy exported."
        }
        val (name,size) = contentResolver.query(uri,arrayOf(OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE),
            null,null,null)?.use {
            check(it.moveToFirst())
            (it.getString(0) ?: "Document") to if (it.isNull(1)) -1L else it.getLong(1)
        } ?: ("Document" to -1L)
        val mime = when (name.substringAfterLast('.').lowercase()) {
            "mov" -> "video/quicktime"
            "mp4" -> "video/mp4"
            "m4v" -> "video/x-m4v"
            else -> contentResolver.getType(uri) ?: "application/octet-stream"
        }
        checkNotNull(contentResolver.openInputStream(uri)).use { library.copy(name,mime,it,size) }
        return "Imported into Vault."
    }

    private fun original(items: List<VaultFile>): Unit = with(ui) {
        val body = page(this@LibraryActivity,"Import older items")
        body.line(text("Copy available items into this library. Originals stay in place."))
        val pin = if (VaultManager.isPinSet(ctx)) secretInput("Previous Vault PIN",true)
            .also { fields.add(it); body.line(it) } else null
        body.line(action("Copy available items",true) {
            val value = pin?.text?.toString().orEmpty()
            perform { LibrarySources(ctx,it).copyOriginal(value) }
        })
        body.line(action("Cancel") { show(items) })
    }

    private fun chat(offset: Int, items: List<VaultFile>) {
        val library = session ?: return
        if (work?.isActive == true) return
        work = lifecycleScope.launch {
            try {
                val list = withContext(Dispatchers.IO) { LibrarySources(applicationContext,library).candidates(offset) }
                library.checkSession()
                with(ui) {
                    val body = page(this@LibraryActivity,"Copy from chats")
                    body.line(text("Select a photo or voice note to keep a separate copy. Expiring items are excluded."))
                    body.line(action("Cancel") { show(items) })
                    if (list.isEmpty()) body.line(text("No eligible attachments on this page."))
                    list.forEach { candidate ->
                        val label = if (candidate.messageType == "IMAGE") "Photo" else "Voice note"
                        val date = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(candidate.timestamp))
                        body.line(action("$label · $date") {
                            perform {
                                if (LibrarySources(ctx,it).copyChat(candidate)) "Copied 1 item." else "Already copied."
                            }
                        })
                    }
                    if (list.size == 50) body.line(action("Next") { chat(offset+50,items) })
                    if (offset > 0) body.line(action("Previous") { chat(offset-50,items) })
                }
            } catch (_: Exception) { if (session === library) revoke() }
        }
    }

    private fun change(items: List<VaultFile>): Unit = with(ui) {
        val binding = owner ?: return@with
        val dir = LibraryEnvelope.directory(ctx,binding)
        val need = runCatching { LibraryEnvelope.requiresPassword(dir) }.getOrElse { revoke(); return@with }
        erase()
        val page = page(this@LibraryActivity,"Vault protection") { show(items) }
        page.line(vaultPanel().apply {
            line(text("Device verification always on",17,true),0)
            line(text("The Vault locks when you leave Secure or after 60 seconds without activity. Files stay on this device.",14,false,muted))
        })
        val body = vaultPanel()
        page.line(body,18)
        body.line(text(if (need) "Change Vault password" else "Set Vault password",17,true),0)
        fun field(label: String) = secretInput(label).also { fields.add(it); body.line(it) }
        val current = if (need) field("Current password") else null
        val remove = SwitchCompat(ctx).apply {
            text = "Remove password"
            minHeight = d(48)
            setTextColor(ink)
        }
        if (need) body.line(remove)
        val next = field("New password")
        val again = field("Repeat new password")
        val note = text("Use a separate password of 12–256 characters.",14,false,muted)
        body.line(note)
        fun submit(remove: Boolean) {
            val old = current?.text?.toString()
            val pass = if (remove) null else next.text.toString()
            if (pass != null && (!LibraryCrypto.validPassword(pass) || pass != again.text.toString())) {
                note.text = "Enter matching passwords of 12–256 characters."
                return
            }
            verify("Verify Vault password change",binding) { valid ->
                val envelope = LibraryEnvelope.device(dir,binding,false)
                envelope.change(old,pass,valid)
                EncryptedLibrary(dir,binding,envelope.unlock(pass),valid)
            }
        }
        val button = action("Verify & save password",true) { submit(need && remove.isChecked) }
        remove.setOnCheckedChangeListener { _,checked ->
            for (input in listOf(next,again)) {
                input.text.clear()
                input.visibility = if (checked) View.GONE else View.VISIBLE
            }
            note.text = if (checked) "Only device verification will be required." else "Use a separate password of 12–256 characters."
            button.text = if (checked) "Verify & remove password" else "Verify & save password"
        }
        body.line(button)
        page.line(action("Cancel") { show(items) })
    }
}
