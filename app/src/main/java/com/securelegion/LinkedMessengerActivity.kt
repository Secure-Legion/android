package com.securelegion

import android.content.Intent
import android.app.AlertDialog
import android.graphics.BitmapFactory
import android.media.MediaMetadataRetriever
import android.media.MediaDataSource
import android.media.MediaPlayer
import android.net.Uri
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.securelegion.views.EncryptionBadge
import com.securelegion.views.dp
import androidx.sqlite.db.SimpleSQLiteQuery
import com.securelegion.crypto.KeyManager
import com.securelegion.crypto.LinkedProfileContentCrypto
import com.securelegion.crypto.LinkedProfileCredentialStore
import com.securelegion.database.DeviceChatOutboundStore
import com.securelegion.database.DeviceRosterStore
import com.securelegion.database.LinkedChatStore
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.services.LinkedDeviceService
import com.securelegion.sync.DeviceSyncMediaFiles
import com.securelegion.sync.NearbyHistoryServer
import com.securelegion.utils.BrandedQrGenerator
import com.securelegion.utils.ChatPhoto
import com.securelegion.utils.SessionManager
import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File

/** Seedless linked-device chat entry point. All sends use recipient device sessions. */
class LinkedMessengerActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_ACCOUNT = "LINKED_CHAT_ACCOUNT"
        @Volatile var visibleAccount: String? = null
            private set
    }

    @Volatile private var historyServer: NearbyHistoryServer? = null
    private var historyDialog: AlertDialog? = null
    private lateinit var heading: TextView
    private lateinit var badge: EncryptionBadge
    private var selection = 0L
    private val profileEpoch = SecureLegionDatabase.accountChanges.value
    private lateinit var status: TextView
    private lateinit var list: LinearLayout
    private lateinit var input: EditText
    private lateinit var send: Button
    private lateinit var image: Button
    private lateinit var voice: Button
    private var selectedId: String? = null
    private var photoRecipient: String? = null
    private var lastRender = ""
    private val imagePreview = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val recipient = photoRecipient
        photoRecipient = null
        if (result.resultCode == RESULT_OK) {
            ImagePreviewActivity.resultFile(this, result.data)?.let { file ->
                if (recipient == null) file.delete()
                else sendMedia(Uri.fromFile(file), "IMAGE", recipient, file)
            }
        }
    }
    private val imagePicker = registerForActivityResult(ActivityResultContracts.GetContent()) {
        uri -> if (uri != null && photoRecipient != null) {
            imagePreview.launch(ImagePreviewActivity.createIntent(this, uri))
        } else photoRecipient = null
    }
    private val voicePicker = registerForActivityResult(ActivityResultContracts.GetContent()) {
        uri -> if (uri != null) sendMedia(uri, "VOICE")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        photoRecipient = savedInstanceState?.getString("photoRecipient")
        if (KeyManager.getInstance(this).isInitialized() ||
            LinkedProfileCredentialStore(this).activeProfile() == null) {
            startActivity(Intent(this, SplashActivity::class.java))
            finish()
            return
        }
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE)
        SessionManager.setUnlocked(this)
        val service = Intent(this, LinkedDeviceService::class.java)
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(service)
        else startService(service)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padding = resources.getDimensionPixelSize(R.dimen.linked_chat_padding)
            setPadding(padding, padding, padding, padding)
            setBackgroundColor(Color.rgb(18, 20, 24))
        }
        val scroll = ScrollView(this)
        val conversation = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(conversation)
        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        heading = TextView(this).apply {
            text = "Linked messages"
            textSize = 23f
            setTextColor(Color.WHITE)
        }
        badge = EncryptionBadge(this).apply {
            id = R.id.encryptionBadge
            visibility = android.view.View.GONE
        }
        conversation.addView(LinearLayout(this).apply {
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(heading, LinearLayout.LayoutParams(0, -2, 1f))
            addView(badge, context.dp(48), context.dp(48))
        })
        status = TextView(this).apply {
            text = "Connecting device sync…"
            textSize = 14f
            setTextColor(Color.LTGRAY)
        }
        conversation.addView(status)
        conversation.addView(Button(this).apply {
            text = "Receive history over Wi-Fi"
            setOnClickListener { chooseHistorySource() }
        })
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        conversation.addView(list)
        val compose = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        input = EditText(this).apply {
            id = R.id.messageInput
            isSaveEnabled = false
            hint = "Message"
            imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_EXTRACT_UI
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            maxLines = 4
        }
        compose.addView(input, LinearLayout.LayoutParams(0, -2, 1f))
        send = Button(this).apply {
            id = R.id.sendButton
            text = "Send"
            isEnabled = false
            setOnClickListener { sendText() }
        }
        compose.addView(send)
        root.addView(compose)
        val attachments = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        image = Button(this).apply {
            text = "Image"
            isEnabled = false
            setOnClickListener {
                photoRecipient = selectedId
                if (photoRecipient != null) imagePicker.launch("image/*")
            }
        }
        voice = Button(this).apply {
            text = "Voice file"
            isEnabled = false
            setOnClickListener { voicePicker.launch("audio/*") }
        }
        attachments.addView(image, LinearLayout.LayoutParams(0, -2, 1f))
        attachments.addView(voice, LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(attachments)
        setContentView(root)
        selectedId = intent.getStringExtra(EXTRA_ACCOUNT)
        if (intent.getBooleanExtra("FOCUS_INPUT", false)) input.requestFocus()
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (isActive) {
                    refreshSelection()
                    delay(1_500)
                }
            }
        }
    }

    private data class ContactRow(val id: String, val name: String)
    private data class MessageRow(val mine: Boolean, val text: String, val time: Long,
                                  val type: String, val mediaPath: String?)
    private data class Snapshot(val contacts: List<ContactRow>,
                                val messages: List<MessageRow>, val issue: String? = null)

    private suspend fun refreshSelection() {
        val generation = selection
        val peer = selectedId
        fun current() = generation == selection && SessionManager.isUnlocked(this) &&
            profileEpoch == SecureLegionDatabase.accountChanges.value &&
            lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)
        if (!current()) return
        val snapshot = withContext(Dispatchers.IO) {
            try { loadSnapshot(peer) }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (e: Exception) { Snapshot(emptyList(), emptyList(), "Sync unavailable") }
        }
        if (current()) render(snapshot)
    }

    private fun loadSnapshot(selected: String?): Snapshot {
        val credentials = LinkedProfileCredentialStore(this)
        val key = credentials.activeDatabaseKey() ?: error("Linked profile is locked")
        val database = try { SecureLegionDatabase.getInstance(this, key) }
            finally { key.fill(0) }
        return LinkedProfileContentCrypto(this).use { crypto ->
            LinkedChatStore(database, DeviceRosterStore(database),
                crypto::encryptText, DeviceSyncMediaFiles(this,
                    crypto::encryptImage, crypto::encryptVoice)).ensureSchema()
            val db = database.openHelper.readableDatabase
            val contacts = db.query(SimpleSQLiteQuery(
                "SELECT account_ed,display_name FROM linked_chat_contacts " +
                    "WHERE blocked=0 ORDER BY updated_at_ms DESC LIMIT 100"
            )).use { cursor ->
                buildList {
                    while (cursor.moveToNext()) add(ContactRow(cursor.getString(0),
                        cursor.getString(1)))
                }
            }
            if (selected != null && visibleAccount == selected && SessionManager.isUnlocked(this)) {
                db.beginTransaction()
                try {
                    db.execSQL("""INSERT OR IGNORE INTO device_chat_pending_reads(account_ed,message_id)
                        SELECT account_ed,message_id FROM linked_chat_messages
                        WHERE rowid IN (SELECT rowid FROM linked_chat_messages WHERE account_ed=?
                            ORDER BY timestamp_ms DESC,rowid DESC LIMIT 100) AND sent_by_me=0 AND read=0 AND substr(message_id,1,4)='dev_'
                        AND EXISTS(SELECT 1 FROM linked_chat_contacts WHERE account_ed=? AND blocked=0)""",arrayOf(selected,selected))
                    db.execSQL("""UPDATE linked_chat_messages SET read=1 WHERE rowid IN
                        (SELECT rowid FROM linked_chat_messages WHERE account_ed=? ORDER BY timestamp_ms DESC,rowid DESC LIMIT 100)
                        AND sent_by_me=0 AND read=0""", arrayOf(selected))
                    db.setTransactionSuccessful()
                } finally { db.endTransaction() }
            }
            val messages = if (selected == null) emptyList() else
                db.query(SimpleSQLiteQuery("SELECT sent_by_me,encrypted_content," +
                    "type,timestamp_ms,media_path FROM linked_chat_messages WHERE account_ed=? " +
                    "ORDER BY timestamp_ms DESC,rowid DESC LIMIT 100", arrayOf(selected))).use { cursor ->
                    buildList {
                        while (cursor.moveToNext()) {
                            val type = cursor.getString(2)
                            val text = when (type) {
                                "IMAGE" -> "[Image]"
                                "VOICE" -> "[Voice message]"
                                else -> runCatching { crypto.decryptText(cursor.getString(1)) }
                                    .getOrDefault("[Unable to decrypt]")
                            }
                            add(MessageRow(cursor.getInt(0) == 1, text,
                                cursor.getLong(3), type,
                                if (cursor.isNull(4)) null else cursor.getString(4)))
                        }
                    }.asReversed()
                }
            Snapshot(contacts, messages)
        }
    }

    private fun render(snapshot: Snapshot) {
        val selected = selectedId
        val title = snapshot.contacts.firstOrNull { it.id == selected }?.name
        heading.text = title ?: "Linked messages"
        status.text = snapshot.issue ?: if (snapshot.contacts.isEmpty())
            "Waiting for synced contacts" else "${snapshot.contacts.size} contacts"
        send.isEnabled = selected != null && snapshot.issue == null
        image.isEnabled = send.isEnabled
        voice.isEnabled = send.isEnabled
        val renderKey = snapshot.toString() + selected
        if (renderKey == lastRender) return
        lastRender = renderKey
        list.removeAllViews()
        if (selected == null) {
            for (contact in snapshot.contacts) list.addView(Button(this).apply {
                text = contact.name
                setOnClickListener { selectChat(contact.id) }
            })
        } else {
            list.addView(Button(this).apply {
                text = "‹ All contacts"
                setOnClickListener { selectChat(null) }
            })
            for (message in snapshot.messages) {
                val view = if (message.mediaPath == null) TextView(this) else Button(this)
                view.text = message.text
                view.textSize = 16f
                view.setTextColor(Color.WHITE)
                view.gravity = if (message.mine) Gravity.END else Gravity.START
                view.setPadding(12, 10, 12, 10)
                if (message.mediaPath != null) view.setOnClickListener {
                    openMedia(message)
                }
                list.addView(view)
            }
        }
    }

    private fun sendText() {
        val contactId = selectedId ?: return
        val text = input.text.toString().trim()
        if (text.isEmpty()) return
        send.isEnabled = false
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching {
                val credentials = LinkedProfileCredentialStore(this@LinkedMessengerActivity)
                val profile = credentials.activeProfile() ?: error("Linked profile unavailable")
                val key = credentials.activeDatabaseKey() ?: error("Linked database unavailable")
                val database = try { SecureLegionDatabase.getInstance(
                    this@LinkedMessengerActivity, key) } finally { key.fill(0) }
                LinkedProfileContentCrypto(this@LinkedMessengerActivity).use { crypto ->
                    LinkedChatStore(database, DeviceRosterStore(database),
                        crypto::encryptText, DeviceSyncMediaFiles(
                            this@LinkedMessengerActivity, crypto::encryptImage,
                            crypto::encryptVoice)).ensureSchema()
                    DeviceChatOutboundStore(this@LinkedMessengerActivity, database,
                        DeviceRosterStore(database), profile.accountEd, crypto::encryptText)
                        .queueLinkedText(Base64.decode(contactId, Base64.NO_WRAP), text)
                }
            } }
            if (result.isSuccess) {
                input.text.clear()
                lastRender = ""
                refreshSelection()
            } else status.text = result.exceptionOrNull()?.message ?: "Could not send"
            send.isEnabled = selectedId != null
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("photoRecipient", photoRecipient)
    }

    private fun sendMedia(uri: Uri, type: String, recipient: String? = selectedId, editedPhoto: File? = null) {
        val contactId = recipient ?: return
        send.isEnabled = false
        image.isEnabled = false
        voice.isEnabled = false
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching {
                val maximum = if (type == "IMAGE") ChatPhoto.MAX_BYTES else 5 * 1024 * 1024
                val raw = try { readBounded(uri, maximum) } finally { editedPhoto?.delete() }
                try {
                    val duration = if (type == "VOICE") {
                        MediaMetadataRetriever().use { retriever ->
                            retriever.setDataSource(this@LinkedMessengerActivity, uri)
                            val millis = retriever.extractMetadata(
                                MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull()
                                ?: error("Audio duration unavailable")
                            ((millis + 999) / 1000).toInt().also {
                                require(it in 1..600)
                            }
                        }
                    } else null
                    val credentials = LinkedProfileCredentialStore(
                        this@LinkedMessengerActivity)
                    val profile = credentials.activeProfile()
                        ?: error("Linked profile unavailable")
                    val key = credentials.activeDatabaseKey()
                        ?: error("Linked database unavailable")
                    val database = try { SecureLegionDatabase.getInstance(
                        this@LinkedMessengerActivity, key) } finally { key.fill(0) }
                    LinkedProfileContentCrypto(this@LinkedMessengerActivity).use { crypto ->
                        val roster = DeviceRosterStore(database)
                        val files = DeviceSyncMediaFiles(this@LinkedMessengerActivity,
                            crypto::encryptImage, crypto::encryptVoice)
                        LinkedChatStore(database, roster, crypto::encryptText,
                            files).ensureSchema()
                        val body = if (type == "VOICE") ByteArray(4 + raw.size).also {
                            val seconds = requireNotNull(duration)
                            for (i in 0..3) it[i] =
                                (seconds ushr ((3 - i) * 8)).toByte()
                            raw.copyInto(it, 4)
                        } else raw.copyOf()
                        try {
                            files.queueOutgoing(type, raw.copyOf()) { path ->
                                DeviceChatOutboundStore(this@LinkedMessengerActivity,
                                    database, roster, profile.accountEd, crypto::encryptText)
                                    .queueLinkedApplication(Base64.decode(contactId, Base64.NO_WRAP),
                                        "", body, if (type == "IMAGE") 0x02 else 0x01,
                                        mediaPath = path, voiceDuration = duration)
                            }
                        } finally { body.fill(0) }
                    }
                } finally { raw.fill(0) }
            } }
            if (result.isSuccess) {
                lastRender = ""
                refreshSelection()
            } else status.text = result.exceptionOrNull()?.message ?: "Could not attach media"
            send.isEnabled = selectedId != null
            image.isEnabled = send.isEnabled
            voice.isEnabled = send.isEnabled
        }
    }

    private fun readBounded(uri: Uri, maximum: Int): ByteArray {
        val input = contentResolver.openInputStream(uri) ?: error("Attachment unavailable")
        return input.use { stream ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(32 * 1024)
            while (true) {
                val count = stream.read(buffer)
                if (count < 0) break
                require(output.size() + count <= maximum) { "Attachment too large" }
                output.write(buffer, 0, count)
            }
            output.toByteArray().also { require(it.isNotEmpty()) }
        }
    }

    private fun openMedia(message: MessageRow) {
        val path = message.mediaPath ?: return
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching {
                val folder = if (message.type == "IMAGE") "image_messages"
                    else "voice_messages"
                require(message.type == "IMAGE" || message.type == "VOICE")
                val root = File(filesDir, folder).canonicalFile
                val file = File(path).canonicalFile
                require(file.parentFile == root && file.isFile &&
                    file.length() in 29L..5_242_944L)
                val encrypted = file.readBytes()
                try {
                    LinkedProfileContentCrypto(this@LinkedMessengerActivity).use { crypto ->
                        if (message.type == "IMAGE") crypto.decryptImage(encrypted)
                        else crypto.decryptVoice(encrypted)
                    }
                } finally { encrypted.fill(0) }
            } }
            result.onFailure { status.text = "Could not open attachment" }
            result.onSuccess { bytes ->
                if (message.type == "IMAGE") {
                    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
                    var sample = 1
                    while (bounds.outWidth / sample > 2048 ||
                        bounds.outHeight / sample > 2048) sample *= 2
                    val bitmap = BitmapFactory.decodeByteArray(bytes, 0, bytes.size,
                        BitmapFactory.Options().apply { inSampleSize = sample })
                    bytes.fill(0)
                    if (bitmap == null) { status.text = "Could not open image"; return@onSuccess }
                    val view = ImageView(this@LinkedMessengerActivity).apply {
                        setImageBitmap(bitmap)
                        adjustViewBounds = true
                    }
                    AlertDialog.Builder(this@LinkedMessengerActivity)
                        .setView(view).setPositiveButton("Close", null)
                        .setOnDismissListener { bitmap.recycle() }.show()
                } else {
                    val source = MemoryAudioSource(bytes)
                    val player = MediaPlayer()
                    runCatching {
                        player.setDataSource(source)
                        player.prepare()
                        player.start()
                        AlertDialog.Builder(this@LinkedMessengerActivity)
                            .setMessage("Playing voice message")
                            .setPositiveButton("Stop", null)
                            .setOnDismissListener { player.release(); source.close() }
                            .show()
                    }.onFailure {
                        player.release(); source.close()
                        status.text = "Could not play voice message"
                    }
                }
            }
        }
    }

    private class MemoryAudioSource(private val bytes: ByteArray) : MediaDataSource() {
        override fun getSize(): Long = bytes.size.toLong()
        override fun readAt(position: Long, buffer: ByteArray, offset: Int,
                            size: Int): Int {
            if (position >= bytes.size) return -1
            val count = minOf(size, bytes.size - position.toInt())
            bytes.copyInto(buffer, offset, position.toInt(), position.toInt() + count)
            return count
        }
        override fun close() { bytes.fill(0) }
    }

    private fun chooseHistorySource() {
        lifecycleScope.launch {
            val devices = withContext(Dispatchers.IO) { runCatching {
                val credentials = LinkedProfileCredentialStore(this@LinkedMessengerActivity)
                val account = credentials.activeProfile()?.accountEd
                    ?: error("Linked profile unavailable")
                val key = credentials.activeDatabaseKey() ?: error("Linked database unavailable")
                val db = try { SecureLegionDatabase.getInstance(this@LinkedMessengerActivity, key) }
                    finally { key.fill(0) }
                DeviceRosterStore(db).listAuthorizedDevices(account).filter { !it.isSelf }
            } }
            val choices = devices.getOrElse {
                status.text = it.message ?: "Device list unavailable"
                return@launch
            }
            if (choices.isEmpty()) {
                status.text = "Link another device first"
                return@launch
            }
            AlertDialog.Builder(this@LinkedMessengerActivity)
                .setTitle("Receive history from")
                .setItems(choices.map { it.displayName }.toTypedArray()) { _, which ->
                    receiveHistory(choices[which].deviceId)
                }.show()
        }
    }

    private fun receiveHistory(peerId: String) {
        if (historyServer != null) return
        lifecycleScope.launch {
            val opened = withContext(Dispatchers.IO) {
                runCatching { NearbyHistoryServer.open(this@LinkedMessengerActivity, peerId) }
            }
            val server = opened.getOrElse {
                status.text = it.message ?: "Could not start Nearby history"
                return@launch
            }
            historyServer = server
            val bitmap = BrandedQrGenerator.generate(this@LinkedMessengerActivity,
                BrandedQrGenerator.QrOptions(server.offer, size = 640,
                    showLogo = false, showWebsite = false))
            if (bitmap == null) {
                server.close()
                historyServer = null
                status.text = "Could not show transfer code"
                return@launch
            }
            val qr = ImageView(this@LinkedMessengerActivity).apply {
                setPadding(24, 24, 24, 24)
                setImageBitmap(bitmap)
                contentDescription = "Secure Nearby history QR"
            }
            historyDialog = AlertDialog.Builder(this@LinkedMessengerActivity)
                .setTitle("Scan on your other device")
                .setView(qr)
                .setMessage("Keep both devices on the same Wi-Fi network.")
                .setNegativeButton("Stop") { _, _ -> server.close() }
                .create().also { it.show() }
            val result = withContext(Dispatchers.IO) {
                runCatching { server.run { message ->
                    runOnUiThread { status.text = message }
                } }
            }
            historyServer = null
            server.close()
            historyDialog?.dismiss()
            historyDialog = null
            status.text = result.fold(
                onSuccess = { "Imported ${it.imported} updates; ${it.deferred} deferred" },
                onFailure = { it.message ?: "History transfer stopped" })
        }
    }

    private fun selectChat(account: String?) {
        selection++
        if (selectedId != account) {
            list.removeAllViews()
            heading.text = "Linked messages"
        }
        selectedId = account
        visibleAccount = account
        badge.bindLinked(this, account.takeIf { profileEpoch == SecureLegionDatabase.accountChanges.value })
        lastRender = ""
        if (account != null) {
            val manager = getSystemService(android.app.NotificationManager::class.java)
            for (posted in manager.activeNotifications) {
                if (posted.notification.group == "MESSAGES_linked_$account") manager.cancel(posted.tag, posted.id)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::badge.isInitialized) selectChat(selectedId)
    }

    override fun onPause() {
        selection++
        if (::badge.isInitialized) badge.bindLinked(this, null)
        visibleAccount = null
        super.onPause()
    }

    override fun onStop() {
        historyServer?.close()
        historyDialog?.dismiss()
        historyDialog = null
        super.onStop()
    }
}
