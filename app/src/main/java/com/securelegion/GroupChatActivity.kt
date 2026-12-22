package com.securelegion

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.securelegion.database.GroupNameExchange
import com.securelegion.database.GroupMemberLabels
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import androidx.sqlite.db.SimpleSQLiteQuery
import com.securelegion.crypto.KeyManager
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.DelegatedGroupStateStore
import com.securelegion.database.DelegatedGroupMessageOutbox
import com.securelegion.crypto.LocalDeviceIdentity
import com.securelegion.database.GroupHistoryWindow
import com.securelegion.database.entities.Contact
import com.securelegion.database.GroupReceiptRules
import com.securelegion.utils.MessageDeliveryUi
import kotlin.coroutines.cancellation.CancellationException
import com.securelegion.database.entities.ed25519PublicKeyBytes
import com.securelegion.services.CrdtGroupManager
import com.securelegion.services.TorService
import com.securelegion.network.TransportGate
import com.securelegion.ui.adapters.GroupMessageAdapter
import com.securelegion.ui.adapters.GroupChatMessage
import com.securelegion.views.MediaKeyboardView
import com.securelegion.utils.GlassBottomSheetDialog
import com.securelegion.utils.applySlideInTransition
import com.securelegion.utils.GlassDialog
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class GroupChatActivity : BaseActivity(), KeyboardVisibilityListener {

    companion object {
        private const val TAG = "GroupChat"
        const val EXTRA_GROUP_ID = "group_id"
        const val EXTRA_GROUP_NAME = "group_name"
        private const val STICKER_PREFIX = "[STICKER]"
    }

    // Views
    private lateinit var backButton: View
    private lateinit var groupAvatar: com.securelegion.views.AvatarView
    private lateinit var groupNameTitle: TextView
    private lateinit var memberCountText: TextView
    private lateinit var syncIcon: FrameLayout
    private lateinit var settingsIcon: FrameLayout
    private lateinit var messagesRecyclerView: RecyclerView
    private lateinit var messageInput: EditText
    private lateinit var plusButton: FrameLayout
    private lateinit var sendButton: FrameLayout
    private lateinit var sendButtonIcon: ImageView
    private lateinit var inviteBanner: LinearLayout
    private lateinit var inviteBannerText: TextView
    private lateinit var acceptInviteButton: TextView
    private lateinit var bottomSheetOverlay: View
    private lateinit var bottomSheetContainer: LinearLayout
    private lateinit var sendImageOption: View
    private lateinit var addFriendOption: View
    private lateinit var cancelButton: TextView

    // Data
    private var groupId: String? = null
    private var groupName: String = "Group"
    private var isBottomSheetVisible = false
    private var isPendingInvite = false
    private lateinit var messageAdapter: GroupMessageAdapter

    // Local device ID hex (computed once on load)
    private var myDeviceIdHex: String? = null
    private var myPubkeyHex: String? = null

    // Broadcast receiver for new group messages
    private val groupMessageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (isFinishing || isDestroyed) return
            if (intent?.action == "com.securelegion.NEW_GROUP_MESSAGE") {
                val receivedGroupId = intent.getStringExtra("GROUP_ID")
                if (receivedGroupId == groupId) {
                    Log.d(TAG, "Received NEW_GROUP_MESSAGE broadcast - reloading messages")
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) loadMessages()
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_group_chat)
        lifecycleScope.launch {
            repeatOnLifecycle(androidx.lifecycle.Lifecycle.State.RESUMED) {
                GroupNameExchange.changes.collect { changed ->
                    if (changed == groupId) loadMessages()
                }
            }
        }

        groupId = intent.getStringExtra(EXTRA_GROUP_ID)
        groupName = intent.getStringExtra(EXTRA_GROUP_NAME) ?: "Group"

        initializeViews()
        setupClickListeners()
        setupRecyclerView()
        com.securelegion.design.Design(this).thread(this) { messageAdapter.chatTints = it }
        setupMessageListPadding()
        loadMessages()
    }

    private fun initializeViews() {
        backButton = findViewById(R.id.backButton)
        groupAvatar = findViewById(R.id.groupAvatar)
        groupNameTitle = findViewById(R.id.groupNameTitle)
        memberCountText = findViewById(R.id.memberCountText)
        syncIcon = findViewById(R.id.syncIcon)
        settingsIcon = findViewById(R.id.settingsIcon)
        messagesRecyclerView = findViewById(R.id.messagesRecyclerView)
        messageInput = findViewById(R.id.messageInput)
        plusButton = findViewById(R.id.plusButton)
        sendButton = findViewById(R.id.sendButton)
        sendButtonIcon = findViewById(R.id.sendButtonIcon)
        inviteBanner = findViewById(R.id.inviteBanner)
        inviteBannerText = findViewById(R.id.inviteBannerText)
        acceptInviteButton = findViewById(R.id.acceptInviteButton)
        bottomSheetOverlay = findViewById(R.id.bottomSheetOverlay)
        bottomSheetContainer = findViewById(R.id.bottomSheetContainer)
        sendImageOption = findViewById(R.id.sendImageOption)
        addFriendOption = findViewById(R.id.addFriendOption)
        cancelButton = findViewById(R.id.cancelButton)

        groupNameTitle.text = groupName
        memberCountText.text = "0 members"

        // Load group avatar + member count
        groupAvatar.setName(groupName)
        val gid = groupId
        if (gid != null) {
            lifecycleScope.launch {
                try {
                    val icon = withContext(Dispatchers.IO) {
                        val km = KeyManager.getInstance(this@GroupChatActivity)
                        val db = SecureLegionDatabase.getInstance(this@GroupChatActivity, km.getDatabasePassphrase())
                        db.groupDao().getGroupById(gid)?.groupIcon
                    }
                    if (!icon.isNullOrEmpty()) {
                        groupAvatar.setPhotoBase64(icon)
                    }
                } catch (_: Exception) { }
            }
            refreshMemberCount()
        }
    }

    private fun refreshMemberCount() {
        val gid = groupId ?: return
        lifecycleScope.launch {
            try {
                val count = withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                        keyManager.getDatabasePassphrase())
                    val delegated = DelegatedGroupStateStore(db)
                    if (delegated.isAdopted(gid)) {
                        val members = delegated.read(gid,
                            keyManager.getSigningPublicKey()).getJSONArray("members")
                        (0 until members.length()).count { index ->
                            val member = members.getJSONObject(index)
                            member.getBoolean("accepted") &&
                                !member.getBoolean("removed") &&
                                !member.getBoolean("banned")
                        }
                    } else CrdtGroupManager.getInstance(this@GroupChatActivity)
                        .queryMembers(gid).count { it.accepted && !it.removed }
                }
                if (!isFinishing && !isDestroyed) {
                    memberCountText.text = "$count/${AddGroupMembersActivity.MAX_GROUP_MEMBERS} members"
                }
            } catch (_: Exception) { }
        }
    }

    private fun setupClickListeners() {
        backButton.setOnClickListener { finish() }

        settingsIcon.setOnClickListener {
            val intent = Intent(this, GroupProfileActivity::class.java)
            intent.putExtra(GroupProfileActivity.EXTRA_GROUP_ID, groupId)
            intent.putExtra(GroupProfileActivity.EXTRA_GROUP_NAME, groupName)
            startActivity(intent)
            applySlideInTransition(R.anim.slide_in_right, R.anim.slide_out_left)
        }

        if (packageName == "com.securelegion.fdroid.pqtest") {
            syncIcon.setOnLongClickListener { showDeliveryCounts(); true }
        }
        syncIcon.setOnClickListener {
            val currentGroupId = groupId
            if (currentGroupId == null) return@setOnClickListener
            ThemedToast.show(this, "Syncing...")
            lifecycleScope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                        val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                            keyManager.getDatabasePassphrase())
                        if (!DelegatedGroupStateStore(db).isAdopted(currentGroupId))
                            CrdtGroupManager.getInstance(this@GroupChatActivity)
                                .fullSync(currentGroupId)
                    }
                    loadMessages()
                    refreshMemberCount()
                } catch (e: Exception) {
                    Log.w(TAG, "Sync failed", e)
                }
            }
        }

        // Plus button is hidden for groups for now — no click listener needed.
        // Send button — voice for groups is disabled for now, always sends text.
        sendButton.setOnClickListener { sendMessage() }

        bottomSheetOverlay.setOnClickListener { hideBottomSheet() }

        sendImageOption.setOnClickListener {
            hideBottomSheet()
            showStickerGifPicker()
        }

        addFriendOption.setOnClickListener {
            hideBottomSheet()
            showAddMemberDialog()
        }

        cancelButton.setOnClickListener { hideBottomSheet() }

        acceptInviteButton.setOnClickListener { acceptInvite() }

        messageInput.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == android.view.inputmethod.EditorInfo.IME_ACTION_SEND) {
                sendMessage()
                true
            } else {
                false
            }
        }
    }

    private fun setupRecyclerView() {
        messageAdapter = GroupMessageAdapter(
            onMessageClick = { message ->
                Log.d(TAG, "Message clicked: ${message.messageId}")
            },
            onMessageLongClick = { message ->
                Log.d(TAG, "Message long-clicked: ${message.messageId}")
            }
        )

        messagesRecyclerView.layoutManager = LinearLayoutManager(this).apply {
            stackFromEnd = true
        }
        messagesRecyclerView.adapter = messageAdapter

        // Show/hide scroll-to-bottom button based on scroll position
        val scrollToBottomBtn = findViewById<View>(R.id.scrollToBottomBtn)
        messagesRecyclerView.addOnScrollListener(object : RecyclerView.OnScrollListener() {
            override fun onScrolled(recyclerView: RecyclerView, dx: Int, dy: Int) {
                val lm = recyclerView.layoutManager as? LinearLayoutManager ?: return
                if (dy < 0 && hasOlder && !loadingOlder && lm.findFirstVisibleItemPosition() in 0..8) {
                    loadingOlder = true
                    historyLimit += GroupHistoryWindow.PAGE_SIZE
                    loadMessages()
                }
                val lastVisible = lm.findLastVisibleItemPosition()
                val totalItems = lm.itemCount
                val farFromBottom = totalItems - lastVisible > 5
                if (farFromBottom && scrollToBottomBtn.visibility != View.VISIBLE) {
                    scrollToBottomBtn.visibility = View.VISIBLE
                    scrollToBottomBtn.alpha = 0f
                    scrollToBottomBtn.animate().alpha(1f).setDuration(150).start()
                } else if (!farFromBottom && scrollToBottomBtn.visibility == View.VISIBLE) {
                    scrollToBottomBtn.animate().alpha(0f).setDuration(150).withEndAction {
                        scrollToBottomBtn.visibility = View.GONE
                    }.start()
                }
            }
        })
        scrollToBottomBtn.setOnClickListener {
            val count = messageAdapter.itemCount
            if (count > 0) messagesRecyclerView.smoothScrollToPosition(count - 1)
        }
    }

    private fun setupMessageListPadding() {
        val messageInputContainer = findViewById<View>(R.id.messageInputContainer)
        fun updateRecyclerPadding() {
            val inputContentHeight = messageInputContainer.height
            val bottomMargin = (28 * resources.displayMetrics.density).toInt()
            messagesRecyclerView.setPadding(
                messagesRecyclerView.paddingLeft,
                messagesRecyclerView.paddingTop,
                messagesRecyclerView.paddingRight,
                inputContentHeight + bottomMargin
            )
        }

        messageInputContainer.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            updateRecyclerPadding()
        }
    }

    override fun onKeyboardVisibilityChanged(visible: Boolean) {
        if (visible && ::messageAdapter.isInitialized) {
            messagesRecyclerView.post {
                val count = messageAdapter.itemCount
                if (count > 0) messagesRecyclerView.smoothScrollToPosition(count - 1)
            }
        }
    }

    private var deliveryNetwork: android.net.ConnectivityManager.NetworkCallback? = null
    private var loadRevision = 0L
    private var historyLimit = GroupHistoryWindow.PAGE_SIZE
    private var historyIndex: GroupHistoryWindow.Index? = null
    private var hasOlder = false
    private var loadingOlder = false
    private val pageRefresh = com.securelegion.services.GroupPageRefresh()

    private fun showDeliveryCounts() {
        val id = groupId ?: return
        if (packageName != "com.securelegion.fdroid.pqtest") return
        val limit = historyLimit
        val indexHint = historyIndex
        lifecycleScope.launch {
            val counts = withContext(Dispatchers.IO) {
                runCatching {
                    val mgr = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity, mgr.getDatabasePassphrase())
                    if (!DelegatedGroupStateStore(db).isAdopted(id)) return@runCatching "Legacy group"
                    val sql = db.openHelper.readableDatabase
                    fun n(statement: String) = sql.query(SimpleSQLiteQuery(statement, arrayOf(id))).use {
                        if (it.moveToFirst()) it.getInt(0) else 0
                    }
                    val rows = DelegatedGroupStateStore(db).display(id, mgr.getSigningPublicKey(),
                        limit = limit, index = indexHint, checkActive = { ensureActive() }).messages
                    listOf(
                        "Stored sends and replies" to n("SELECT count(*) FROM crdt_op_log WHERE groupId=? AND opType='MsgAdd'"),
                        "Current history page" to rows.size,
                        "Unsigned drafts" to n("SELECT count(*) FROM delegated_group_message_outbox WHERE group_id=?"),
                        "Waiting for first receipt on page" to rows.count { it.deliveryStatus == "Pending" },
                        "Signed batches waiting" to n("SELECT count(*) FROM delegated_group_delivery_batches WHERE group_id=?"),
                        "Partial history batches" to n("SELECT count(*) FROM delegated_group_delivery_batches WHERE group_id=? AND final_batch=0"),
                        "Incomplete incoming bundles" to n("SELECT count(*) FROM delegated_group_inbox WHERE group_id=?"),
                        "Stored incoming receipts" to n("SELECT count(*) FROM delegated_group_inbound_receipts WHERE group_id=?"),
                        "Awaiting account reply or promotion" to n("SELECT count(*) FROM delegated_group_inbound_receipts WHERE group_id=? AND account_ack_sent_at_ms=0"),
                        "Devices with receipt progress" to n("SELECT count(*) FROM delegated_group_delivery_progress WHERE group_id=?")
                    ).joinToString("\n") { (label, value) -> "$label  $value" }
                }.getOrDefault("Delivery counts unavailable")
            }
            if (isFinishing || isDestroyed || groupId != id || limit != historyLimit ||
                !lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) return@launch
            val page = messageAdapter.currentList
            val unknown = page.count { !it.isSentByMe && it.senderName == getString(R.string.group_member_unknown) }
            val waiting = page.count { it.isSentByMe && it.awaitingReceipt }
            android.app.AlertDialog.Builder(this@GroupChatActivity)
                .setTitle("Group delivery · PQ Test")
                .setMessage("$counts\nWaiting in view  $waiting\nUnnamed incoming rows  $unknown")
                .setPositiveButton(android.R.string.ok, null).show()
        }
    }

    private fun loadMessages() {
        val currentGroupId = groupId ?: return
        if (!pageRefresh.begin()) return
        val revision = ++loadRevision
        val fallback = getString(R.string.group_member_unknown)
        val limit = historyLimit
        val indexHint = historyIndex

        lifecycleScope.launch {
            try {
                data class LoadResult(
                    val messages: List<GroupChatMessage>,
                    val pendingInvite: Boolean,
                    val canSend: Boolean,
                    val resolvedName: String? = null,
                    val sendHint: String? = null,
                    val hasOlder: Boolean = false,
                    val historyIndex: GroupHistoryWindow.Index? = null
                )

                val result = withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity, keyManager.getDatabasePassphrase())
                    val delegated = DelegatedGroupStateStore(db)
                    if (delegated.isAdopted(currentGroupId)) {
                        val account = keyManager.getSigningPublicKey()
                        fun readWindow() = delegated.display(currentGroupId, account,
                            limit = limit, index = indexHint, checkActive = { ensureActive() })
                        var display = try { readWindow() }
                            catch (_: DelegatedGroupStateStore.SnapshotChanged) { readWindow() }
                        if (display.summary.getBoolean("pending_invite")) {
                            runCatching {
                                val identity = LocalDeviceIdentity.loadExisting(
                                    this@GroupChatActivity)
                                try { delegated.acceptInvite(currentGroupId, account, identity) }
                                finally { identity.close() }
                            }.onSuccess { if (it) display = readWindow() }
                                .onFailure { Log.w(TAG, "Group invite remains Pending: ${it.message}") }
                        }
                        val summary = display.summary
                        val members = summary.getJSONArray("members")
                        val ownHex = account.joinToString("") {
                            "%02x".format(it.toInt() and 255)
                        }
                        val labels = GroupMemberLabels.resolve(db, currentGroupId, account, summary, fallback)
                        var ownId: String? = null
                        for (index in 0 until members.length()) {
                            val member = members.getJSONObject(index)
                            if (member.getString("pubkey_hex") == ownHex) {
                                ownId = member.getString("device_id")
                                break
                            }
                        }
                        myPubkeyHex = ownHex
                        myDeviceIdHex = ownId
                        val mapped = display.messages.map { msg ->
                            val isMe = msg.author == ownId
                            val sticker = GroupReceiptRules.stickerAsset(msg.text)
                            GroupChatMessage(messageId = msg.id, text = sticker ?: msg.text,
                                timestamp = msg.timestampMs, isSentByMe = isMe,
                                senderName = if (isMe) "" else labels[msg.author]?.name ?: fallback,
                                senderId = msg.author,
                                senderProfilePhotoBase64 = if (isMe) null else labels[msg.author]?.photo,
                                awaitingReceipt = isMe && msg.deliveryStatus == "Pending",
                                failed = isMe && msg.deliveryStatus == "Not delivered",
                                messageType = if (sticker == null) "TEXT" else "STICKER")
                        }.toMutableList()
                        // Only committed native events can create these rows. Resolve names locally
                        // even on a cached page, so a block or a later name update takes effect.
                        for (event in display.roleEvents) {
                            val name = labels[event.target]?.name ?: fallback
                            val text = when {
                                event.target == ownId && event.promoted -> getString(R.string.group_admin_promoted_self)
                                event.target == ownId -> getString(R.string.group_admin_demoted_self)
                                event.promoted -> getString(R.string.group_admin_promoted, name)
                                else -> getString(R.string.group_admin_demoted, name)
                            }
                            mapped.add(GroupChatMessage(
                                messageId = "sys_role_${event.operationId}", text = text,
                                timestamp = event.timestampMs, isSentByMe = false, messageType = "SYSTEM"))
                        }
                        for (draft in display.drafts) {
                            val sticker = GroupReceiptRules.stickerAsset(draft.text)
                            mapped.add(GroupChatMessage(messageId = draft.id,
                                text = sticker ?: draft.text, awaitingReceipt = true,
                                timestamp = draft.createdAtMs, isSentByMe = true,
                                messageType = if (sticker == null) "TEXT" else "STICKER"))
                        }
                        val pending = summary.getBoolean("pending_invite")
                        var allowed = summary.getString("our_role") in
                            setOf("Owner", "Admin", "Member") &&
                            !summary.getBoolean("deleted") &&
                            !summary.getBoolean("needs_rekey") && !pending
                        if (summary.getString("our_role") == "Member") {
                            val metadata = summary.getJSONArray("metadata")
                            for (index in 0 until metadata.length()) {
                                val row = metadata.getJSONObject(index)
                                if (row.getString("key") == "AllowMemberSendMessages") {
                                    val bytes = android.util.Base64.decode(
                                        row.getString("value"), android.util.Base64.DEFAULT)
                                    allowed = allowed && bytes.size == 1 &&
                                        bytes[0] == 1.toByte()
                                }
                            }
                        }
                        val hint = when {
                            summary.getBoolean("deleted") -> "Group deleted"
                            summary.getString("our_role") == "Removed" ->
                                "You left this group"
                            summary.getBoolean("needs_rekey") ->
                                "Waiting for a new group key"
                            else -> null
                        }
                        return@withContext LoadResult(mapped.sortedBy { it.timestamp },
                            pending, allowed, summary.getString("name"), hint,
                            display.hasOlder, display.index)
                    }
                    val mgr = CrdtGroupManager.getInstance(this@GroupChatActivity)

                    // Determine local pubkey + device ID
                    if (myPubkeyHex == null) {
                        myPubkeyHex = keyManager.getSigningPublicKey()
                            .joinToString("") { "%02x".format(it) }
                    }

                    val members = mgr.queryMembers(currentGroupId)
                    val myEntry = members.find { it.pubkeyHex == myPubkeyHex }
                    myDeviceIdHex = myEntry?.deviceIdHex

                    // Build deviceIdHex → displayName and deviceIdHex → profilePhoto maps
                    val linked = GroupMemberLabels.linkedNames(db, members.mapNotNull {
                        runCatching { GroupMemberLabels.signingKey(it.pubkeyHex) }.getOrNull()
                    })
                    val nameMap = mutableMapOf<String, String>()
                    val photoMap = mutableMapOf<String, String?>()
                    for (member in members) {
                        if (member.pubkeyHex == myPubkeyHex) continue
                        try {
                            val pubkeyBytes = member.pubkeyHex.chunked(2)
                                .map { it.toInt(16).toByte() }.toByteArray()
                            val pubkeyB64 = android.util.Base64.encodeToString(
                                pubkeyBytes, android.util.Base64.NO_WRAP
                            )
                            val contact = db.contactDao().getContactByPublicKey(pubkeyB64)
                            val groupPeer = db.groupPeerDao().getByGroupAndPubkey(currentGroupId, member.pubkeyHex)
                            val displayName = if (contact?.isBlocked == true) fallback else
                                GroupReceiptRules.displayName(member.deviceIdHex,
                                    member.pubkeyHex, fallback, contact?.nickname,
                                    contact?.displayName, linked[pubkeyB64], groupPeer?.displayName)
                            nameMap[member.deviceIdHex] = displayName
                            // Photo priority: group peer photo > contact photo > null
                            photoMap[member.deviceIdHex] = groupPeer?.profilePictureBase64
                                ?: contact?.profilePictureBase64
                        } catch (_: Exception) {
                            nameMap[member.deviceIdHex] = fallback
                        }
                    }

                    // Load Room Group entity for UI state checks
                    val group = db.groupDao().getGroupById(currentGroupId)

                    // Safety guard: verify group secret exists before attempting decrypt
                    if (group == null || group.groupSecretB64.isNullOrEmpty()) {
                        Log.w(TAG, "loadMessages: no group secret yet for $currentGroupId — showing empty")
                        return@withContext LoadResult(emptyList(), pendingInvite = true, canSend = false)
                    }

                    // Auto-accept invite when user opens the group chat
                    var pending = group.isPendingInvite == true
                    if (pending) {
                        try {
                            val myEntryForAccept = members.find { it.pubkeyHex == myPubkeyHex }
                            if (myEntryForAccept != null && !myEntryForAccept.accepted && myEntryForAccept.invitedByOpId.isNotEmpty()) {
                                Log.i(TAG, "Auto-accepting invite on open: opId=${myEntryForAccept.invitedByOpId}")
                                mgr.acceptInvite(currentGroupId, myEntryForAccept.invitedByOpId)
                            } else {
                                // Protocol already accepted — just clear the UI flag
                                db.groupDao().updatePendingInvite(currentGroupId, false)
                            }
                            pending = false
                            Log.i(TAG, "Auto-accepted invite for group $currentGroupId")
                        } catch (e: Exception) {
                            Log.w(TAG, "Auto-accept failed, user can re-open chat to retry", e)
                        }
                    }

                    // Query and decrypt messages
                    val messages = try {
                        mgr.queryAndDecryptMessages(currentGroupId)
                    } catch (e: Exception) {
                        Log.e(TAG, "loadMessages: decrypt failed — showing empty", e)
                        emptyList()
                    }

                    // Map to UI model
                    val mapped = messages.map { msg ->
                        val isMe = msg.authorDeviceHex == myDeviceIdHex
                        val decrypted = msg.decryptedText ?: "[Encrypted]"
                        // System messages: new format uses an invisible U+0002 sentinel;
                        // legacy "[SYSTEM] " prefix kept for backward compat with older ops.
                        val isSystem = decrypted.startsWith("\u0002") || decrypted.startsWith("[SYSTEM] ")
                        val isSticker = !isSystem && decrypted.startsWith(STICKER_PREFIX)
                        val text = when {
                            isSystem -> decrypted.removePrefix("\u0002").removePrefix("[SYSTEM] ")
                            isSticker -> decrypted.removePrefix(STICKER_PREFIX).trimStart()
                            else -> decrypted
                        }

                        GroupChatMessage(
                            messageId = msg.msgIdHex,
                            text = text,
                            timestamp = msg.timestampMs,
                            isSentByMe = isMe,
                            senderName = if (isMe) ""
                                else nameMap[msg.authorDeviceHex] ?: fallback,
                            senderId = msg.authorDeviceHex,
                            senderProfilePhotoBase64 = if (isMe) null
                                else photoMap[msg.authorDeviceHex],
                            messageType = when {
                                isSystem -> "SYSTEM"
                                isSticker -> "STICKER"
                                else -> "TEXT"
                            }
                        )
                    }

                    // Query membership ops for system messages
                    val membershipOps = db.crdtOpLogDao().getMembershipOps(currentGroupId)
                    val systemMessages = membershipOps.mapNotNull { op ->
                        // Extract author device ID from opId format: "authorHex:lamportHex:nonceHex"
                        val authorDeviceHex = op.opId.substringBefore(":")
                        val authorName = if (authorDeviceHex == myDeviceIdHex) "You"
                            else nameMap[authorDeviceHex] ?: fallback

                        val text = when (op.opType) {
                            "GroupCreate" -> "$authorName created the group"
                            "MemberInvite" -> "$authorName added a new member"
                            "MemberAccept" -> "$authorName joined the group"
                            "MemberRemove" -> "$authorName removed a member"
                            "RoleSet" -> "$authorName changed a member's role"
                            "MemberMute" -> "$authorName muted a member"
                            "MemberReport" -> "$authorName reported a member"
                            else -> null
                        } ?: return@mapNotNull null

                        GroupChatMessage(
                            messageId = "sys_${op.opId}",
                            text = text,
                            timestamp = op.createdAt,
                            isSentByMe = false,
                            messageType = "SYSTEM"
                        )
                    }

                    // Merge and sort by timestamp
                    val allMessages = (mapped + systemMessages).sortedBy { it.timestamp }

                    // Check send permission: Owner/Admin always can; Members check metadata toggle
                    val myRole = myEntry?.role ?: "Member"
                    val canSend = if (myRole in listOf("Owner", "Admin")) {
                        true
                    } else {
                        val metadata = mgr.queryMetadata(currentGroupId)
                        metadata.effectiveAllowSend()
                    }

                    LoadResult(allMessages, pending, canSend)
                }

                withContext(Dispatchers.Main) {
                    // A slow pre-receipt page must not restore stale Pending labels.
                    if (revision != loadRevision || currentGroupId != groupId ||
                        limit != historyLimit) return@withContext
                    result.resolvedName?.let {
                        groupName = it
                        groupNameTitle.text = it
                    }
                    isPendingInvite = result.pendingInvite
                    inviteBanner.visibility = View.GONE

                    // Determine input bar state: pending invite or send-restricted
                    val inputEnabled = !result.pendingInvite && result.canSend
                    messageInput.isEnabled = inputEnabled
                    sendButton.isEnabled = inputEnabled
                    sendButton.alpha = if (inputEnabled) 1.0f else 0.4f
                    plusButton.isEnabled = inputEnabled
                    plusButton.alpha = if (inputEnabled) 1.0f else 0.4f
                    messageInput.hint = when {
                        result.pendingInvite -> "Accept invite to send messages"
                        result.sendHint != null -> result.sendHint
                        !result.canSend -> "Message sending not allowed"
                        else -> "Message"
                    }

                    val layout = messagesRecyclerView.layoutManager as LinearLayoutManager
                    val first = layout.findFirstVisibleItemPosition()
                    val anchor = messageAdapter.currentList.getOrNull(first)?.messageId
                    val followEnd = !loadingOlder && !messagesRecyclerView.canScrollVertically(1)
                    // Items run top to bottom. stackFromEnd only aligns a short list.
                    val offset = layout.findViewByPosition(first)?.let {
                        layout.getDecoratedTop(it) - layout.paddingTop
                    }
                    messageAdapter.submitList(result.messages) {
                        if (revision != loadRevision || currentGroupId != groupId) return@submitList
                        historyIndex = result.historyIndex
                        hasOlder = result.hasOlder
                        loadingOlder = false
                        if (result.messages.isEmpty()) return@submitList
                        if (followEnd || anchor == null) {
                            layout.scrollToPosition(result.messages.lastIndex)
                        } else if (offset != null) {
                            val position = result.messages.indexOfFirst { it.messageId == anchor }
                            if (position >= 0) layout.scrollToPositionWithOffset(position, offset)
                        }
                    }
                }

            } catch (e: Exception) {
                if (e is CancellationException) throw e
                if (revision != loadRevision) return@launch
                loadingOlder = false
                Log.e(TAG, "Failed to load group messages")
                withContext(Dispatchers.Main) {
                    ThemedToast.show(this@GroupChatActivity, "Failed to load messages")
                }
            } finally {
                if (pageRefresh.finished() && !isFinishing && !isDestroyed &&
                    lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) {
                    messagesRecyclerView.post {
                        // A newer read already covers this burst if it started before the post ran.
                        if (revision == loadRevision && groupId == currentGroupId &&
                            !isFinishing && !isDestroyed &&
                            lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) {
                            loadMessages()
                        }
                    }
                }
            }
        }
    }

    private fun acceptInvite() {
        val currentGroupId = groupId ?: return

        acceptInviteButton.isEnabled = false
        acceptInviteButton.text = "Accepting..."

        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity, keyManager.getDatabasePassphrase())
                    if (DelegatedGroupStateStore(db).isAdopted(currentGroupId)) {
                        val identity = LocalDeviceIdentity.loadExisting(this@GroupChatActivity)
                        try {
                            DelegatedGroupStateStore(db).acceptInvite(currentGroupId,
                                keyManager.getSigningPublicKey(), identity)
                        } finally { identity.close() }
                        return@withContext
                    }
                    val mgr = CrdtGroupManager.getInstance(this@GroupChatActivity)

                    // Check if protocol already auto-accepted
                    if (myPubkeyHex == null) {
                        myPubkeyHex = keyManager.getSigningPublicKey()
                            .joinToString("") { "%02x".format(it) }
                    }

                    val members = mgr.queryMembers(currentGroupId)
                    val myEntry = members.find { it.pubkeyHex == myPubkeyHex }

                    if (myEntry != null && !myEntry.accepted && myEntry.invitedByOpId.isNotEmpty()) {
                        // Protocol hasn't auto-accepted yet — do it now
                        Log.i(TAG, "Accepting invite (protocol): opId=${myEntry.invitedByOpId}")
                        mgr.acceptInvite(currentGroupId, myEntry.invitedByOpId)
                    } else {
                        Log.i(TAG, "Protocol already accepted — just clearing UI pending state")
                    }

                    // Clear the UI-level pending flag
                    db.groupDao().updatePendingInvite(currentGroupId, false)
                }

                withContext(Dispatchers.Main) {
                    ThemedToast.show(this@GroupChatActivity, "Invite accepted!")
                    loadMessages()
                }

            } catch (e: Exception) {
                Log.e(TAG, "Failed to accept invite", e)
                withContext(Dispatchers.Main) {
                    ThemedToast.show(this@GroupChatActivity, "Failed to accept invite: ${e.message}")
                    acceptInviteButton.isEnabled = true
                    acceptInviteButton.text = "Accept"
                }
            }
        }
    }

    private fun sendMessage() {
        val messageText = messageInput.text.toString()
        if (messageText.isBlank()) return
        sendMessageText(messageText, restoreTextOnFailure = true)
        messageInput.setText("")
    }

    private fun sendStickerMessage(assetPath: String) {
        if (assetPath.isBlank()) return
        sendMessageText("$STICKER_PREFIX $assetPath", restoreTextOnFailure = false)
    }

    private fun sendMessageText(messageText: String, restoreTextOnFailure: Boolean) {
        val currentGroupId = groupId

        if (isPendingInvite || !messageInput.isEnabled) {
            return
        }

        if (currentGroupId == null) {
            ThemedToast.show(this, "Invalid group")
            return
        }

        lifecycleScope.launch {
            try {
                val delegatedSent = withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                        keyManager.getDatabasePassphrase())
                    if (!DelegatedGroupStateStore(db).isAdopted(currentGroupId)) false
                    else {
                        val identity = LocalDeviceIdentity.loadExisting(this@GroupChatActivity)
                        try {
                            val pending = DelegatedGroupMessageOutbox(db).enqueue(
                                currentGroupId, keyManager.getSigningPublicKey(),
                                identity.deviceId, messageText)
                            runCatching { DelegatedGroupMessageOutbox(db).convert(
                                pending.id, keyManager.getSigningPublicKey(), identity) }
                                .onFailure { Log.w(TAG, "Group message queued: ${it.message}") }
                            true
                        } finally { identity.close() }
                    }
                }
                if (delegatedSent) {
                    loadMessages()
                    return@launch
                }
                // Step 1: Persist locally (synchronous Room write)
                val (opBytes, opId, mgr) = withContext(Dispatchers.IO) {
                    val mgr = CrdtGroupManager.getInstance(this@GroupChatActivity)
                    val (opBytes, msgIdHex, opId) = mgr.sendMessage(currentGroupId, messageText)
                    Log.i(TAG, "Message persisted: $msgIdHex (${opBytes.size} bytes)")
                    Triple(opBytes, opId, mgr)
                }

                // Step 2: Refresh UI immediately — message is in DB, show it now
                loadMessages()

                // Ensure scroll to bottom so sender sees their message
                messagesRecyclerView.post {
                    val count = messageAdapter.itemCount
                    if (count > 0) messagesRecyclerView.smoothScrollToPosition(count - 1)
                }

                // Step 3: Broadcast to peers (durable ACK tracking handles targeted resend)
                withContext(Dispatchers.IO) {
                    try {
                        mgr.broadcastTrackedLocalOp(currentGroupId, opBytes, opId)
                    } catch (e: Exception) {
                        Log.w(TAG, "Broadcast failed (message saved locally, sync will retry): ${e.message}")
                    }
                }

            } catch (e: Exception) {
                Log.e(TAG, "Failed to send message", e)
                withContext(Dispatchers.Main) {
                    ThemedToast.show(this@GroupChatActivity, "Failed to send message: ${e.message}")
                    if (restoreTextOnFailure) {
                        messageInput.setText(messageText)
                    }
                }
            }
        }
    }

    private fun showStickerGifPicker() {
        val bottomSheet = GlassBottomSheetDialog(this)
        val mediaKeyboard = layoutInflater.inflate(R.layout.view_media_keyboard, null) as MediaKeyboardView

        mediaKeyboard.selectTab(1)
        mediaKeyboard.setOnStickerSelectedListener { assetPath ->
            bottomSheet.dismiss()
            sendStickerMessage(assetPath)
        }
        mediaKeyboard.setOnGifSelectedListener { _ ->
            bottomSheet.dismiss()
            // TODO: Group image/GIF send not yet implemented
            com.securelegion.utils.ThemedToast.show(this, "GIFs in groups coming soon")
        }
        mediaKeyboard.setOnEmojiSelectedListener { emoji ->
            val start = messageInput.selectionStart.coerceAtLeast(0)
            val end = messageInput.selectionEnd.coerceAtLeast(0)
            messageInput.text.replace(start.coerceAtMost(end), start.coerceAtLeast(end), emoji)
        }

        bottomSheet.setContentView(mediaKeyboard)
        bottomSheet.window?.setBackgroundDrawableResource(android.R.color.transparent)
        bottomSheet.window?.findViewById<View>(com.google.android.material.R.id.design_bottom_sheet)
            ?.setBackgroundResource(android.R.color.transparent)
        bottomSheet.show()
    }

    private fun showBottomSheet() {
        if (isBottomSheetVisible) return
        isBottomSheetVisible = true

        bottomSheetOverlay.visibility = View.VISIBLE
        bottomSheetOverlay.alpha = 0f
        bottomSheetOverlay.animate().alpha(1f).setDuration(200).start()

        bottomSheetContainer.visibility = View.VISIBLE
        bottomSheetContainer.translationY = bottomSheetContainer.height.toFloat()
        bottomSheetContainer.animate().translationY(0f).setDuration(300).start()
    }

    private fun hideBottomSheet() {
        if (!isBottomSheetVisible) return
        isBottomSheetVisible = false

        bottomSheetOverlay.animate().alpha(0f).setDuration(200)
            .withEndAction { bottomSheetOverlay.visibility = View.GONE }.start()

        bottomSheetContainer.animate()
            .translationY(bottomSheetContainer.height.toFloat()).setDuration(300)
            .withEndAction { bottomSheetContainer.visibility = View.GONE }.start()
    }

    private fun showAddMemberDialog() {
        lifecycleScope.launch {
            try {
                val contacts = withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val dbPassphrase = keyManager.getDatabasePassphrase()
                    val database = SecureLegionDatabase.getInstance(this@GroupChatActivity, dbPassphrase)
                    database.contactDao().getAllContacts()
                }

                withContext(Dispatchers.Main) {
                    if (contacts.isEmpty()) {
                        ThemedToast.show(this@GroupChatActivity, "No contacts available. Add friends first!")
                        return@withContext
                    }

                    val contactNames = contacts.map { it.displayName }.toTypedArray()
                    val selectedContacts = mutableListOf<Contact>()

                    val addMembersDialog = GlassDialog.builder(this@GroupChatActivity)
                        .setTitle("Add Members to Group")
                        .setMultiChoiceItems(contactNames, null) { _, which, isChecked ->
                            if (isChecked) {
                                selectedContacts.add(contacts[which])
                            } else {
                                selectedContacts.remove(contacts[which])
                            }
                        }
                        .setPositiveButton("Add") { dialog, _ ->
                            if (selectedContacts.isEmpty()) {
                                ThemedToast.show(this@GroupChatActivity, "No contacts selected")
                            } else {
                                addMembersToGroup(selectedContacts)
                            }
                            dialog.dismiss()
                        }
                        .setNegativeButton("Cancel", null)
                        .create()
                    GlassDialog.show(addMembersDialog)
                }

            } catch (e: Exception) {
                Log.e(TAG, "Failed to load contacts", e)
                ThemedToast.show(this@GroupChatActivity, "Failed to load contacts")
            }
        }
    }

    private fun addMembersToGroup(contacts: List<Contact>) {
        val currentGroupId = groupId
        if (currentGroupId == null) {
            ThemedToast.show(this, "Invalid group")
            return
        }

        // Enforce 20-member group limit
        lifecycleScope.launch {
            val existing = withContext(Dispatchers.IO) {
                val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                    keyManager.getDatabasePassphrase())
                val delegated = DelegatedGroupStateStore(db)
                if (delegated.isAdopted(currentGroupId)) {
                    val members = delegated.read(currentGroupId,
                        keyManager.getSigningPublicKey()).getJSONArray("members")
                    (0 until members.length()).count { index ->
                        !members.getJSONObject(index).getBoolean("removed")
                    }
                } else CrdtGroupManager.getInstance(this@GroupChatActivity)
                    .queryMembers(currentGroupId).count { !it.removed }
            }
            if (existing + contacts.size > AddGroupMembersActivity.MAX_GROUP_MEMBERS) {
                ThemedToast.show(this@GroupChatActivity, "Groups are limited to ${AddGroupMembersActivity.MAX_GROUP_MEMBERS} members")
                return@launch
            }
            addMembersToGroupInternal(currentGroupId, contacts)
        }
    }

    private fun addMembersToGroupInternal(currentGroupId: String, contacts: List<Contact>) {

        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                        keyManager.getDatabasePassphrase())
                    if (DelegatedGroupStateStore(db).isAdopted(currentGroupId)) {
                        val identity = LocalDeviceIdentity.loadExisting(this@GroupChatActivity)
                        try {
                            for (contact in contacts)
                                DelegatedGroupStateStore(db).inviteMember(
                                    currentGroupId, keyManager.getSigningPublicKey(),
                                    contact.ed25519PublicKeyBytes, identity)
                        } finally { identity.close() }
                    } else {
                        val mgr = CrdtGroupManager.getInstance(this@GroupChatActivity)
                        for ((index, contact) in contacts.withIndex()) {
                            val pubkeyHex = contact.ed25519PublicKeyBytes
                                .joinToString("") { "%02x".format(it) }
                            mgr.inviteMember(currentGroupId, pubkeyHex)
                            Log.i(TAG, "Invited ${contact.displayName}")
                            if (index < contacts.size - 1) kotlinx.coroutines.delay(800)
                        }
                    }
                }

                withContext(Dispatchers.Main) {
                    val memberNames = contacts.joinToString(", ") { it.displayName }
                    ThemedToast.show(this@GroupChatActivity, "Invited: $memberNames")
                }

            } catch (e: Exception) {
                Log.e(TAG, "Failed to add members", e)
                withContext(Dispatchers.Main) {
                    ThemedToast.show(this@GroupChatActivity, "Failed to add members: ${e.message}")
                }
            }
        }
    }

    @Deprecated("Use OnBackPressedDispatcher")
    @Suppress("GestureBackNavigation", "DEPRECATION")
    override fun onBackPressed() {
        if (isBottomSheetVisible) {
            hideBottomSheet()
        } else {
            super.onBackPressed()
        }
    }

    override fun onResume() {
        super.onResume()
        GroupNameExchange.viewing = groupId
        deliveryNetwork = MessageDeliveryUi.registerNetworkChangeCallback(this) {
            if (!isFinishing && !isDestroyed && ::messageAdapter.isInitialized) {
                messagesRecyclerView.post { messageAdapter.refreshDeliveryLabels() }
            }
        }
        val filter = IntentFilter("com.securelegion.NEW_GROUP_MESSAGE")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(groupMessageReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(groupMessageReceiver, filter)
        }

        // Tell TorService this group is on-screen so new-message notifications
        // for it are suppressed while the user is here.
        com.securelegion.services.TorService.activeGroupId = groupId

        // Dismiss any lingering notifications for this group (e.g. queued while
        // the user was elsewhere but tapped into the group list).
        groupId?.let { gid ->
            try {
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
                // Group-message notifications use a group key of "GROUP_MESSAGES_${groupId}"
                for (notif in nm.activeNotifications) {
                    if (notif.notification.group == "GROUP_MESSAGES_$gid") {
                        nm.cancel(notif.id)
                    }
                }
            } catch (_: Exception) { }
        }

        refreshMemberCount()

        // Clear unread badge when user opens this group chat
        val currentGroupId = groupId ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            try {
                val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                    keyManager.getDatabasePassphrase())
                if (DelegatedGroupStateStore(db).isAdopted(currentGroupId))
                    db.openHelper.writableDatabase.execSQL(
                        "UPDATE groups SET unreadCount=0 WHERE groupId=?",
                        arrayOf(currentGroupId))
                else CrdtGroupManager.getInstance(this@GroupChatActivity)
                    .clearUnreadCount(currentGroupId)
            } catch (_: Exception) { }
        }

        // Full sync on resume: flush pending + routing + pull ops + profile photo
        lifecycleScope.launch {
            try {
                kotlinx.coroutines.withContext(Dispatchers.IO) {
                    val keyManager = KeyManager.getInstance(this@GroupChatActivity)
                    val db = SecureLegionDatabase.getInstance(this@GroupChatActivity,
                        keyManager.getDatabasePassphrase())
                    if (!DelegatedGroupStateStore(db).isAdopted(currentGroupId))
                        CrdtGroupManager.getInstance(this@GroupChatActivity)
                            .fullSync(currentGroupId)
                }
                loadMessages()
                refreshMemberCount()
            } catch (e: Exception) {
                Log.w(TAG, "Full sync failed (non-fatal)", e)
            }
        }
    }

    override fun onPause() {
        if (GroupNameExchange.viewing == groupId) GroupNameExchange.viewing = null
        MessageDeliveryUi.unregisterNetworkChangeCallback(this, deliveryNetwork)
        deliveryNetwork = null
        super.onPause()
        // Clear active-group marker only if it still points at us — avoids
        // clobbering if another GroupChatActivity already took over (e.g. deep
        // linking from one group notification while another is on-screen).
        if (com.securelegion.services.TorService.activeGroupId == groupId) {
            com.securelegion.services.TorService.activeGroupId = null
        }
        try {
            unregisterReceiver(groupMessageReceiver)
        } catch (e: Exception) {
            // Receiver wasn't registered
        }
    }
}
