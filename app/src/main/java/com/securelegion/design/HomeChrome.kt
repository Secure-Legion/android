package com.securelegion.design

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.InputMethodManager
import android.widget.*
import androidx.core.view.isVisible
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.lifecycleScope
import com.securelegion.*
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.Contact
import com.securelegion.utils.GlassBottomSheetDialog
import com.securelegion.utils.ThemedToast
import com.securelegion.views.AvatarView
import kotlinx.coroutines.*

internal class HomeChrome(
    private val owner: MainActivity,
    private val database: suspend () -> SecureLegionDatabase,
    private val refresh: () -> Unit,
    private val addFriend: () -> Unit
) {
    private val style = Design(owner)
    private fun <T : View> view(id: Int) = owner.findViewById<T>(id)
    private val search = view<EditText>(R.id.searchBar)
    private val openKeyboard = Runnable {
        if (search.isShown && search.hasFocus()) {
            owner.getSystemService(InputMethodManager::class.java).showSoftInput(search,0)
        }
    }
    private val strip = view<LinearLayout>(R.id.homePins)
    private var tab = "messages"
    private var loading: Job? = null
    private var searching: Job? = null
    private var editing = false
    private var requestsOpen = false
    private val requestHeader = style.column().apply {
        visibility = View.GONE
        background = ContourPanel(style,32)
        setPadding(style.d(18),style.d(16),style.d(18),style.d(18))
    }
    private val requestTabs = style.row().apply { background = style.shape(0x16777777,24) }
    private var sent = false
    val query get() = search.text.toString().trim()
    private data class Target(val id: String, val title: String, val avatar: String?, val pinned: Boolean,
                              val address: String? = null)
    init {
        view<View>(R.id.headerContainer).background = style.header()
        requestHeader.line(style.text("Friend requests",29,true,style.onContour),0)
        requestHeader.line(requestTabs,14)
        for (outgoing in listOf(false,true)) {
            requestTabs.flex(style.text("",15,true,style.onContour).apply {
                gravity = Gravity.CENTER
                minHeight = style.d(48)
                isFocusable = true
                setOnClickListener { sent = outgoing; refresh() }
            })
        }
        view<LinearLayout>(R.id.headerContainer).addView(requestHeader,1,LinearLayout.LayoutParams(-1,-2).apply {
            setMargins(style.d(10),0,style.d(10),style.d(8))
        })
        view<View>(R.id.newMessageBtn).background = style.shape(style.accent, 18)
        view<ImageView>(R.id.composeIcon).setColorFilter(Color.rgb(10,23,21))
        view<View>(R.id.homeSettings).setOnClickListener {
            owner.startActivity(Intent(owner, SettingsActivity::class.java))
        }
        for (id in listOf(R.id.homeSearch, R.id.peopleSearch)) view<View>(id).setOnClickListener {
            if (search.isVisible) clearSearch() else {
                search.isVisible = true
                search.requestFocus()
                search.post(openKeyboard)
            }
        }
        search.doAfterTextChanged {
            searching?.cancel()
            if (!editing) searching = owner.lifecycleScope.launch { delay(140); refresh() }
        }
        for (id in listOf(R.id.peopleBack,R.id.peopleSearch,R.id.peopleMode,R.id.requestsBell,R.id.homeSettings)) {
            view<View>(id).background = style.shape(0x1CFFFFFF,26)
        }
        search.addOnLayoutChangeListener { _,_,_,_,_,_,_,_,_ ->
            view<View>(R.id.peopleMode).isVisible = tab == "contacts" && !requestsOpen && search.isVisible
        }
        show("messages", false)
    }

    fun clearSearch(notify: Boolean = true): Boolean {
        val open = search.isVisible
        search.removeCallbacks(openKeyboard)
        searching?.cancel()
        editing = true
        search.text.clear()
        search.clearFocus()
        search.isVisible = false
        view<View>(R.id.peopleMode).isVisible = false
        owner.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(search.windowToken, 0)
        if (open) {
            androidx.core.view.WindowCompat.getInsetsController(owner.window,search)
                .hide(androidx.core.view.WindowInsetsCompat.Type.ime())
        }
        editing = false
        if (open && notify) refresh()
        return open
    }

    fun show(next: String, requests: Boolean) {
        clearSearch(false)
        tab = next
        if (!requestsOpen) sent = false
        requestsOpen = requests
        requestHeader.isVisible = requests && next == "contacts"
        BottomNavigationHelper.select(owner,if (next == "contacts") R.id.navContacts else R.id.navMessages)
        val contacts = next == "contacts"
        for (id in listOf(R.id.homeShield, R.id.torStatusPill, R.id.homeSettings, R.id.tabsContainer, R.id.pinStrip))
            view<View>(id).isVisible = !contacts
        for (id in listOf(R.id.peopleBack, R.id.requestsBell, R.id.peopleSearch)) view<View>(id).isVisible = contacts
        view<View>(R.id.peopleMode).isVisible = false
        view<View>(R.id.peoplePanel).isVisible = contacts && !requests
        view<TextView>(R.id.headerTitle).text = if (!contacts) "Secure" else ""
        view<View>(R.id.newMessageBtn).contentDescription = when (next) {
            "groups" -> "New group"
            "contacts" -> "Add friend"
            else -> "New message"
        }
        for (id in listOf(R.id.tabMessages, R.id.tabGroups)) {
            val label = view<TextView>(id)
            val active = (id == R.id.tabGroups) == (next == "groups")
            label.isSelected = active
            label.setTextColor(if (active) Color.WHITE else Color.rgb(172,184,199))
            label.background = null
            label.setCompoundDrawablesWithIntrinsicBounds(null,null,null,null)
            if (active) label.post {
                if (label.isSelected) {
                    val line = style.shape(style.accent,2)
                    line.setBounds(0,0,label.width,style.d(3))
                    label.setCompoundDrawables(null,null,null,line)
                }
            }
        }
        refreshPins()
    }

    fun filterRequests(all: List<com.securelegion.models.PendingFriendRequest>): List<com.securelegion.models.PendingFriendRequest> {
        val received = all.filter { it.direction == com.securelegion.models.PendingFriendRequest.DIRECTION_INCOMING &&
            it.status == com.securelegion.models.PendingFriendRequest.STATUS_PENDING }
        val outgoing = all.filter { it.direction == com.securelegion.models.PendingFriendRequest.DIRECTION_OUTGOING }
        for (i in 0..1) {
            val label = requestTabs.getChildAt(i) as TextView
            val selected = sent == (i == 1)
            label.text = if (i == 0) "Received  " + received.size else "Sent  " + outgoing.size
            label.isSelected = selected
            label.background = if (selected) style.shape(if (style.lime) Color.BLACK else style.accent,24) else null
            label.setTextColor(if (!selected) style.onContour else if (style.lime) Color.WHITE else Color.BLACK)
        }
        return (if (sent) outgoing else received).filter { it.displayName.contains(query,true) }
    }

    fun requests(count: Int) {
        view<TextView>(R.id.requestsCount).apply {
            text = if (count > 99) "99+" else count.toString()
            isVisible = count > 0
            background = style.shape(style.accent, 12)
        }
        view<View>(R.id.requestsBell).contentDescription = if (count > 0) "Friend requests, $count pending" else "Friend requests"
    }

    private suspend fun targets(group: Boolean, onlyPinned: Boolean) = withContext(Dispatchers.IO) {
        val db = database()
        if (group) {
            (if (onlyPinned) db.groupDao().getPinnedGroups() else db.groupDao().getAllGroups())
                .filterNot { it.isPendingInvite }
                .map { Target(it.groupId, it.name, it.groupIcon, it.isPinned) }
        } else {
            (if (onlyPinned) db.contactDao().getPinnedContacts() else db.contactDao().getAllContacts())
                .filter { it.friendshipStatus == Contact.FRIENDSHIP_CONFIRMED && !it.isBlocked }
                .map { Target(it.id.toString(),it.nickname?.takeIf(String::isNotBlank) ?: it.displayName,
                    it.profilePictureBase64,it.isPinned,it.solanaAddress) }
        }
    }

    private fun open(target: Target) {
        val intent = if (target.address == null) Intent(owner, GroupChatActivity::class.java)
            .putExtra(GroupChatActivity.EXTRA_GROUP_ID, target.id)
            .putExtra(GroupChatActivity.EXTRA_GROUP_NAME, target.title)
        else Intent(owner, ChatActivity::class.java)
            .putExtra(ChatActivity.EXTRA_CONTACT_ID, target.id.toLong())
            .putExtra(ChatActivity.EXTRA_CONTACT_NAME, target.title)
            .putExtra(ChatActivity.EXTRA_CONTACT_ADDRESS, target.address)
        owner.startActivity(intent)
    }

    private fun avatar(target: Target) = AvatarView(owner).apply {
        portraitRadius = .30f
        setName(target.title.removePrefix("@").take(1))
        if (!target.avatar.isNullOrBlank()) setPhotoBase64(target.avatar)
        else if (target.address == null) setGroupDefault()
    }

    fun refreshPins(): Unit = with(style) {
        loading?.cancel()
        if (tab == "contacts") return@with
        val groups = tab == "groups"
        val size = if (owner.resources.configuration.screenHeightDp < 590) 50 else 66
        strip.removeAllViews()
        val pinLabel = if (groups) "Pin group" else "Pin chat"
        fun tile(content: View, title: String, action: () -> Unit) {
            val tile = column().apply {
                gravity = Gravity.CENTER_HORIZONTAL
                isFocusable = true
                contentDescription = title
                addView(content,d(size),d(size))
                addView(text(title,12,true,Color.WHITE).apply {
                    gravity = Gravity.CENTER
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.END
                    setPadding(d(3),d(6),d(3),0)
                }, d(size+12),ViewGroup.LayoutParams.WRAP_CONTENT)
                setOnClickListener { action() }
            }
            strip.addView(tile)
        }
        tile(FrameLayout(owner).apply {
            background = GradientDrawable().apply {
                cornerRadius = d(19).toFloat()
                setColor(0x0EFFFFFF)
                setStroke(d(1),0x99FFFFFF.toInt(),d(4).toFloat(),d(3).toFloat())
            }
            addView(ImageView(owner).apply { setImageResource(R.drawable.ic_pin); setColorFilter(Color.WHITE) },
                FrameLayout.LayoutParams(d(23),d(23),Gravity.CENTER))
            addView(text("+",16,true,Color.BLACK).apply { background = shape(accent,9); gravity = Gravity.CENTER },
                FrameLayout.LayoutParams(d(22),d(22),Gravity.END or Gravity.BOTTOM))
        },pinLabel) { choose(true) }
        loading = owner.lifecycleScope.launch {
            try {
                val items = targets(groups,true)
                ensureActive()
                items.forEach { target -> tile(avatar(target),target.title) { open(target) } }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { ThemedToast.show(owner,"Couldn’t load pins") }
        }
    }

    fun choose(pinning: Boolean): Unit = with(style) {
        val group = tab == "groups" && pinning
        val sheet = GlassBottomSheetDialog(owner)
        val body = column().apply {
            setPadding(d(16),d(16),d(16),d(22))
            background = shape(canvas,26)
        }
        val hero = column().apply {
            background = ContourPanel(style,26)
            setPadding(d(16),d(10),d(12),d(16))
        }
        val heading = when { !pinning -> "New message"; group -> "Pin groups"; else -> "Pin chats" }
        hero.line(row().apply {
            addView(ImageView(owner).apply {
                setImageResource(if (pinning) R.drawable.ic_pin else R.drawable.ic_compose)
                background = shape(if (lime) Color.BLACK else accent,14)
                setColorFilter(if (lime) accent else Color.BLACK)
                setPadding(d(9),d(9),d(9),d(9))
            },d(40),d(40))
            flex(text(heading,24,true,onContour),10)
            addView(icon(R.drawable.ic_close,"Close",onContour) { sheet.dismiss() },d(48),d(48))
        },0)
        val filter = EditText(owner).apply {
            hint = if (group) "Search groups" else if (pinning) "Search chats" else "Search contacts"
            isSingleLine = true
            textSize = 16f
            background = shape(0x23FFFFFF,24)
            setPadding(d(14),0,d(14),0)
            minHeight = d(48)
            setTextColor(onContour)
            setHintTextColor(androidx.core.graphics.ColorUtils.setAlphaComponent(onContour,190))
        }
        hero.line(filter)
        body.line(hero,0)
        if (!pinning) body.line(action("Add friend") { sheet.dismiss(); addFriend() })
        val list = column()
        body.addView(ScrollView(owner).apply { addView(list) },LinearLayout.LayoutParams(-1,-2,1f))
        if (pinning) body.line(action("Done",true) { sheet.dismiss() })
        sheet.setContentView(body)
        sheet.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        sheet.show()
        sheet.behavior.state = com.google.android.material.bottomsheet.BottomSheetBehavior.STATE_EXPANDED
        val job = owner.lifecycleScope.launch {
            try {
                val rows = targets(group,false)
                val selected = rows.filter { it.pinned }.mapTo(mutableSetOf()) { it.id }
                fun update() {
                    list.removeAllViews()
                    val shown = rows.filter { it.title.contains(filter.text.toString().trim(),true) }
                    if (shown.isEmpty()) list.line(text("No matches",15,false,muted))
                    for (target in shown) {
                        val line = row().apply {
                            background = shape(panel)
                            setPadding(d(14),d(12),d(14),d(12))
                            isFocusable = true
                            addView(avatar(target),d(48),d(48))
                            flex(text(target.title,16,true),12)
                        }
                        val check = text("",21,true,highlight)
                        fun mark() {
                            check.text = if (!pinning) "›" else if (target.id in selected) "✓" else "+"
                            line.contentDescription = if (!pinning) target.title
                                else (if (target.id in selected) "Unpin " else "Pin ") + target.title
                        }
                        mark()
                        line.addView(check)
                        line.setOnClickListener {
                            if (!pinning) { sheet.dismiss(); open(target) }
                            else {
                                val enabled = target.id !in selected
                                line.isEnabled = false
                                owner.lifecycleScope.launch {
                                    try {
                                        val db = database()
                                        if (group) db.groupDao().setPinned(target.id,enabled)
                                        else db.contactDao().setPinned(target.id.toLong(),enabled)
                                        if (enabled) selected.add(target.id) else selected.remove(target.id)
                                        mark()
                                        refreshPins()
                                        refresh()
                                    } catch (e: CancellationException) { throw e }
                                    catch (_: Exception) { ThemedToast.show(owner,"Couldn’t save pin") }
                                    finally { line.isEnabled = true }
                                }
                            }
                        }
                        list.line(line,8)
                    }
                }
                update()
                filter.doAfterTextChanged { update() }
            } catch (e: CancellationException) { throw e }
            catch (_: Exception) { list.line(text("Couldn’t load this list")) }
        }
        sheet.setOnDismissListener { job.cancel() }
    }
}
