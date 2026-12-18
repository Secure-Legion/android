package com.securelegion

import android.app.Activity
import com.securelegion.privacy.*
import android.content.Intent
import android.os.SystemClock
import android.util.Base64
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import android.widget.TextView
import android.widget.ImageView
import android.graphics.drawable.ColorDrawable
import androidx.core.view.descendants
import androidx.recyclerview.widget.RecyclerView
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.*
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.entities.*
import com.securelegion.design.ChatAppearance
import com.securelegion.design.ChatColor
import com.securelegion.design.Design
import com.securelegion.ui.adapters.GroupChatMessage
import com.securelegion.ui.adapters.GroupMessageAdapter
import com.securelegion.utils.SessionManager
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.web3j.crypto.MnemonicUtils
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class ParityPreviewTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext

    private fun freshAccount(): KeyManager {
        assumeTrue(app.packageName.endsWith(".pqtest"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        val keys = KeyManager.getInstance(app)
        check(!keys.isInitialized())
        val mnemonic = MnemonicUtils.generateMnemonic(SecureRandom().generateSeed(32))
        keys.initializeFromSeed(mnemonic)
        keys.setupAccountPassword(keys.generateSystemPasswordPublic(), false)
        keys.storeMainWalletSeed(mnemonic)
        keys.precomputeAllOnionAddresses()
        keys.storeUsernameFromDeviceSync("LocalFixture")
        keys.storeIPFSCID("local-test")
        keys.storeContactPin("012345")
        SessionManager.setUnlocked(app)
        return keys
    }

    private fun <T : Activity> ActivityScenario<T>.preview(name: String) {
        if (name != "scramble") SystemClock.sleep(475)
        onActivity { activity ->
            val root = activity.window.decorView
            val bitmap = android.graphics.Bitmap.createBitmap(root.width, root.height, android.graphics.Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bitmap)
            for (target in WindowInspector.getGlobalWindowViews().filter { it.isShown }) {
                val position = IntArray(2)
                target.getLocationOnScreen(position)
                canvas.save()
                canvas.translate(position[0].toFloat(), position[1].toFloat())
                target.draw(canvas)
                canvas.restore()
            }
            activity.openFileOutput("badge-$name.png", 0).use {
                bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)
            }
            bitmap.recycle()
        }
    }

    private fun Activity.label(text: String) = (window.decorView as ViewGroup).descendants
        .filterIsInstance<TextView>().first { it.text.toString() == text }

    @Test fun appearance() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("captureDesign") == "true")
        val keys = freshAccount()
        val prefs = app.getSharedPreferences("app_settings", 0)
        val selection = ChatAppearance(ChatColor.TEAL, ChatColor.PURPLE, true, ChatColor.BLUE)
        fun Activity.pick(name: String) {
            (window.decorView as ViewGroup).descendants.first { it.contentDescription == name }.performClick()
        }
        fun Activity.assertPaper(id: Int) {
            val paper = findViewById<ImageView>(id)
            assertEquals(selection.background.wallpaper, (paper.drawable as ColorDrawable).color)
        }
        fun Activity.assertBubbles(id: Int) {
            val list = findViewById<RecyclerView>(R.id.messagesRecyclerView)
            val fills = list.descendants.filter { it.id == id }.map { it.backgroundTintList?.defaultColor }.toSet()
            assertEquals(setOf(selection.sent.sent, selection.received.received(Design(this).dark)), fills)
        }
        var patternHeight = 0
        assertFalse(prefs.contains("secure_palette"))
        ActivityScenario.launch(AppearanceActivity::class.java).use { a ->
            a.preview("pattern")
            a.onActivity {
                assertTrue(it.label("Gray").isSelected)
                assertEquals(it.getColor(R.color.secure_gray_accent), Design(it).accent)
                patternHeight = it.findViewById<View>(R.id.previewPaper).height
                assertTrue(patternHeight > 0)
                assertTrue(it.label("Default pattern").isSelected)
                assertFalse(it.findViewById<ImageView>(R.id.previewPaper).drawable is ColorDrawable)
            }
            for (choice in listOf("Navy", "Lime", "Gray")) {
                a.onActivity { it.label(choice).performClick() }
                instrumentation.waitForIdleSync()
                a.onActivity {
                    assertTrue(it.label(choice).isSelected)
                    assertEquals(choice.lowercase(), Design(it).palette)
                }
            }
            a.onActivity {
                assertTrue(it.label("Gray").isSelected)
                it.pick("Sent bubbles, Teal")
                it.pick("Received bubbles, Purple")
                it.label("Solid color").performClick()
                it.pick("Background color, Blue")
                it.label("Default pattern").performClick()
                assertFalse(it.findViewById<ImageView>(R.id.previewPaper).drawable is ColorDrawable)
                it.label("Solid color").performClick()
                it.assertPaper(R.id.previewPaper)
                assertEquals(selection, ChatAppearance.read(prefs))
            }
        }
        ActivityScenario.launch(AppearanceActivity::class.java).use { a ->
            a.onActivity {
                it.assertPaper(R.id.previewPaper)
                assertEquals(selection.sent.sent, it.findViewById<View>(R.id.previewSent).backgroundTintList?.defaultColor)
                assertEquals(selection.received.received(Design(it).dark),
                    it.findViewById<View>(R.id.previewReceived).backgroundTintList?.defaultColor)
            }
            a.preview("appearance")
            a.onActivity { assertEquals(patternHeight, it.findViewById<View>(R.id.previewPaper).height) }
        }
        ActivityScenario.launch(SettingsActivity::class.java).use { it.preview("graysettings") }
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val now = System.currentTimeMillis()
        val id = runBlocking {
            val key = Base64.encodeToString(RustBridge.generateKeypair()[0] as ByteArray, Base64.NO_WRAP)
            val contact = db.contactDao().insertContact(Contact(displayName = "Alex", solanaAddress = "local",
                publicKeyBase64 = key, x25519PublicKeyBase64 = key, kyberPublicKeyBase64 = key,
                friendRequestOnion = "fixture.onion", messagingOnion = "msg.onion",
                addedTimestamp = 1, friendshipStatus = Contact.FRIENDSHIP_CONFIRMED))
            for (index in 0..3) {
                val sent = index % 2 == 1
                db.messageDao().insertMessage(Message(contactId = contact, messageId = "local-$index",
                    encryptedContent = keys.encryptMessageContent(if (sent) "See you then!" else "How about six?"),
                    isSentByMe = sent, timestamp = now - 5000 + index * 1000, status = Message.STATUS_READ,
                    isRead = true, requiresReadReceipt = false, signatureBase64 = "", nonceBase64 = "",
                    messageNonce = index.toLong(), voiceDuration = 5,
                    messageType = if (index < 2) Message.MESSAGE_TYPE_TEXT else Message.MESSAGE_TYPE_VOICE))
            }
            contact
        }
        val chat = Intent(app, ChatActivity::class.java).putExtra("CONTACT_ID", id).putExtra("CONTACT_NAME", "Alex")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<ChatActivity>(chat).use { a ->
            a.preview("chat")
            a.onActivity {
                it.assertPaper(R.id.threadPaper)
                it.assertBubbles(R.id.messageBubble)
                it.assertBubbles(R.id.voiceBubble)
            }
        }
        val group = Intent(app, GroupChatActivity::class.java).putExtra(GroupChatActivity.EXTRA_GROUP_NAME, "Lake house")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<GroupChatActivity>(group).use { a ->
            a.onActivity {
                val adapter = it.findViewById<RecyclerView>(R.id.messagesRecyclerView).adapter as GroupMessageAdapter
                adapter.submitList(listOf(GroupChatMessage("1", "How about six?", now, false, "Alex"),
                    GroupChatMessage("2", "See you then!", now + 1, true)))
            }
            a.preview("group")
            a.onActivity {
                it.assertPaper(R.id.threadPaper)
                it.assertBubbles(R.id.messageBubble)
            }
            a.moveToState(Lifecycle.State.CREATED)
            ChatAppearance().save(prefs)
            a.moveToState(Lifecycle.State.RESUMED)
            a.preview("restored")
            a.onActivity {
                assertFalse(it.findViewById<ImageView>(R.id.threadPaper).drawable is ColorDrawable)
                val list = it.findViewById<RecyclerView>(R.id.messagesRecyclerView)
                assertEquals(ChatColor.BLUE.sent, list.findViewHolderForAdapterPosition(1)!!.itemView
                    .findViewById<View>(R.id.messageBubble).backgroundTintList?.defaultColor)
            }
        }
        selection.save(prefs)
        ActivityScenario.launch(AppearanceActivity::class.java).use { a ->
            val systemDark = app.resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK ==
                android.content.res.Configuration.UI_MODE_NIGHT_YES
            for ((label, dark) in listOf("Light" to false, "Dark" to true, "System" to systemDark)) {
                a.onActivity { it.label(label).performClick() }
                instrumentation.waitForIdleSync()
                a.onActivity {
                    assertTrue(it.label(label).isSelected)
                    assertEquals(dark, Design(it).dark)
                    assertEquals(selection, ChatAppearance.read(prefs))
                    assertEquals(selection.received.received(dark),
                        it.findViewById<View>(R.id.previewReceived).backgroundTintList?.defaultColor)
                }
            }
            a.onActivity {
                it.label("Reset").performClick()
                assertEquals(ChatAppearance(), ChatAppearance.read(prefs))
                assertTrue(it.label("Default pattern").isSelected)
                assertTrue(it.label("Gray").isSelected)
                assertTrue(it.label("App icon and name").isShown)
            }
        }
    }

    // Opt-in only. Never capture a device with an existing account or real recovery data.
    @Test fun localScreens() {
        assumeTrue(app.packageName.endsWith(".pqtest"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("captureDesign") == "true")
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone"))
        check(!KeyManager.getInstance(app).isInitialized())
        app.getSharedPreferences("app_settings",0).edit().putString("secure_palette",
            InstrumentationRegistry.getArguments().getString("palette")).commit()
        ActivityScenario.launch(WelcomeActivity::class.java).use { a ->
            val deadline = SystemClock.elapsedRealtime()+14500
            var taken = false
            while (SystemClock.elapsedRealtime() < deadline) {
                var ready = false
                var changing = false
                a.onActivity { screen ->
                    val samples = (screen.window.decorView as ViewGroup).descendants
                        .filterIsInstance<com.securelegion.design.SampleLine>().toList()
                    changing = samples.any { it.isShown && it.frame in 5..9 }
                    ready = samples.last().frame == 16
                }
                if (changing && !taken) { a.preview("scramble"); taken = true }
                if (ready) break
                SystemClock.sleep(24)
            }
            a.preview("welcome")
        }
        if (InstrumentationRegistry.getArguments().getString("welcomeOnly") == "true") return
        ActivityScenario.launch(CreateAccountActivity::class.java).use { it.preview("create") }
        ActivityScenario.launch(RestoreAccountActivity::class.java).use { it.preview("import") }
        val keys = freshAccount()
        val db = SecureLegionDatabase.getInstance(app,keys.getDatabasePassphrase())
        var id = 0L
        runBlocking {
            for (i in 0..11) {
                val ed = (RustBridge.generateKeypair()[0] as ByteArray)
                val b64 = Base64.encodeToString(ed,Base64.NO_WRAP)
                val newId = db.contactDao().insertContact(Contact(displayName = ('A'+i) + "lex " + i,solanaAddress = "local-$i",
                    publicKeyBase64 = b64,x25519PublicKeyBase64 = b64,kyberPublicKeyBase64 = b64,
                    friendRequestOnion = "fixture$i.onion",messagingOnion = "msg$i.onion",
                    addedTimestamp = 1,friendshipStatus = Contact.FRIENDSHIP_CONFIRMED,isPinned = i < 3))
                if (i == 0) id = newId
            }
        }
        app.getSharedPreferences("app_settings",0).edit()
            .putString("secure_palette",InstrumentationRegistry.getArguments().getString("palette")).commit()
        val received = com.securelegion.models.PendingFriendRequest("River","example","incoming","pending")
        val sent = com.securelegion.models.PendingFriendRequest("Sky","example","outgoing","pending")
        app.getSharedPreferences("friend_requests",0).edit()
            .putStringSet("pending_requests_v2",setOf(received.toJson(),sent.toJson())).commit()
        ActivityScenario.launch(MainActivity::class.java).use { a ->
            a.preview("home")
            fun sheet(name: String,click: (MainActivity) -> Unit) {
                a.onActivity { click(it) }
                a.preview(name)
                instrumentation.runOnMainSync {
                    WindowInspector.getGlobalWindowViews().filterIsInstance<ViewGroup>()
                        .flatMap { it.descendants.toList() }
                        .first { it.isShown && it.contentDescription == "Close" }.performClick()
                }
                SystemClock.sleep(400)
            }
            sheet("pins") { it.findViewById<ViewGroup>(R.id.homePins).getChildAt(0).performClick() }
            sheet("compose") { it.findViewById<View>(R.id.newMessageBtn).performClick() }
            a.onActivity {
                assertTrue(it.findViewById<View>(R.id.homeSettings).isShown)
                it.findViewById<View>(R.id.tabGroups).performClick()
            }
            a.preview("groups")
            sheet("grouppins") { it.findViewById<ViewGroup>(R.id.homePins).getChildAt(0).performClick() }
            a.onActivity {
                it.findViewById<View>(R.id.homeSearch).performClick()
                it.findViewById<View>(R.id.navMessages).performClick()
                assertFalse(it.findViewById<View>(R.id.searchBar).isShown)
                it.findViewById<View>(R.id.navContacts).performClick()
            }
            // Allow the IME collapse to settle before measuring the contact cards.
            SystemClock.sleep(450)
            a.preview("contacts")
            a.onActivity { it.findViewById<com.securelegion.design.ContactDeck>(R.id.spotlight).advance(1) }
            a.preview("next")
            a.onActivity {
                assertTrue(it.findViewById<View>(R.id.requestsBell).isShown)
                it.findViewById<View>(R.id.requestsBell).performClick()
            }
            a.preview("requests")
            a.onActivity { it.label("Sent  1").performClick() }
            a.preview("sent")
        }
        ActivityScenario.launch(WalletIdentityActivity::class.java).use { it.preview("profile") }
        val friend = Intent(app,ContactOptionsActivity::class.java).putExtra("CONTACT_ID",id).putExtra("CONTACT_NAME","Alex")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<ContactOptionsActivity>(friend).use { it.preview("friend") }
        val chat = Intent(friend).setClass(app,ChatActivity::class.java)
        ActivityScenario.launch<ChatActivity>(chat).use { it.preview("thread") }
        ActivityScenario.launch(CreateGroupActivity::class.java).use { it.preview("groupcreate") }
        val info = Intent(app,GroupProfileActivity::class.java)
            .putExtra(GroupProfileActivity.EXTRA_GROUP_NAME,"Lake house")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<GroupProfileActivity>(info).use { it.preview("groupinfo") }
        ActivityScenario.launch(AppIconActivity::class.java).use { it.preview("icons") }
        ActivityScenario.launch(SettingsActivity::class.java).use { a ->
            a.preview("settings")
            a.onActivity { screen ->
                val search = (screen.window.decorView as ViewGroup).descendants
                    .filterIsInstance<android.widget.EditText>().first { it.hint == "Search settings" }
                search.setText("Appearance")
                assertTrue(screen.findViewById<View>(R.id.appearanceItem).isShown)
                assertFalse(screen.findViewById<View>(R.id.premiumFeaturesItem).isShown)
                search.setText("")
                assertEquals(View.GONE,screen.findViewById<View>(R.id.duressPinItem).visibility)
            }
        }
        ActivityScenario.launch(AboutActivity::class.java).use { it.preview("about") }
        ActivityScenario.launch(SecurityModeActivity::class.java).use { it.preview("security") }
        ActivityScenario.launch(PremiumActivity::class.java).use { it.preview("premium") }
        ActivityScenario.launch(DiscreetActivity::class.java).use { a ->
            a.preview("discreet")
            a.onActivity { screen ->
                (screen.label("Home Screen Setup").parent.parent as View).performClick()
            }
            a.preview("guide")
            a.onActivity { it.onBackPressedDispatcher.onBackPressed() }
            a.onActivity { it.label("Set up calculator PIN").performClick() }
            a.preview("pin")
            a.onActivity { screen -> repeat(6) { screen.label("0").performClick() } }
            a.preview("confirm")
        }
        ActivityScenario.launch(LibraryActivity::class.java).use { a ->
            a.preview("vault")
            a.onActivity { it.label("Separate Vault password").performClick() }
            a.preview("vaultcreate")
            a.onActivity {

                assertTrue(it.window.attributes.flags and android.view.WindowManager.LayoutParams.FLAG_SECURE != 0)
            }
        }
        ActivityScenario.launch(QrSettingsActivity::class.java).use { a ->
            a.preview("qr")
            a.onActivity {
                val prefs = it.getSharedPreferences("security_prefs",0)
                val old = prefs.getLong("pin_rotation_interval_ms",-1)
                it.label("Unlimited").performClick()
                assertEquals(0,prefs.getInt("pin_max_uses",-2))
                assertEquals(old,prefs.getLong("pin_rotation_interval_ms",-1))
            }
        }
        ActivityScenario.launch(AddGroupMembersActivity::class.java).use { it.preview("members") }
        ActivityScenario.launch(AppearanceActivity::class.java).use { it.preview("style") }
        val intent = Intent(app,CalculatorActivity::class.java).putExtra("preview",true)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<CalculatorActivity>(intent).use { a ->
            a.onActivity { calc ->
                listOf("6","×","7","=").forEach { calc.label(it).performClick() }
                assertTrue(calc.label("42").isShown)
            }
            a.preview("calc")
            a.onActivity { calc ->
                calc.label("AC").performClick()
                val zero = (calc.window.decorView as ViewGroup).descendants.filterIsInstance<TextView>()
                    .single { it.isClickable && it.text.toString() == "0" }
                repeat(3) { zero.performClick() }
                listOf("2","1","6").forEach { calc.label(it).performClick() }
                assertTrue(calc.label("000216").isShown)
            }
            a.preview("zeros")
            a.moveToState(Lifecycle.State.CREATED)
            a.moveToState(Lifecycle.State.RESUMED)
            a.onActivity { assertTrue(it.label("0").isShown) }
        }
        Discreet.enable(app,(100000 + SecureRandom().nextInt(900000)).toString(),AppGuard.generation)
        try {
            ActivityScenario.launch(DiscreetActivity::class.java).use { settings ->
                settings.preview("discreeton")
                LauncherIcon.select(app,true)
                ActivityScenario.launch(AppIconActivity::class.java).use { it.preview("iconon") }
            }
        } finally { Discreet.disable(app) }
    }

}
