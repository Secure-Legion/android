package com.securelegion

import android.app.Activity
import com.securelegion.privacy.*
import com.securelegion.vault.*
import android.content.Intent
import android.os.SystemClock
import android.util.Base64
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import android.widget.TextView
import androidx.core.view.descendants
import androidx.lifecycle.Lifecycle
import androidx.room.withTransaction
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.assertion.ViewAssertions.matches
import androidx.test.espresso.matcher.ViewMatchers.isEnabled
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.crypto.*
import com.securelegion.database.SecureLegionDatabase
import com.securelegion.database.dao.*
import com.securelegion.database.entities.*
import com.securelegion.models.ContactCard
import com.securelegion.models.FriendInviteQr
import com.securelegion.services.MessageService
import com.securelegion.utils.BrandedQrGenerator
import com.securelegion.utils.SessionManager
import com.securelegion.utils.SupportChatRepository
import com.securelegion.views.EncryptionBadge
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.hamcrest.CoreMatchers.not
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.web3j.crypto.MnemonicUtils
import java.security.SecureRandom

@RunWith(AndroidJUnit4::class)
class DesignDeviceTest {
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
        keys.storeContactPin("0012345678")
        SessionManager.setUnlocked(app)
        return keys
    }

    private fun <T: Activity> ActivityScenario<T>.preview(name: String) {
        instrumentation.waitForIdleSync()
        onActivity { assertTrue(name,it.window.decorView.isShown) }
    }

    @Test fun offlineGroupSyncLongPressShowsOnlyCounts() {
        val keys = freshAccount()
        val account = keys.getSigningPublicKey()
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val group = LocalDeviceIdentity.loadOrCreate(app).use { device ->
            com.securelegion.sync.DeviceRosterAuthority(com.securelegion.database.DeviceRosterStore(db))
                .ensurePrimaryRoster(keys, device, "Offline fixture")
            val id = com.securelegion.database.DelegatedGroupStateStore(db)
                .createGroup("Private name", account, device)
            val outbox = com.securelegion.database.DelegatedGroupMessageOutbox(db)
            val draft = outbox.enqueue(id, account, device.deviceId, "Private contents")
            outbox.convert(draft.id, account, device)
            id
        }
        val launch = Intent(app, GroupChatActivity::class.java)
            .putExtra(GroupChatActivity.EXTRA_GROUP_ID, group).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<GroupChatActivity>(launch).use { scenario ->
            scenario.onActivity { assertTrue(it.findViewById<View>(R.id.syncIcon).performLongClick()) }
            val deadline = SystemClock.elapsedRealtime() + 15_000
            var counts: String? = null
            while (counts == null && SystemClock.elapsedRealtime() < deadline) {
                scenario.onActivity {
                    counts = WindowInspector.getGlobalWindowViews().asSequence()
                        .mapNotNull { root -> root.findViewById<TextView>(android.R.id.message) }
                        .firstOrNull { message -> message.isShown }?.text?.toString()
                }
                if (counts == null) SystemClock.sleep(100)
            }
            val lines = checkNotNull(counts).lines()
            assertTrue("Stored sends and replies  1" in lines)
            assertTrue("Current history page  1" in lines)
            assertTrue("Waiting in view  0" in lines)
            assertTrue(lines.all { it.matches(Regex("[A-Za-z ]+  [0-9]+")) })
            onView(withText(android.R.string.ok)).perform(click())
        }
    }

    @Test fun offlineGroupHistoryAndScroll() = exerciseGroupHistory(refreshBurst = false)

    @Test fun offlineGroupRefreshDuringBurstAndResume() = exerciseGroupHistory(refreshBurst = true)

    private fun exerciseGroupHistory(refreshBurst: Boolean) {
        val reopen = !refreshBurst && InstrumentationRegistry.getArguments().getString("reopenFixture") == "true"
        val keys = if (reopen) {
            assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
            assumeTrue(app.packageName.endsWith(".pqtest") && android.os.Build.MODEL.contains("sdk_gphone"))
            KeyManager.getInstance(app).also {
                check(it.getUsername() == "LocalFixture" && !it.hasUserDefinedPassword())
                check(it.unlockSeed(checkNotNull(it.getSystemPassword())))
                SessionManager.setUnlocked(app)
            }
        } else freshAccount()
        val account = keys.getSigningPublicKey()
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        val groups = com.securelegion.database.DelegatedGroupStateStore(db)
        val outbox = com.securelegion.database.DelegatedGroupMessageOutbox(db)
        val expected = (1..120).map { "fixture-$it · Pending" }
        val group = if (reopen) {
            db.openHelper.readableDatabase.query("SELECT group_id FROM delegated_group_states").use {
                check(it.count == 1 && it.moveToFirst())
                it.getString(0)
            }
        } else LocalDeviceIdentity.loadOrCreate(app).use { device ->
            com.securelegion.sync.DeviceRosterAuthority(com.securelegion.database.DeviceRosterStore(db))
                .ensurePrimaryRoster(keys, device, "Offline fixture")
            val id = groups.createGroup("Offline", account, device)
            for (body in expected) {
                val draft = outbox.enqueue(id, account, device.deviceId, body)
                if (body == expected.first()) assertEquals(body, groups.display(id, account).drafts.single().text)
                outbox.convert(draft.id, account, device)
            }
            id
        }
        val recent = groups.display(group, account)
        assertEquals(100, recent.messages.size)
        assertTrue(recent.hasOlder)
        assertTrue(recent.drafts.isEmpty())
        val full = groups.display(group, account, limit = 200)
        assertFalse(full.hasOlder)
        assertEquals(120, full.messages.map { it.id }.distinct().size)
        assertEquals(expected.toSet(), full.messages.map { it.text }.toSet())
        val launch = Intent(app, GroupChatActivity::class.java)
            .putExtra(GroupChatActivity.EXTRA_GROUP_ID, group).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        ActivityScenario.launch<GroupChatActivity>(launch).use { scenario ->
            fun awaitRows(count: Int, signedIds: Set<String>? = null) {
                var unsigned = 0
                val deadline = SystemClock.elapsedRealtime() + 30000
                while (SystemClock.elapsedRealtime() < deadline) {
                    var ready = false
                    scenario.onActivity {
                        val list = it.findViewById<androidx.recyclerview.widget.RecyclerView>(R.id.messagesRecyclerView)
                        ready = list.adapter?.itemCount == count && list.childCount > 0 &&
                            !list.hasPendingAdapterUpdates() && !list.isLayoutRequested && !list.isAnimating
                        if (ready && signedIds != null) {
                            val rows = (list.adapter as com.securelegion.ui.adapters.GroupMessageAdapter).currentList
                            // A draft and its committed message have the same body and row count.
                            // Wait for the actual identities, then check delivery state independently.
                            unsigned = rows.count { row -> row.messageId !in signedIds }
                            ready = unsigned == 0
                        }
                    }
                    if (ready) return
                    SystemClock.sleep(100)
                }
                fail("Expected $count group rows, $unsigned still unmatched")
            }
            awaitRows(100)
            var anchorId = ""
            var anchorTop = 0
            scenario.onActivity {
                val list = it.findViewById<androidx.recyclerview.widget.RecyclerView>(R.id.messagesRecyclerView)
                list.scrollBy(0, -100000)
                val layout = list.layoutManager as androidx.recyclerview.widget.LinearLayoutManager
                val first = layout.findFirstVisibleItemPosition()
                val adapter = list.adapter as com.securelegion.ui.adapters.GroupMessageAdapter
                anchorId = adapter.currentList[first].messageId
                anchorTop = layout.getDecoratedTop(checkNotNull(layout.findViewByPosition(first)))
            }
            awaitRows(120)
            instrumentation.waitForIdleSync()
            scenario.onActivity {
                val list = it.findViewById<androidx.recyclerview.widget.RecyclerView>(R.id.messagesRecyclerView)
                val adapter = list.adapter as com.securelegion.ui.adapters.GroupMessageAdapter
                assertEquals(expected.toSet(), adapter.currentList.map { row -> row.text }.toSet())
                assertTrue(adapter.currentList.all { row -> row.isSentByMe && !row.awaitingReceipt })
                val layout = list.layoutManager as androidx.recyclerview.widget.LinearLayoutManager
                val position = adapter.currentList.indexOfFirst { row -> row.messageId == anchorId }
                val visible = layout.findViewByPosition(position)
                assertNotNull("Anchor at $position lost, first visible ${layout.findFirstVisibleItemPosition()}", visible)
                assertEquals("History scrolled on prepend", anchorTop, layout.getDecoratedTop(visible!!))
                list.scrollBy(0, -100000)
                assertEquals(0, layout.findFirstVisibleItemPosition())
            }
            if (refreshBurst) {
                fun burst() {
                    repeat(120) {
                        app.sendBroadcast(Intent("com.securelegion.NEW_GROUP_MESSAGE")
                            .setPackage(app.packageName).putExtra("GROUP_ID", group))
                    }
                }
                fun append(index: Int) {
                    LocalDeviceIdentity.loadExisting(app).use { device ->
                        val draft = outbox.enqueue(group, account, device.deviceId, "fixture-$index")
                        outbox.convert(draft.id, account, device)
                    }
                }
                burst()
                append(121)
                burst()
                awaitRows(121)
                scenario.moveToState(Lifecycle.State.CREATED)
                append(122)
                scenario.moveToState(Lifecycle.State.RESUMED)
                burst()
                val committed = groups.display(group, account, limit = 200)
                assertTrue(committed.drafts.isEmpty())
                assertFalse(committed.hasOlder)
                assertEquals(122, committed.messages.size)
                assertEquals(0, committed.messages.count { it.deliveryStatus != null })
                val signedIds = committed.messages.map { it.id }.toSet()
                assertEquals(122, signedIds.size)
                awaitRows(122, signedIds)
                scenario.onActivity {
                    val list = it.findViewById<androidx.recyclerview.widget.RecyclerView>(R.id.messagesRecyclerView)
                    val rows = (list.adapter as com.securelegion.ui.adapters.GroupMessageAdapter).currentList
                    assertEquals(122, rows.map { row -> row.messageId }.distinct().size)
                    assertTrue(rows.map { row -> row.text }.toSet() ==
                        (expected + listOf("fixture-121", "fixture-122")).toSet())
                    assertTrue(rows.associate { row -> row.messageId to row.text } ==
                        committed.messages.associate { msg -> msg.id to msg.text })
                    assertEquals(0, rows.count { row -> !row.isSentByMe })
                    assertEquals(0, rows.count { row -> row.awaitingReceipt || row.failed })
                }
            }
        }
    }

    @Test fun premiumOpensOnlySecureVault() {
        freshAccount()
        ActivityScenario.launch(PremiumActivity::class.java).use { screen ->
            screen.onActivity {
                val labels = (it.window.decorView as ViewGroup).descendants
                    .filterIsInstance<TextView>().map { view -> view.text.toString() }
                assertEquals(listOf("Secure Vault"),labels.filter { text -> text.contains("Vault") }.toList())
            }
            onView(withText("Secure Vault")).perform(click())
            onView(withText("Create Vault")).check(matches(not(isEnabled())))
        }
    }

    @Test fun copiesAndExpiry() = runBlocking {
        val keys = freshAccount()
        val db = SecureLegionDatabase.getInstance(app,keys.getDatabasePassphrase())
        val dir = java.io.File(app.noBackupFilesDir,java.util.UUID.randomUUID().toString())
        check(dir.mkdir())
        val library = EncryptedLibrary(dir,LibraryCrypto.random(32),LibraryCrypto.random(32))
        val source = LibrarySources(app,library)
        val encoded = Base64.encodeToString(LibraryCrypto.random(32),Base64.NO_WRAP)
        val id = db.contactDao().insertContact(Contact(displayName = "Fixture",solanaAddress = "local-fixture",
            publicKeyBase64 = encoded,x25519PublicKeyBase64 = encoded,kyberPublicKeyBase64 = encoded,
            friendRequestOnion = "fixture.onion",messagingOnion = "msg.onion",
            addedTimestamp = 1,friendshipStatus = Contact.FRIENDSHIP_CONFIRMED))
        try {
            val row = Message(contactId=id,messageId="example",encryptedContent="demo",isSentByMe=false,
                timestamp=19L,signatureBase64=encoded,nonceBase64=encoded,messageNonce=1L,
                messageType="IMAGE",attachmentData=encoded)
            val dao = db.messageDao()
            val saved = row.copy(id=dao.insertMessage(row))
            val choice = source.candidates(0).single()
            dao.updateMessage(saved.copy(selfDestructTtl=50.0))
            assertTrue(source.candidates(0).isEmpty())
            assertTrue(runCatching { source.copyChat(choice) }.isFailure)
            dao.updateMessage(saved.copy(selfDestructAt=Long.MAX_VALUE))
            assertTrue(runCatching { source.copyChat(choice) }.isFailure)
            dao.updateMessage(saved.copy(status=Message.STATUS_EXPIRED))
            assertTrue(runCatching { source.copyChat(choice) }.isFailure)
            dao.updateMessage(saved)
            assertTrue(source.copyChat(choice))
            assertFalse(source.copyChat(choice))
            dao.deleteMessageById(saved.id)
            assertTrue(runCatching { source.copyChat(choice) }.isFailure)
            val original = VaultItem("one","image",encoded,createdAtMs=42L)
            assertFalse(source.hasUncopiedOriginals(library.entries()))
            db.vaultItemDao().insert(original.copy(id="two",data=null))
            assertFalse(source.hasUncopiedOriginals(library.entries()))
            db.vaultItemDao().insert(original)
            assertTrue(source.hasUncopiedOriginals(library.entries()))
            val pin = (1000+SecureRandom().nextInt(8999)).toString()
            assertTrue(VaultManager.setPin(app,pin))
            assertTrue(runCatching { source.copyOriginal("") }.isFailure)
            assertTrue(source.hasUncopiedOriginals(library.entries()))
            assertTrue(source.copyOriginal(pin).startsWith("1 copied, 0 already present, 1 skipped"))
            assertFalse(source.hasUncopiedOriginals(library.entries()))
            assertTrue(source.copyOriginal(pin).startsWith("0 copied, 1 already present, 1 skipped"))
            assertEquals(2,db.vaultItemDao().count())
            assertEquals(2,library.entries().size)
        } finally { library.close(); dir.deleteRecursively() }
    }

    @Test fun vaultOwnerVerification() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("ownerPrompt") == "true")
        freshAccount()
        ActivityScenario.launch(LibraryActivity::class.java).use { a ->
            a.onActivity {
                assertFalse(it.label("Create Vault").isEnabled)
                it.label("I understand there’s no backup or recovery.").performClick()
                it.label("Create Vault").performClick()
            }
            val until = SystemClock.elapsedRealtime() + 55_000
            var open = false
            while (!open && SystemClock.elapsedRealtime() < until) {
                SystemClock.sleep(450)
                instrumentation.runOnMainSync {
                    open = WindowInspector.getGlobalWindowViews().filterIsInstance<ViewGroup>()
                        .flatMap { it.descendants.toList() }.filterIsInstance<TextView>()
                        .any { it.isShown && it.text.toString() == "Encrypted on this device" }
                }
            }
            assertTrue("Fresh authentication did not open Vault",open)
            a.onActivity { screen ->
                for (choice in listOf("Media","Audio","Files","All")) {
                    screen.label(choice).performClick()
                    assertTrue(screen.label(choice).isSelected)
                }
                (screen.window.decorView as ViewGroup).descendants
                    .single { it.contentDescription == "Vault protection" }.performClick()
                assertTrue(screen.label("Verify & save password").isShown)
                screen.label("Cancel").performClick()
                screen.label("Lock").performClick()
                assertTrue(screen.label("Unlock Vault").isShown)
            }
        }
    }

    @Test fun settingsSubpages() {
        freshAccount()
        val prefs = app.getSharedPreferences("app_settings", 0)
        val args = InstrumentationRegistry.getArguments()
        val palette = args.getString("palette") ?: "gray"
        prefs.edit().putString("secure_palette", palette).commit()
        instrumentation.runOnMainSync {
            com.securelegion.design.DisplayMode.select(prefs, args.getString("display") ?: "dark")
        }
        fun <T : Activity> screen(type: Class<T>, vararg controls: Int, check: (T) -> Unit = {}) {
            ActivityScenario.launch(type).use { scenario ->
                if (type == MessageEncryptionActivity::class.java) {
                    val end = SystemClock.elapsedRealtime() + 10000
                    var ready = false
                    while (!ready && SystemClock.elapsedRealtime() < end) {
                        scenario.onActivity { a ->
                            ready = (a.window.decorView as ViewGroup).descendants.filterIsInstance<TextView>()
                                .any { it.text.toString() == a.getString(R.string.pqe_direct) }
                        }
                        if (!ready) SystemClock.sleep(80)
                    }
                    assertTrue("Direct chat summary did not load", ready)
                }
                instrumentation.waitForIdleSync()
                scenario.onActivity { activity ->
                    val style = com.securelegion.design.Design(activity)
                    assertEquals(palette, style.palette)
                    assertEquals(args.getString("display") != "light", style.dark)
                    val back = activity.findViewById<View>(R.id.backButton)
                    assertTrue(type.simpleName, back.isShown && back.isClickable)
                    assertTrue(type.simpleName, back.height >= style.d(48))
                    for (id in controls) {
                        val view = activity.findViewById<View>(id)
                        assertTrue("${type.simpleName} / ${app.resources.getResourceEntryName(id)} ${view.width}x${view.height}",
                            view.isShown && view.width > 0 && view.height >= style.d(48))
                    }
                    check(activity)
                }
            }
        }
        screen(SettingsActivity::class.java, R.id.securityModeItem, R.id.torHealthItem, R.id.devicesItem,
            R.id.notificationsItem, R.id.appearanceItem, R.id.helpItem, R.id.aboutItem, R.id.wipeAccountButton) {
            val search = (it.window.decorView as ViewGroup).descendants.filterIsInstance<android.widget.EditText>().first()
            assertTrue(search.height >= com.securelegion.design.Design(it).d(48))
            search.setText("Network")
            assertTrue(it.findViewById<View>(R.id.torHealthItem).isShown)
            assertFalse(it.findViewById<View>(R.id.notificationsItem).isShown)
            search.text.clear()
            assertTrue(it.findViewById<View>(R.id.notificationsItem).isShown)
        }
        screen(SecurityModeActivity::class.java, R.id.autoWipeSwitch, R.id.autoLockItem,
            R.id.duressPinItem, R.id.messageEncryptionItem, R.id.qrSettingsItem) {
            assertFalse(it.findViewById<View>(R.id.devicePasswordItem).isShown)
            assertEquals("5 minutes", it.findViewById<TextView>(R.id.autoLockStatus).text)
        }
        screen(DevicePasswordActivity::class.java, R.id.newPasswordInput, R.id.confirmPasswordInput,
            R.id.changePasswordButton) {
            assertNull(it.findViewById<View>(R.id.currentPasswordInput))
            assertNull(it.findViewById<View>(R.id.removePasswordButton))
        }
        screen(DuressPinActivity::class.java, R.id.duressPinInput, R.id.confirmDuressPinInput,
            R.id.saveDuressPinButton, R.id.wipePhoneSwitch)
        screen(MessageEncryptionActivity::class.java, R.id.refreshEncryption, R.id.sessionReport)
        screen(TorHealthActivity::class.java, R.id.networkToggle, R.id.newCircuitButton, R.id.resetTorStateButton) {
            assertEquals(3, it.findViewById<ViewGroup>(R.id.circuitRouteContainer).childCount)
        }
        screen(DevicesActivity::class.java, R.id.linkDeviceButton, R.id.copyHistoryButton, R.id.receiveHistoryButton)
        screen(AppearanceActivity::class.java, R.id.chatPreview)
        screen(AppIconActivity::class.java)
        screen(HelpActivity::class.java, R.id.chatSupportItem, R.id.helpCenterItem, R.id.exportLogsItem)
        screen(HelpCenterActivity::class.java, R.id.startHelpChatButton)
        screen(PrivacyPolicyActivity::class.java)
        screen(TermsOfServiceActivity::class.java)
        screen(WipeAccountActivity::class.java, R.id.wipeConfirmInput, R.id.wipeAccountButton) {
            assertNull(it.findViewById<View>(R.id.wipePasswordInput))
        }
        screen(NotificationsActivity::class.java, R.id.toggleNotifications, R.id.toggleMessageContent, R.id.toggleSound) {
            val sound = it.findViewById<android.widget.CompoundButton>(R.id.toggleSound)
            val old = sound.isChecked
            sound.performClick()
            assertEquals(!old, app.getSharedPreferences("notifications_prefs", 0).getBoolean("sound_enabled", old))
            sound.performClick()
        }
        screen(AutoLockActivity::class.java, R.id.timer30Seconds, R.id.timer5Minutes, R.id.timerNever) {
            val timer = it.findViewById<android.widget.RadioGroup>(R.id.autoLockTimerGroup)
            assertEquals(R.id.timer5Minutes, timer.checkedRadioButtonId)
            it.findViewById<View>(R.id.timer15Minutes).performClick()
            assertEquals(AutoLockActivity.TIMEOUT_15_MINUTES, app.getSharedPreferences("security", 0)
                .getLong(AutoLockActivity.PREF_AUTO_LOCK_TIMEOUT, 0))
        }
    }

    @Test fun protectedWipeRequiresPassword() {
        val keys = freshAccount()
        check(keys.rewrapSeed(checkNotNull(keys.getSystemPassword()), java.util.UUID.randomUUID().toString(), true))
        ActivityScenario.launch(WipeAccountActivity::class.java).use { screen ->
            screen.onActivity {
                assertTrue(it.findViewById<View>(R.id.wipePasswordInput).isShown)
                assertTrue(it.findViewById<View>(R.id.wipeConfirmInput).isShown)
            }
        }
    }

    @Test fun passwordRemoval() {
        val keys = freshAccount()
        app.getSharedPreferences("security_prefs",0).edit().putBoolean("auto_wipe_enabled",false).commit()
        val password = java.util.UUID.randomUUID().toString()
        check(keys.rewrapSeed(checkNotNull(keys.getSystemPassword()),password,true))
        check(keys.hasUserDefinedPassword())
        fun controls() = WindowInspector.getGlobalWindowViews().filterIsInstance<ViewGroup>()
            .flatMap { it.descendants.toList() }.filterIsInstance<TextView>().filter { it.isShown }
        ActivityScenario.launch(SecurityModeActivity::class.java).use { a ->
            // Keep the parent activity alive, as closing the whole task locks a protected account.
            a.onActivity { it.findViewById<View>(R.id.devicePasswordItem).performClick() }
            onView(androidx.test.espresso.matcher.ViewMatchers.withId(R.id.currentPasswordInput))
                .check(matches(androidx.test.espresso.matcher.ViewMatchers.isDisplayed()))
            onView(androidx.test.espresso.matcher.ViewMatchers.withId(R.id.removePasswordButton))
                .check(matches(isEnabled()))
            androidx.test.espresso.Espresso.pressBack()
            instrumentation.waitForIdleSync()
            fun button(text: String) = controls().first { it.text.toString() == text }
            fun toggle() { controls().first { it.contentDescription == "Password Lock" }.performClick() }
            a.onActivity { toggle() }
            SystemClock.sleep(400)
            a.onActivity { button("Cancel").performClick() }
            SystemClock.sleep(400)
            assertTrue(keys.hasUserDefinedPassword())
            a.onActivity { toggle() }
            SystemClock.sleep(400)
            fun submit(input: String) {
                a.onActivity {
                    controls().filterIsInstance<android.widget.EditText>().first { it.hint == "Current password" }.setText(input)
                    button("Turn off Password Lock").performClick()
                }
            }
            submit("incorrect")
            SystemClock.sleep(1200)
            assertTrue(keys.hasUserDefinedPassword())
            submit(password)
            val deadline = SystemClock.elapsedRealtime()+8000
            while (keys.hasUserDefinedPassword() && SystemClock.elapsedRealtime()<deadline) SystemClock.sleep(160)
            assertFalse(keys.hasUserDefinedPassword())
            assertTrue(keys.unlockSeed(checkNotNull(keys.getSystemPassword())))
        }
    }

    private fun Activity.label(text: String) = (window.decorView as ViewGroup).descendants
        .filterIsInstance<TextView>().first { it.text.toString() == text }

    @Test fun friendInviteDoesNotRevealManualEntry() {
        val keys = freshAccount()
        val address = checkNotNull(keys.getFriendRequestOnion())
        val token = "0123456789abcdef".repeat(2)
        val card = """{"friend_request_onion":"$address","contact_pin":"001-234-5678","invite_token":"$token"}"""
        assertEquals("0012345678", FriendInviteQr.parse(card).pin)
        val payload = requireNotNull(FriendInviteQr.encode("Sam", address, keys.getContactPin(), token, 0))
        val bitmap = requireNotNull(BrandedQrGenerator.friendInvite(app, payload))
        val image = java.io.File(app.cacheDir, "test-friend-qr.png")
        image.outputStream().use { assertTrue(bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it)) }
        bitmap.recycle()
        ActivityScenario.launch(AddFriendActivity::class.java).use { scenario ->
            scenario.onActivity { screen ->
                fun assertOptions() {
                    assertTrue(screen.label("Scan QR code").isShown)
                    assertTrue(screen.label("Choose from Photos").isShown)
                    assertFalse((screen.window.decorView as ViewGroup).descendants.any { it is android.widget.EditText })
                }
                assertOptions()
                screen.handleScannedQrData("sl1:Sam@$address@tok$token")
                assertOptions()
                assertTrue(screen.label("This invite is incomplete. Ask your friend to share a new QR code.").isShown)
                screen.handleScannedQrData("sl1:Sam@$address@0012345678@exp1@tok$token")
                assertOptions()
                assertTrue(screen.label("This invite has expired. Ask your friend for a new QR code.").isShown)
                val scanned = checkNotNull(screen.readGalleryQr(android.net.Uri.fromFile(image)))
                assertEquals(payload, scanned)
                screen.handleScannedQrData(scanned)
                assertOptions()
                assertTrue(screen.label("This is your own QR code. Scan a friend’s code instead.").isShown)
                screen.handleScannedQrData("not-an-invite")
                assertOptions()
                assertTrue(app.getSharedPreferences("friend_requests",0)
                    .getStringSet("pending_requests_v2",emptySet()).isNullOrEmpty())
            }
        }
    }

    @Test fun completeInviteQueuesOnceWithoutTyping() {
        val keys = freshAccount()
        // Deliberately synthetic address with no corresponding Tor service.
        val destination = "a".repeat(56) + ".onion"
        val token = "0123456789abcdef".repeat(2)
        val qr = "sl1:Sam@$destination@012-345-6789@tok$token"
        val db = SecureLegionDatabase.getInstance(app, keys.getDatabasePassphrase())
        ActivityScenario.launch(AddFriendActivity::class.java).use { scenario ->
            scenario.onActivity { screen ->
                screen.handleScannedQrData(qr)
                screen.handleScannedQrData(qr)
            }
            val prefs = app.getSharedPreferences("friend_requests", 0)
            val deadline = SystemClock.elapsedRealtime() + 10000
            while (prefs.getStringSet("pending_requests_v2", emptySet()).isNullOrEmpty() &&
                SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(100)
            assertEquals(1, prefs.getStringSet("pending_requests_v2", emptySet())?.size)
            val row = runBlocking { db.pendingFriendRequestDao().getAllUnfinished().single() }
            assertEquals(destination, row.recipientOnion)
            assertEquals("0123456789", row.recipientPin)
            val envelope = com.securelegion.services.FriendRequestEnvelope.parse(checkNotNull(row.phase1PayloadJson))
            assertEquals(token, envelope?.inviteToken)
        }
    }

    @Test fun profileAndContactsOpenFriendCamera() {
        val keys = freshAccount()
        keys.generateAndStoreInviteToken()
        fun verifyCamera() {
            onView(androidx.test.espresso.matcher.ViewMatchers.withId(R.id.previewView))
                .check(matches(androidx.test.espresso.matcher.ViewMatchers.isDisplayed()))
            onView(withText("Contact PIN")).check(androidx.test.espresso.assertion.ViewAssertions.doesNotExist())
            androidx.test.espresso.Espresso.pressBack()
        }
        ActivityScenario.launch(WalletIdentityActivity::class.java).use { profile ->
            profile.onActivity { it.findViewById<View>(R.id.scanProfileQr).performClick() }
            verifyCamera()
        }
        ActivityScenario.launch(MainActivity::class.java).use { main ->
            main.onActivity {
                it.findViewById<View>(R.id.navContacts).performClick()
                it.findViewById<View>(R.id.newMessageBtn).performClick()
            }
            onView(withText("Choose from Photos")).check(matches(androidx.test.espresso.matcher.ViewMatchers.isDisplayed()))
            onView(withText("Scan QR code")).perform(click())
            verifyCamera()
        }
    }

    @Test fun welcomeAndImport() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("disposableEmulator") == "true")
        assumeTrue(android.os.Build.MODEL.contains("sdk_gphone") && app.packageName.endsWith(".pqtest"))
        ActivityScenario.launch(WelcomeActivity::class.java).use { a ->
            a.onActivity { screen ->
                assertTrue(screen.label("Private by design.").isShown)
                assertTrue(screen.label("Create account").isClickable)
                assertTrue(screen.label("Import account").isClickable)
                val samples = (screen.window.decorView as ViewGroup).descendants
                    .filterIsInstance<com.securelegion.design.SampleLine>().toList()
                assertEquals(7,samples.size)
                assertEquals("No Trace.",samples.last().text.toString())
            }
            // Check the whole sequence so a separate typing indicator can't flash between lines.
            val deadline = SystemClock.elapsedRealtime() + 15_000
            var finished = false
            while (!finished && SystemClock.elapsedRealtime() < deadline) {
                a.onActivity { screen ->
                    val messages = screen.findViewById<ViewGroup>(R.id.welcomeSamples)
                        .descendants.filterIsInstance<TextView>().toList()
                    assertEquals(7,messages.size)
                    assertTrue(messages.all { it is com.securelegion.design.SampleLine })
                    finished = messages.all { it.isShown && (it as com.securelegion.design.SampleLine).frame == 16 }
                }
                if (!finished) SystemClock.sleep(50)
            }
            assertTrue("All welcome messages should finish revealing",finished)
        }
        ActivityScenario.launch(RestoreAccountActivity::class.java).use { a ->
            a.onActivity { screen ->
                val fields = screen.findViewById<ViewGroup>(R.id.wordRows).descendants
                    .filterIsInstance<android.widget.EditText>().toList()
                assertEquals(12,fields.size)
                assertTrue(fields.none { it.isSaveEnabled })
                val values = (1..12).map { "test$it" }
                fields.first().setText(values.joinToString("  \n"))
                assertEquals(values,fields.map { it.text.toString() })
            }
        }
    }

    @Test fun localScreens() {
        val keys = freshAccount()
        val db = SecureLegionDatabase.getInstance(app,keys.getDatabasePassphrase())
        runBlocking {
            for (i in 0..11) {
                val ed = (RustBridge.generateKeypair()[0] as ByteArray)
                val b64 = Base64.encodeToString(ed,Base64.NO_WRAP)
                db.contactDao().insertContact(Contact(displayName = ('A'+i) + "lex " + i,solanaAddress = "local-$i",
                    publicKeyBase64 = b64,x25519PublicKeyBase64 = b64,kyberPublicKeyBase64 = b64,
                    friendRequestOnion = "fixture$i.onion",messagingOnion = "msg$i.onion",
                    addedTimestamp = 1,friendshipStatus = Contact.FRIENDSHIP_CONFIRMED,isPinned = i < 3))
            }
        }
        ActivityScenario.launch(MainActivity::class.java).use { a ->
            a.preview("home")
            a.onActivity {
                assertTrue(it.findViewById<View>(R.id.homeSettings).isShown)
                it.findViewById<View>(R.id.tabGroups).performClick()
            }
            a.preview("groups")
            a.onActivity {
                it.findViewById<View>(R.id.homeSearch).performClick()
                it.findViewById<View>(R.id.navMessages).performClick()
                assertFalse(it.findViewById<View>(R.id.searchBar).isShown)
                it.findViewById<View>(R.id.navContacts).performClick()
            }
            a.preview("contacts")
            SystemClock.sleep(950)
            a.onActivity {
                val panel = it.findViewById<View>(R.id.peoplePanel)
                val insets = androidx.core.view.ViewCompat.getRootWindowInsets(panel)
                assertFalse("Search keyboard remained after leaving search",
                    insets?.isVisible(androidx.core.view.WindowInsetsCompat.Type.ime()) == true)
                assertTrue(it.findViewById<View>(R.id.requestsBell).isShown)
                it.findViewById<View>(R.id.requestsBell).performClick()
            }
            a.preview("requests")
        }
        ActivityScenario.launch(SecurityModeActivity::class.java).use { it.preview("security") }
        ActivityScenario.launch(PremiumActivity::class.java).use { it.preview("premium") }
        ActivityScenario.launch(DiscreetActivity::class.java).use { it.preview("discreet") }
        ActivityScenario.launch(LibraryActivity::class.java).use { a ->
            a.preview("vault")
            a.onActivity {
                assertTrue(it.label("Create Vault").isShown)
                assertFalse(it.label("Create Vault").isEnabled)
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
                val zero = (calc.window.decorView as ViewGroup).descendants.filterIsInstance<TextView>()
                    .single { it.isClickable && it.text.toString() == "0" }
                repeat(3) { assertTrue(zero.performClick()) }
                assertTrue(calc.label("000").isShown)
                listOf("2","1","6").forEach { calc.label(it).performClick() }
                assertTrue(calc.label("000216").isShown)
                calc.label("AC").performClick()
                listOf("6","×","7","=").forEach { calc.label(it).performClick() }
                assertTrue(calc.label("42").isShown)
                val seven = calc.label("7")
                assertTrue("Number key must be square", kotlin.math.abs(seven.width-seven.height) <= 1)
            }
            a.preview("calc")
            a.moveToState(Lifecycle.State.CREATED)
            a.moveToState(Lifecycle.State.RESUMED)
            a.onActivity {
                assertTrue(it.label("0").isShown)
                val close = (it.window.decorView as ViewGroup).descendants.single { v -> v.contentDescription == "Close preview" }
                assertTrue(close.isShown && close.performClick())
                assertTrue(it.isFinishing)
            }
        }
    }

    @Test fun launcherChoice() {
        freshAccount()
        val pm = app.packageManager
        fun verify(calculator: Boolean) {
            val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(app.packageName)
            val entry = pm.queryIntentActivities(intent,0).single()
            val alias = if (calculator) "com.securelegion.CalculatorLauncher" else "com.securelegion.SecureLauncher"
            assertEquals(alias,entry.activityInfo.name)
            assertEquals("com.securelegion.SplashActivity",entry.activityInfo.targetActivity)
            assertEquals(alias,pm.getLaunchIntentForPackage(app.packageName)?.component?.className)
            assertEquals(if (calculator) "Calculator" else app.applicationInfo.loadLabel(pm).toString(),entry.loadLabel(pm).toString())
            assertEquals(if (calculator) R.mipmap.secure_calculator_launcher else R.mipmap.ic_launcher_secure,entry.iconResource)
            assertEquals(calculator,LauncherIcon.selected(app))
        }
        verify(false)
        assertTrue(runCatching { LauncherIcon.select(app,true) }.isFailure)
        try {
            Discreet.enable(app,(100000 + SecureRandom().nextInt(900000)).toString(),AppGuard.generation)
            LauncherIcon.select(app,true)
            verify(true)
            LauncherIcon.select(app,false)
            verify(false)
            LauncherIcon.select(app,true)
        } finally { Discreet.disable(app) }
        verify(false)
    }

    @Test fun verifierAndBackground() {
        freshAccount()
        val epoch = AppGuard.generation
        val value = "00" + (1000 + SecureRandom().nextInt(8999)).toString()
        assertTrue(runCatching { Discreet.enable(app,value,epoch-1) }.isFailure)
        assertFalse(Discreet.active(app))
        try {
            Discreet.enable(app,value,epoch)
            assertTrue(Discreet.active(app))
            assertFalse(Discreet.generic(app))
            assertTrue(Discreet.handled(app))
            assertTrue(Discreet.attempt(app,value))
            repeat(5) { assertFalse(Discreet.attempt(app,"100000")) }
            assertFalse(Discreet.attempt(app,value))
            ActivityScenario.launch(PremiumActivity::class.java).use {
                it.moveToState(Lifecycle.State.CREATED)
                assertTrue(SessionManager.needsSignIn)
                assertTrue(AppGuard.generation > epoch)
            }
        } finally { Discreet.disable(app) }
    }
}
