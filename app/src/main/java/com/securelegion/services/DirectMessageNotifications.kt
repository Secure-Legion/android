package com.securelegion.services

import com.securelegion.privacy.Discreet
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.sqlite.db.SimpleSQLiteQuery
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.ChatActivity
import com.securelegion.LinkedMessengerActivity
import com.securelegion.LockActivity
import com.securelegion.R
import com.securelegion.crypto.KeyManager
import com.securelegion.utils.SessionManager

internal object DirectMessageNotifications {
    const val CHANNEL_ID = "message_auth_channel_v2"

    fun createChannel(manager: NotificationManager) {
        manager.createNotificationChannel(NotificationChannel(CHANNEL_ID, "Friend Requests & Messages",
            NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Friend requests and messages"
            setShowBadge(true)
            enableVibration(true)
            enableLights(true)
            setSound(Settings.System.DEFAULT_NOTIFICATION_URI, AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
        })
    }

    /** Read the committed row after pending edits, removals and read state have been applied. */
    fun showCommitted(context: Context, db: SupportSQLiteDatabase, primary: Boolean,
                      messageId: String, decrypt: (String) -> String, privateOnly: Boolean = false): ChatDeliveryTrace.Event {
        val sql = if (primary) """
            SELECT c.id, COALESCE(c.nickname,c.displayName), m.messageType, m.encryptedContent
            FROM messages m JOIN contacts c ON c.id=m.contactId
            WHERE m.messageId=? AND m.isSentByMe=0 AND m.isRead=0 AND m.status<>8
                AND c.isBlocked=0 AND c.friendshipStatus='CONFIRMED'
        """ else """
            SELECT c.account_ed, c.display_name, m.type, m.encrypted_content
            FROM linked_chat_messages m JOIN linked_chat_contacts c ON c.account_ed=m.account_ed
            WHERE m.message_id=? AND m.sent_by_me=0 AND m.read=0 AND m.status<>8 AND c.blocked=0
        """
        return db.query(SimpleSQLiteQuery(sql, arrayOf(messageId))).use { row ->
            if (!row.moveToFirst()) return ChatDeliveryTrace.Event.NO_UNREAD_MESSAGE
            val contactId = if (primary) row.getLong(0) else null
            val linkedAccount = if (primary) null else row.getString(0)
            val sender = row.getString(1)
            val type = row.getString(2)
            val encrypted = row.getString(3)
            post(context, messageId, contactId, linkedAccount, sender, privateOnly) {
                when (type) {
                    "IMAGE" -> "Sent a photo"
                    "VOICE" -> "New voice message"
                    "STICKER" -> "Sent a sticker"
                    else -> decrypt(encrypted)
                }
            }
        }
    }

    fun showPrimary(context: Context, messageId: String, contactId: Long, sender: String, text: String) {
        val outcome = post(context, messageId, contactId, null, sender) { text }
        ChatDeliveryTrace.record(context.cacheDir, outcome, messageId)
    }

    private fun post(context: Context, messageId: String, contactId: Long?, linkedAccount: String?,
                     sender: String, privateOnly: Boolean = false, preview: () -> String): ChatDeliveryTrace.Event {
        val manager = context.getSystemService(NotificationManager::class.java)
        val prefs = context.getSharedPreferences("notifications_prefs", Context.MODE_PRIVATE)
        if (!manager.areNotificationsEnabled() || !prefs.getBoolean("notifications_enabled", true) ||
            manager.getNotificationChannel(CHANNEL_ID)?.importance == NotificationManager.IMPORTANCE_NONE)
            return ChatDeliveryTrace.Event.NOTIFICATIONS_DISABLED
        if ((contactId != null && ChatActivity.visibleContactId == contactId) ||
            (linkedAccount != null && LinkedMessengerActivity.visibleAccount == linkedAccount))
            return ChatDeliveryTrace.Event.CHAT_OPEN
        if (contactId != null && context.getSharedPreferences("muted_contacts", Context.MODE_PRIVATE)
                .getBoolean("muted_$contactId", false)) return ChatDeliveryTrace.Event.MUTED

        if (privateOnly || hideContent(context))
            return generic(context, messageId)

        val thread = contactId?.toString() ?: "linked_$linkedAccount"
        val needsLock = contactId != null && SessionManager.isLocked(context) &&
            runCatching { KeyManager.getInstance(context).isDevicePasswordSet() }.getOrDefault(true)
        fun openChat(reply: Boolean): PendingIntent {
            val activity = when {
                linkedAccount != null -> LinkedMessengerActivity::class.java
                needsLock -> LockActivity::class.java
                else -> ChatActivity::class.java
            }
            val intent = Intent(context, activity).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                action = "com.securelegion.chat.$thread." + if (reply) "REPLY" else "OPEN"
                if (linkedAccount != null) putExtra(LinkedMessengerActivity.EXTRA_ACCOUNT, linkedAccount)
                if (contactId != null) {
                    putExtra(ChatActivity.EXTRA_CONTACT_ID, contactId)
                    putExtra(ChatActivity.EXTRA_CONTACT_NAME, sender)
                }
                if (needsLock) putExtra("TARGET_ACTIVITY", "ChatActivity")
                putExtra("FOCUS_INPUT", reply)
            }
            return PendingIntent.getActivity(context, 0, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }

        val text = if (prefs.getBoolean("message_content_enabled", false))
            runCatching { preview().take(100) }.getOrNull()?.takeIf { it.isNotBlank() } else null
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(sender)
            .setContentText(text ?: "New message")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openChat(false))
            .addAction(R.drawable.ic_send, "Reply", openChat(true))
            .setGroup("MESSAGES_$thread")
        if (!prefs.getBoolean("sound_enabled", true)) notification.setSilent(true)
        if (Discreet.handled(context)) return ChatDeliveryTrace.Event.NOTIFICATIONS_DISABLED
        if (hideContent(context)) return generic(context, messageId)
        manager.notify(messageId, 1, notification.build())
        return ChatDeliveryTrace.Event.NOTIFICATION_POSTED
    }

    private fun hideContent(context: Context) = SessionManager.isLocked(context) ||
        context.getSystemService(android.app.KeyguardManager::class.java).isDeviceLocked ||
        !context.getSystemService(android.os.PowerManager::class.java).isInteractive

    /** No participant, thread, preview or reply action. Splash enforces the
     * same entry policy as launching from the home screen. */
    private fun generic(context: Context, tag: String): ChatDeliveryTrace.Event {
        val manager = context.getSystemService(NotificationManager::class.java)
        val prefs = context.getSharedPreferences("notifications_prefs", Context.MODE_PRIVATE)
        if (!manager.areNotificationsEnabled() || !prefs.getBoolean("notifications_enabled", true) ||
            manager.getNotificationChannel(CHANNEL_ID)?.importance == NotificationManager.IMPORTANCE_NONE ||
            Discreet.handled(context)) return ChatDeliveryTrace.Event.NOTIFICATIONS_DISABLED
        if (manager.getNotificationChannel(CHANNEL_ID) == null) createChannel(manager)
        val open = PendingIntent.getActivity(context, 710,
            Intent(context, com.securelegion.SplashActivity::class.java).setAction(Intent.ACTION_MAIN)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield).setContentTitle("Secure").setContentText("New message")
            .setCategory(NotificationCompat.CATEGORY_MESSAGE).setAutoCancel(true).setOnlyAlertOnce(true)
            .setGroup("MESSAGES_PRIVATE")
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setContentIntent(open)
        if (!prefs.getBoolean("sound_enabled", true)) notification.setSilent(true)
        manager.notify(tag, 1, notification.build())
        return ChatDeliveryTrace.Event.NOTIFICATION_POSTED
    }

    fun drainGroups(context: Context, db: SupportSQLiteDatabase) {
        val alerts = db.query("""SELECT a.op,a.group_id,g.isMuted,g.unreadCount,g.isPendingInvite
            FROM receive_group_alerts a LEFT JOIN groups g ON g.groupId=a.group_id
            ORDER BY a.rowid LIMIT 32""").use { rows ->
            buildList {
                while (rows.moveToNext()) add(rows.getString(0) to
                    (rows.getInt(2) == 0 && rows.getInt(3) > 0 && rows.getInt(4) == 0 &&
                        TorService.activeGroupId != rows.getString(1)))
            }
        }
        for ((op, eligible) in alerts) {
            val posted = eligible && generic(context, ReceiveInbox.digest(op.toByteArray())) ==
                ChatDeliveryTrace.Event.NOTIFICATION_POSTED
            ReceiveStats.count(if (posted) ReceiveStats.Event.ALERT_POSTED else ReceiveStats.Event.ALERT_SUPPRESSED)
            db.execSQL("DELETE FROM receive_group_alerts WHERE op=?", arrayOf(op))
        }
    }
}
