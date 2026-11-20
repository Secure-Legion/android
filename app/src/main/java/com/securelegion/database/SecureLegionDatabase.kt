package com.securelegion.database

import android.content.Context
import android.util.Log
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.securelegion.database.dao.CallHistoryDao
import com.securelegion.database.dao.CallQualityLogDao
import com.securelegion.database.dao.ContactDao
import com.securelegion.database.dao.ContactKeyChainDao
import com.securelegion.database.dao.GroupDao
import com.securelegion.database.dao.GroupPeerDao
import com.securelegion.database.dao.CrdtOpLogDao
import com.securelegion.database.dao.MessageDao
import com.securelegion.database.dao.MessageReactionDao
import com.securelegion.database.dao.PendingFriendRequestDao
import com.securelegion.database.dao.PendingGroupApplyAckDao
import com.securelegion.database.dao.PendingGroupDeliveryDao
import com.securelegion.database.dao.PendingPingDao
import com.securelegion.database.dao.PingInboxDao
import com.securelegion.database.dao.ReceivedIdDao
import com.securelegion.database.dao.SkippedMessageKeyDao
import com.securelegion.database.dao.UsedSignatureDao
import com.securelegion.database.dao.WalletDao
import com.securelegion.database.entities.CallHistory
import com.securelegion.database.entities.CallQualityLog
import com.securelegion.database.entities.Contact
import com.securelegion.database.entities.ContactKeyChain
import com.securelegion.database.entities.Group
import com.securelegion.database.entities.GroupPeer
import com.securelegion.database.entities.CrdtOpLog
import com.securelegion.database.entities.Message
import com.securelegion.database.entities.MessageReaction
import com.securelegion.database.entities.PendingFriendRequest
import com.securelegion.database.entities.PendingGroupApplyAck
import com.securelegion.database.entities.PendingGroupDelivery
import com.securelegion.database.entities.PendingPing
import com.securelegion.database.entities.PingInbox
import com.securelegion.database.entities.ReceivedId
import com.securelegion.database.entities.SkippedMessageKey
import com.securelegion.database.entities.UsedSignature
import com.securelegion.database.entities.Wallet
import com.securelegion.database.entities.DeviceRoster
import com.securelegion.database.entities.AuthorizedDevice
import com.securelegion.database.PendingPingStore
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

/**
 * Encrypted SQLite database using SQLCipher + Room
 *
 * Security features:
 * - AES-256 full database encryption
 * - Encryption key derived from BIP39 seed via KeyManager
 * - No plaintext data ever touches disk
 * - Secure deletion enabled
 * - WAL mode disabled for maximum security
 *
 * Database file location: /data/data/com.securelegion/databases/secure_legion.db
 */
@Database(
    entities = [Contact::class, Message::class, MessageReaction::class, Wallet::class, ReceivedId::class, UsedSignature::class, Group::class, CrdtOpLog::class, CallHistory::class, CallQualityLog::class, PingInbox::class, ContactKeyChain::class, SkippedMessageKey::class, PendingFriendRequest::class, PendingPing::class, GroupPeer::class, PendingGroupDelivery::class, PendingGroupApplyAck::class, com.securelegion.database.entities.PendingProfilePhoto::class, com.securelegion.database.entities.VaultItem::class, DeviceRoster::class, AuthorizedDevice::class],
    version = 70,
    exportSchema = false
)
abstract class SecureLegionDatabase : RoomDatabase() {

    abstract fun contactDao(): ContactDao
    abstract fun messageDao(): MessageDao
    abstract fun messageReactionDao(): MessageReactionDao
    abstract fun walletDao(): WalletDao
    abstract fun receivedIdDao(): ReceivedIdDao
    abstract fun usedSignatureDao(): UsedSignatureDao
    abstract fun groupDao(): GroupDao
    abstract fun crdtOpLogDao(): CrdtOpLogDao
    abstract fun callHistoryDao(): CallHistoryDao
    abstract fun callQualityLogDao(): CallQualityLogDao
    abstract fun pingInboxDao(): PingInboxDao
    abstract fun contactKeyChainDao(): ContactKeyChainDao
    abstract fun skippedMessageKeyDao(): SkippedMessageKeyDao
    abstract fun pendingFriendRequestDao(): PendingFriendRequestDao
    abstract fun pendingPingDao(): PendingPingDao
    abstract fun groupPeerDao(): GroupPeerDao
    abstract fun pendingGroupDeliveryDao(): PendingGroupDeliveryDao
    abstract fun pendingGroupApplyAckDao(): PendingGroupApplyAckDao
    abstract fun pendingProfilePhotoDao(): com.securelegion.database.dao.PendingProfilePhotoDao
    abstract fun vaultItemDao(): com.securelegion.database.dao.VaultItemDao

    companion object {
        private const val TAG = "SecureLegionDatabase"
        private const val DATABASE_NAME = "secure_legion.db"

        @Volatile
        private var INSTANCE: SecureLegionDatabase? = null

        /**
         * Migration from version 1 to 2: Add isDistressContact field
         */
        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 1 to 2")
                // Add isDistressContact column with default value false
                db.execSQL("ALTER TABLE contacts ADD COLUMN isDistressContact INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added isDistressContact column")
            }
        }

        /**
         * Migration from version 2 to 3: Add self-destruct and read receipt fields
         */
        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 2 to 3")
                // Add selfDestructAt column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN selfDestructAt INTEGER")
                // Add requiresReadReceipt column with default value true
                db.execSQL("ALTER TABLE messages ADD COLUMN requiresReadReceipt INTEGER NOT NULL DEFAULT 1")
                Log.i(TAG, "Migration completed: Added selfDestructAt and requiresReadReceipt columns")
            }
        }

        /**
         * Migration from version 3 to 4: Add X25519 public key for ECDH encryption
         */
        private val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 3 to 4")
                // Add x25519PublicKeyBase64 column with empty default
                // Note: Existing contacts will need to be updated with their X25519 keys
                db.execSQL("ALTER TABLE contacts ADD COLUMN x25519PublicKeyBase64 TEXT NOT NULL DEFAULT ''")
                Log.i(TAG, "Migration completed: Added x25519PublicKeyBase64 column")
            }
        }

        /**
         * Migration from version 4 to 5: Add wallets table for multi-wallet support
         */
        private val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 4 to 5")
                // Create wallets table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS wallets (
                        walletId TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        solanaAddress TEXT NOT NULL,
                        isMainWallet INTEGER NOT NULL,
                        createdAt INTEGER NOT NULL,
                        lastUsedAt INTEGER NOT NULL
                    )
                """.trimIndent())
                Log.i(TAG, "Migration completed: Added wallets table")
            }
        }

        /**
         * Migration from version 5 to 6: Add persistent messaging fields for Ping-Pong protocol
         */
        private val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 5 to 6")
                // Add pingId column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN pingId TEXT")
                // Add encryptedPayload column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN encryptedPayload TEXT")
                // Add retryCount column with default value 0
                db.execSQL("ALTER TABLE messages ADD COLUMN retryCount INTEGER NOT NULL DEFAULT 0")
                // Add lastRetryTimestamp column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN lastRetryTimestamp INTEGER")
                Log.i(TAG, "Migration completed: Added pingId, encryptedPayload, retryCount, lastRetryTimestamp columns")
            }
        }

        /**
         * Migration from version 6 to 7: Add voice message support
         */
        private val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 6 to 7")
                // Add messageType column with default value 'TEXT'
                db.execSQL("ALTER TABLE messages ADD COLUMN messageType TEXT NOT NULL DEFAULT 'TEXT'")
                // Add voiceDuration column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN voiceDuration INTEGER")
                // Add voiceFilePath column (nullable)
                db.execSQL("ALTER TABLE messages ADD COLUMN voiceFilePath TEXT")
                Log.i(TAG, "Migration completed: Added messageType, voiceDuration, voiceFilePath columns for voice messages")
            }
        }

        /**
         * Migration from version 7 to 8: Add isBlocked field to contacts
         */
        private val MIGRATION_7_8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 7 to 8")
                // Add isBlocked column with default value false
                db.execSQL("ALTER TABLE contacts ADD COLUMN isBlocked INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added isBlocked column")
            }
        }

        /**
         * Migration from version 8 to 9: Add pingDelivered field for ACK tracking
         */
        private val MIGRATION_8_9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 8 to 9")
                // Add pingDelivered column with default value false
                db.execSQL("ALTER TABLE messages ADD COLUMN pingDelivered INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added pingDelivered column for ACK tracking")
            }
        }

        /**
         * Migration from version 9 to 10: Add messageDelivered field for ACK tracking
         */
        private val MIGRATION_9_10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 9 to 10")
                // Add messageDelivered column with default value false
                db.execSQL("ALTER TABLE messages ADD COLUMN messageDelivered INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added messageDelivered column for ACK tracking")
            }
        }

        /**
         * Migration from version 10 to 11: Add received_ids table for deduplication
         */
        private val MIGRATION_10_11 = object : Migration(10, 11) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 10 to 11")
                // Create received_ids table for tracking all received ping/pong/message IDs
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS received_ids (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        receivedId TEXT NOT NULL,
                        idType TEXT NOT NULL,
                        receivedTimestamp INTEGER NOT NULL,
                        processed INTEGER NOT NULL DEFAULT 0
                    )
                """.trimIndent())
                // Create unique index to prevent duplicate IDs
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_received_ids_receivedId ON received_ids(receivedId)")
                Log.i(TAG, "Migration completed: Added received_ids table for deduplication")
            }
        }

        /**
         * Migration from version 11 to 12: Add friendshipStatus field
         */
        private val MIGRATION_11_12 = object : Migration(11, 12) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 11 to 12")
                // Add friendshipStatus column with default value PENDING_SENT
                db.execSQL("ALTER TABLE contacts ADD COLUMN friendshipStatus TEXT NOT NULL DEFAULT 'PENDING_SENT'")
                Log.i(TAG, "Migration completed: Added friendshipStatus column")
            }
        }

        /**
         * Migration from version 12 to 13: Add pingWireBytes field to prevent ghost pings
         */
        private val MIGRATION_12_13 = object : Migration(12, 13) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 12 to 13")
                // Add pingWireBytes column (nullable) to store encrypted Ping token for retry
                db.execSQL("ALTER TABLE messages ADD COLUMN pingWireBytes TEXT")
                Log.i(TAG, "Migration completed: Added pingWireBytes column to prevent ghost pings on retry")
            }
        }

        /**
         * Migration from version 13 to 14: Add tapDelivered and pongDelivered for complete ACK tracking
         */
        private val MIGRATION_13_14 = object : Migration(13, 14) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 13 to 14")
                // Add tapDelivered column with default value false
                db.execSQL("ALTER TABLE messages ADD COLUMN tapDelivered INTEGER NOT NULL DEFAULT 0")
                // Add pongDelivered column with default value false
                db.execSQL("ALTER TABLE messages ADD COLUMN pongDelivered INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added tapDelivered and pongDelivered columns for complete ACK tracking")
            }
        }

        /**
         * Migration from version 14 to 15: Add Zcash address support
         */
        private val MIGRATION_14_15 = object : Migration(14, 15) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 14 to 15")
                // Add zcashAddress column (nullable for backward compatibility)
                db.execSQL("ALTER TABLE wallets ADD COLUMN zcashAddress TEXT")
                Log.i(TAG, "Migration completed: Added zcashAddress column for multi-chain wallet support")
            }
        }

        /**
         * Migration from version 15 to 16: Add NLx402 payment fields
         */
        private val MIGRATION_15_16 = object : Migration(15, 16) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 15 to 16")
                // Add NLx402 payment fields to messages table
                db.execSQL("ALTER TABLE messages ADD COLUMN paymentQuoteJson TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN paymentStatus TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN txSignature TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN paymentToken TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN paymentAmount INTEGER")
                Log.i(TAG, "Migration completed: Added NLx402 payment fields")
            }
        }

        /**
         * Migration from version 16 to 17: Add used_signatures table for replay protection
         */
        private val MIGRATION_16_17 = object : Migration(16, 17) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 16 to 17")
                // Create used_signatures table for NLx402 replay protection
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS used_signatures (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        signature TEXT NOT NULL,
                        quoteId TEXT NOT NULL,
                        token TEXT NOT NULL,
                        amount INTEGER NOT NULL,
                        usedAt INTEGER NOT NULL
                    )
                """.trimIndent())
                // Create unique index on signature
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_used_signatures_signature ON used_signatures(signature)")
                Log.i(TAG, "Migration completed: Added used_signatures table for replay protection")
            }
        }

        /**
         * Migration from version 17 to 18: Add two .onion system fields for v2.0 contact system
         */
        private val MIGRATION_17_18 = object : Migration(17, 18) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 17 to 18")

                // Add new fields for two .onion system
                db.execSQL("ALTER TABLE contacts ADD COLUMN friendRequestOnion TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE contacts ADD COLUMN messagingOnion TEXT")
                db.execSQL("ALTER TABLE contacts ADD COLUMN ipfsCid TEXT")
                db.execSQL("ALTER TABLE contacts ADD COLUMN contactPin TEXT")

                // Migrate existing data: torOnionAddress → messagingOnion
                db.execSQL("UPDATE contacts SET messagingOnion = torOnionAddress WHERE torOnionAddress IS NOT NULL")

                // Create new indices
                db.execSQL("CREATE INDEX IF NOT EXISTS index_contacts_friendRequestOnion ON contacts(friendRequestOnion)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_contacts_messagingOnion ON contacts(messagingOnion)")

                Log.i(TAG, "Migration completed: Added two .onion system (friendRequestOnion, messagingOnion, ipfsCid, contactPin)")
            }
        }

        /**
         * Migration from version 18 to 19: No-op (version was bumped without schema change)
         * Fills gap that would otherwise crash upgrades from v18.
         */
        private val MIGRATION_18_19 = object : Migration(18, 19) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 18 to 19 (no-op gap fill)")
            }
        }

        /**
         * Migration from version 19 to 20: Add voiceOnion field for voice calling
         */
        private val MIGRATION_19_20 = object : Migration(19, 20) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 19 to 20")
                db.execSQL("ALTER TABLE contacts ADD COLUMN voiceOnion TEXT")
                Log.i(TAG, "Migration completed: Added voiceOnion column for voice calling")
            }
        }

        /**
         * Migration from version 20 to 21: Add group messaging tables (legacy — kept for migration chain)
         */
        private val MIGRATION_20_21 = object : Migration(20, 21) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 20 to 21")

                // Create groups table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS groups (
                        groupId TEXT PRIMARY KEY NOT NULL,
                        name TEXT NOT NULL,
                        encryptedGroupKeyBase64 TEXT NOT NULL,
                        groupPin TEXT NOT NULL,
                        groupIcon TEXT,
                        createdAt INTEGER NOT NULL,
                        lastActivityTimestamp INTEGER NOT NULL,
                        isAdmin INTEGER NOT NULL DEFAULT 1,
                        isMuted INTEGER NOT NULL DEFAULT 0,
                        description TEXT
                    )
                """.trimIndent())
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_groups_groupId ON groups(groupId)")

                // Create group_members table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS group_members (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        groupId TEXT NOT NULL,
                        contactId INTEGER NOT NULL,
                        isAdmin INTEGER NOT NULL DEFAULT 0,
                        addedAt INTEGER NOT NULL,
                        addedBy INTEGER,
                        FOREIGN KEY(groupId) REFERENCES groups(groupId) ON DELETE CASCADE,
                        FOREIGN KEY(contactId) REFERENCES contacts(id) ON DELETE CASCADE
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_members_groupId ON group_members(groupId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_members_contactId ON group_members(contactId)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_group_members_groupId_contactId ON group_members(groupId, contactId)")

                // Create group_messages table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS group_messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        groupId TEXT NOT NULL,
                        senderContactId INTEGER,
                        senderName TEXT NOT NULL,
                        messageId TEXT NOT NULL,
                        encryptedContent TEXT NOT NULL,
                        isSentByMe INTEGER NOT NULL,
                        timestamp INTEGER NOT NULL,
                        status INTEGER NOT NULL DEFAULT 0,
                        signatureBase64 TEXT NOT NULL,
                        nonceBase64 TEXT NOT NULL,
                        messageType TEXT NOT NULL DEFAULT 'TEXT',
                        voiceDuration INTEGER,
                        voiceFilePath TEXT,
                        attachmentType TEXT,
                        encryptedAttachment TEXT,
                        selfDestructSeconds INTEGER,
                        FOREIGN KEY(groupId) REFERENCES groups(groupId) ON DELETE CASCADE,
                        FOREIGN KEY(senderContactId) REFERENCES contacts(id) ON DELETE CASCADE
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_messages_groupId ON group_messages(groupId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_messages_senderContactId ON group_messages(senderContactId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_messages_timestamp ON group_messages(timestamp)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_group_messages_messageId ON group_messages(messageId)")

                Log.i(TAG, "Migration completed: Added groups, group_members, and group_messages tables for group messaging")
            }
        }

        /**
         * Migration from version 21 to 22: Add call history table
         */
        private val MIGRATION_21_22 = object : Migration(21, 22) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 21 to 22")

                // Create call_history table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS call_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        contactId INTEGER NOT NULL,
                        contactName TEXT NOT NULL,
                        callId TEXT NOT NULL,
                        timestamp INTEGER NOT NULL,
                        type TEXT NOT NULL,
                        duration INTEGER NOT NULL DEFAULT 0,
                        missedReason TEXT
                    )
                """.trimIndent())

                // Create index on timestamp for fast recent call queries
                db.execSQL("CREATE INDEX IF NOT EXISTS index_call_history_timestamp ON call_history(timestamp)")

                // Create index on contactId for fast contact-specific queries
                db.execSQL("CREATE INDEX IF NOT EXISTS index_call_history_contactId ON call_history(contactId)")

                Log.i(TAG, "Migration completed: Added call_history table")
            }
        }

        /**
         * Migration from version 22 to 23: Add profile picture support
         */
        private val MIGRATION_22_23 = object : Migration(22, 23) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 22 to 23")
                // Add profilePictureBase64 column (nullable for contacts without pictures)
                db.execSQL("ALTER TABLE contacts ADD COLUMN profilePictureBase64 TEXT")
                Log.i(TAG, "Migration completed: Added profilePictureBase64 column for profile pictures")
            }
        }

        /**
         * Migration from version 23 to 24: Add call quality logs table
         */
        private val MIGRATION_23_24 = object : Migration(23, 24) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 23 to 24")

                // Create call_quality_logs table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS call_quality_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        callId TEXT NOT NULL,
                        contactName TEXT NOT NULL,
                        timestamp INTEGER NOT NULL,
                        durationSeconds INTEGER NOT NULL,
                        qualityScore INTEGER NOT NULL,
                        totalFrames INTEGER NOT NULL,
                        latePercent REAL NOT NULL,
                        plcPercent REAL NOT NULL,
                        fecSuccessPercent REAL NOT NULL,
                        outOfOrderPercent REAL NOT NULL,
                        jitterBufferMs INTEGER NOT NULL,
                        audioUnderruns INTEGER NOT NULL,
                        circuitStatsJson TEXT NOT NULL
                    )
                """.trimIndent())

                // Create index on timestamp for fast queries
                db.execSQL("CREATE INDEX IF NOT EXISTS index_call_quality_logs_timestamp ON call_quality_logs(timestamp)")

                Log.i(TAG, "Migration completed: Added call_quality_logs table")
            }
        }

        /**
         * Migration from version 24 to 25: Add ping_inbox table for idempotent message delivery
         */
        private val MIGRATION_24_25 = object : Migration(24, 25) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 24 to 25")

                // Create ping_inbox table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS ping_inbox (
                        pingId TEXT PRIMARY KEY NOT NULL,
                        contactId INTEGER NOT NULL,
                        state INTEGER NOT NULL,
                        firstSeenAt INTEGER NOT NULL,
                        lastUpdatedAt INTEGER NOT NULL,
                        lastPingAt INTEGER NOT NULL,
                        pingAckedAt INTEGER,
                        pongSentAt INTEGER,
                        msgAckedAt INTEGER,
                        attemptCount INTEGER NOT NULL DEFAULT 1
                    )
                """.trimIndent())

                // Create indices for common queries
                db.execSQL("CREATE INDEX IF NOT EXISTS index_ping_inbox_contactId_state ON ping_inbox(contactId, state)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_ping_inbox_state ON ping_inbox(state)")

                Log.i(TAG, "Migration completed: Added ping_inbox table for idempotent message delivery over Tor")
            }
        }

        /**
         * Migration from version 25 to 26: Add unique index on pingId for ultimate deduplication
         */
        private val MIGRATION_25_26 = object : Migration(25, 26) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 25 to 26")

                // Add unique index on pingId (ultimate dedup authority)
                // Note: Unique index on nullable column allows multiple NULLs (for sent messages)
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_messages_pingId ON messages(pingId)")

                Log.i(TAG, "Migration completed: Added unique index on pingId for deduplication")
            }
        }

        /**
         * Migration from version 26 to 27: Add contact_key_chains table for progressive ephemeral key evolution
         */
        private val MIGRATION_26_27 = object : Migration(26, 27) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 26 to 27")

                // Create contact_key_chains table for per-message forward secrecy
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS contact_key_chains (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        contactId INTEGER NOT NULL,
                        rootKeyBase64 TEXT NOT NULL,
                        sendChainKeyBase64 TEXT NOT NULL,
                        receiveChainKeyBase64 TEXT NOT NULL,
                        sendCounter INTEGER NOT NULL DEFAULT 0,
                        receiveCounter INTEGER NOT NULL DEFAULT 0,
                        createdTimestamp INTEGER NOT NULL,
                        lastEvolutionTimestamp INTEGER NOT NULL,
                        FOREIGN KEY(contactId) REFERENCES contacts(id) ON DELETE CASCADE
                    )
                """.trimIndent())

                // Create unique index on contactId (one key chain per contact)
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_contact_key_chains_contactId ON contact_key_chains(contactId)")

                Log.i(TAG, "Migration completed: Added contact_key_chains table for progressive ephemeral key evolution")
            }
        }

        /**
         * Migration from version 27 to 28: Add Kyber-1024 public key for post-quantum cryptography
         */
        private val MIGRATION_27_28 = object : Migration(27, 28) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 27 to 28")
                // Add kyberPublicKeyBase64 column (nullable for backward compatibility)
                db.execSQL("ALTER TABLE contacts ADD COLUMN kyberPublicKeyBase64 TEXT")
                Log.i(TAG, "Migration completed: Added kyberPublicKeyBase64 column for post-quantum cryptography (ML-KEM-1024)")
            }
        }

        /**
         * Migration from version 28 to 29: Add per-wallet Zcash support and active wallet tracking
         */
        private val MIGRATION_28_29 = object : Migration(28, 29) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 28 to 29")
                // Add Zcash per-wallet fields
                db.execSQL("ALTER TABLE wallets ADD COLUMN zcashUnifiedAddress TEXT")
                db.execSQL("ALTER TABLE wallets ADD COLUMN zcashAccountIndex INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE wallets ADD COLUMN zcashBirthdayHeight INTEGER")
                db.execSQL("ALTER TABLE wallets ADD COLUMN isActiveZcash INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added per-wallet Zcash support (zcashUnifiedAddress, zcashAccountIndex, zcashBirthdayHeight, isActiveZcash)")
            }
        }

        /**
         * Migration from version 29 to 30: Add skipped message keys table for out-of-order message handling
         */
        private val MIGRATION_29_30 = object : Migration(29, 30) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 29 to 30")

                // Create skipped_message_keys table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS skipped_message_keys (
                        id TEXT PRIMARY KEY NOT NULL,
                        contactId INTEGER NOT NULL,
                        sequence INTEGER NOT NULL,
                        messageKey BLOB NOT NULL,
                        timestamp INTEGER NOT NULL
                    )
                """.trimIndent())

                // Create indices for efficient lookup and cleanup
                db.execSQL("""
                    CREATE INDEX IF NOT EXISTS index_skipped_message_keys_contactId_sequence
                    ON skipped_message_keys(contactId, sequence)
                """.trimIndent())

                db.execSQL("""
                    CREATE INDEX IF NOT EXISTS index_skipped_message_keys_timestamp
                    ON skipped_message_keys(timestamp)
                """.trimIndent())

                Log.i(TAG, "Migration completed: Added skipped_message_keys table for out-of-order message handling")
            }
        }

        /**
         * Migration from version 30 to 31: Add messageNonce field for deterministic message IDs
         * PHASE 1.1: STABLE IDENTITY
         *
         * messageNonce enables stable message identity across retries and crashes:
         * - Generated once per message (random 64-bit value)
         * - Used in deterministic messageId hash calculation
         * - Ensures same message = same ID (no ghost duplicates on retry)
         * - Enables crash recovery with deterministic ID reconstruction
         */
        private val MIGRATION_30_31 = object : Migration(30, 31) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 30 to 31")
                Log.i(TAG, "PHASE 1.1: Adding messageNonce field for stable message identity")

                // Add messageNonce column (64-bit random nonce, required field)
                // Default to random value for existing messages to maintain DB integrity
                db.execSQL("ALTER TABLE messages ADD COLUMN messageNonce INTEGER NOT NULL DEFAULT 0")

                Log.i(TAG, "Migration completed: Added messageNonce column")
                Log.i(TAG, "Note: Existing messages have messageNonce=0 (default). New messages will use SecureRandom nonces.")
            }
        }

        /**
         * Migration from version 31 to 32: Add pending_friend_requests table for friend request retry infrastructure
         */
        private val MIGRATION_31_32 = object : Migration(31, 32) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 31 to 32")

                // Create pending_friend_requests table for tracking friend request state
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_friend_requests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        recipientOnion TEXT NOT NULL,
                        recipientPin TEXT,
                        phase INTEGER NOT NULL,
                        direction TEXT NOT NULL,
                        needsRetry INTEGER NOT NULL DEFAULT 0,
                        isCompleted INTEGER NOT NULL DEFAULT 0,
                        isFailed INTEGER NOT NULL DEFAULT 0,
                        lastSentAt INTEGER,
                        nextRetryAt INTEGER NOT NULL DEFAULT 0,
                        retryCount INTEGER NOT NULL DEFAULT 0,
                        phase1PayloadJson TEXT,
                        phase2PayloadBase64 TEXT,
                        contactCardJson TEXT,
                        hybridSharedSecretBase64 TEXT,
                        createdAt INTEGER NOT NULL,
                        completedAt INTEGER,
                        contactId INTEGER
                    )
                """.trimIndent())

                // Create indices for common queries
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_friend_requests_recipientOnion ON pending_friend_requests(recipientOnion)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_friend_requests_phase ON pending_friend_requests(phase)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_friend_requests_needsRetry ON pending_friend_requests(needsRetry)")

                Log.i(TAG, "Migration completed: Added pending_friend_requests table for friend request retry infrastructure")
            }
        }

        /**
         * Migration from version 32 to 33: Add message retry tracking fields
         */
        private val MIGRATION_32_33 = object : Migration(32, 33) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 32 to 33")

                // Add nextRetryAtMs column for scheduling retries with exponential backoff
                db.execSQL("ALTER TABLE messages ADD COLUMN nextRetryAtMs INTEGER")

                // Add lastError column for diagnostic information
                db.execSQL("ALTER TABLE messages ADD COLUMN lastError TEXT")

                Log.i(TAG, "Migration completed: Added nextRetryAtMs and lastError columns to messages table")
            }
        }

        /**
         * Migration from version 33 to 34: Add correlationId for stress test tracing
         */
        private val MIGRATION_33_34 = object : Migration(33, 34) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 33 to 34")

                // Add correlationId column for stress test tracing and debugging
                // Tracks message through entire lifecycle to diagnose SOCKS timeout + MESSAGE_TX race
                db.execSQL("ALTER TABLE messages ADD COLUMN correlationId TEXT")

                Log.i(TAG, "Migration completed: Added correlationId column for stress test tracing")
            }
        }

        /**
         * Migration from version 34 to 35: Add pingWireBytesBase64 to ping_inbox
         * Store encrypted ping wire bytes in DB instead of SharedPreferences for reliability
         */
        private val MIGRATION_34_35 = object : Migration(34, 35) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 34 to 35")

                // Add pingWireBytesBase64 column to store encrypted ping payload
                // Format: [type_byte][sender_x25519_pubkey (32 bytes)][encrypted_payload]
                db.execSQL("ALTER TABLE ping_inbox ADD COLUMN pingWireBytesBase64 TEXT")

                Log.i(TAG, "Migration completed: Added pingWireBytesBase64 to ping_inbox (DB source of truth)")
            }
        }

        /**
         * Migration from version 35 to 36: Add downloadQueuedAt to ping_inbox
         * Supports auto-download queue with watchdog timeout for stuck claims.
         * New states (10, 11, 12) use existing Int column — no schema change needed for those.
         */
        private val MIGRATION_35_36 = object : Migration(35, 36) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 35 to 36")

                // Add downloadQueuedAt column for watchdog timeout on auto-download claims
                db.execSQL("ALTER TABLE ping_inbox ADD COLUMN downloadQueuedAt INTEGER")

                Log.i(TAG, "Migration completed: Added downloadQueuedAt to ping_inbox (auto-download watchdog)")
            }
        }

        /**
         * Migration from version 36 to 37: Add isPinned column to contacts
         */
        private val MIGRATION_36_37 = object : Migration(36, 37) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 36 to 37")
                db.execSQL("ALTER TABLE contacts ADD COLUMN isPinned INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration completed: Added isPinned column to contacts")
            }
        }

        /**
         * Migration from version 37 to 38: CRDT groups — drop legacy tables, create CRDT schema
         */
        private val MIGRATION_37_38 = object : Migration(37, 38) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 37 to 38 — CRDT groups")

                // Drop legacy group tables (zero users, no data to preserve)
                db.execSQL("DROP TABLE IF EXISTS group_messages")
                db.execSQL("DROP TABLE IF EXISTS group_members")
                db.execSQL("DROP TABLE IF EXISTS groups")

                // Recreate groups table for CRDT
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS groups (
                        groupId TEXT NOT NULL PRIMARY KEY,
                        name TEXT NOT NULL,
                        groupSecretB64 TEXT NOT NULL,
                        groupIcon TEXT,
                        createdAt INTEGER NOT NULL,
                        lastActivityTimestamp INTEGER NOT NULL,
                        isMuted INTEGER NOT NULL DEFAULT 0,
                        description TEXT
                    )
                """.trimIndent())
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_groups_groupId ON groups(groupId)")

                // Create CRDT op log table
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS crdt_op_log (
                        opId TEXT NOT NULL PRIMARY KEY,
                        groupId TEXT NOT NULL,
                        opType TEXT NOT NULL,
                        opBytes BLOB NOT NULL,
                        lamport INTEGER NOT NULL,
                        createdAt INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_crdt_op_log_groupId ON crdt_op_log(groupId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_crdt_op_log_groupId_lamport ON crdt_op_log(groupId, lamport)")

                Log.i(TAG, "Migration 37→38 complete: legacy group tables dropped, CRDT tables created")
            }
        }

        private val MIGRATION_38_39 = object : Migration(38, 39) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 38 to 39 — group cache fields")
                db.execSQL("ALTER TABLE groups ADD COLUMN memberCount INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE groups ADD COLUMN lastMessagePreview TEXT")
                db.execSQL("ALTER TABLE groups ADD COLUMN isPendingInvite INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration 38→39 complete")
            }
        }

        private val MIGRATION_39_40 = object : Migration(39, 40) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 39 to 40 — group isPinned")
                db.execSQL("ALTER TABLE groups ADD COLUMN isPinned INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration 39→40 complete")
            }
        }

        private val MIGRATION_40_41 = object : Migration(40, 41) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 40 to 41 — pending_pings table")
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_pings (
                        pingId TEXT NOT NULL PRIMARY KEY,
                        signerPubKey BLOB NOT NULL,
                        createdAtElapsed INTEGER NOT NULL,
                        expiresAtElapsed INTEGER NOT NULL
                    )
                """.trimIndent())
                Log.i(TAG, "Migration 40→41 complete")
            }
        }

        /**
         * Migration from version 41 to 42: Add index on contacts.publicKeyBase64
         * Eliminates full table scans during message verification and contact lookup.
         */
        private val MIGRATION_41_42 = object : Migration(41, 42) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 41 to 42")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_contacts_publicKeyBase64 ON contacts(publicKeyBase64)")
                Log.i(TAG, "Migration 41→42 complete: added index on contacts.publicKeyBase64")
            }
        }

        /**
         * Migration from version 42 to 43: Add group_peers + pending_group_delivery tables
         * Enables group message routing for non-friend members (admin chain support).
         */
        private val MIGRATION_42_43 = object : Migration(42, 43) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 42 to 43")
                // GroupPeer: routing-only storage for group members (separate from Contact/friends)
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS group_peers (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        groupId TEXT NOT NULL,
                        pubkeyHex TEXT NOT NULL,
                        x25519PubkeyHex TEXT NOT NULL,
                        messagingOnion TEXT NOT NULL,
                        displayName TEXT NOT NULL,
                        addedAt INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_group_peers_groupId_pubkeyHex ON group_peers(groupId, pubkeyHex)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_peers_groupId ON group_peers(groupId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_group_peers_groupId_x25519PubkeyHex ON group_peers(groupId, x25519PubkeyHex)")

                // PendingGroupDelivery: queue for ops that couldn't be delivered (missing routing)
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_group_delivery (
                        id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        groupId TEXT NOT NULL,
                        targetPubkeyHex TEXT NOT NULL,
                        wireType INTEGER NOT NULL,
                        payload BLOB NOT NULL,
                        attemptCount INTEGER NOT NULL DEFAULT 0,
                        nextRetryAt INTEGER NOT NULL DEFAULT 0,
                        createdAt INTEGER NOT NULL
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_group_delivery_groupId_targetPubkeyHex ON pending_group_delivery(groupId, targetPubkeyHex)")

                Log.i(TAG, "Migration 42→43 complete: added group_peers + pending_group_delivery tables")
            }
        }

        /**
         * Migration from version 43 to 44: Add nickname column to contacts
         * Local-only nickname that the user can set for any contact.
         * Not synced — only visible to the local user.
         */
        private val MIGRATION_43_44 = object : Migration(43, 44) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 43 to 44")
                db.execSQL("ALTER TABLE contacts ADD COLUMN nickname TEXT")
                Log.i(TAG, "Migration 43→44 complete: added nickname column to contacts")
            }
        }

        /**
         * Migration from version 44 to 45: Add isPinned column to messages (local-only pin)
         */
        private val MIGRATION_44_45 = object : Migration(44, 45) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 44 to 45")
                db.execSQL("ALTER TABLE messages ADD COLUMN isPinned INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration 44→45 complete: added isPinned column to messages")
            }
        }

        /**
         * Migration 45→46: Make pongDelivered nullable (protocol v2 removes PONG_ACK).
         * SQLite can't ALTER a column to nullable, so we rebuild the table.
         */
        private val MIGRATION_45_46 = object : Migration(45, 46) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 45 to 46")

                db.execSQL("PRAGMA foreign_keys=OFF")

                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS `messages_new` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `contactId` INTEGER NOT NULL,
                        `messageId` TEXT NOT NULL,
                        `encryptedContent` TEXT NOT NULL,
                        `isSentByMe` INTEGER NOT NULL,
                        `timestamp` INTEGER NOT NULL,
                        `status` INTEGER NOT NULL DEFAULT 0,
                        `signatureBase64` TEXT NOT NULL,
                        `nonceBase64` TEXT NOT NULL,
                        `messageNonce` INTEGER NOT NULL,
                        `messageType` TEXT NOT NULL DEFAULT 'TEXT',
                        `voiceDuration` INTEGER,
                        `voiceFilePath` TEXT,
                        `attachmentType` TEXT,
                        `attachmentData` TEXT,
                        `isRead` INTEGER NOT NULL DEFAULT 0,
                        `selfDestructAt` INTEGER,
                        `requiresReadReceipt` INTEGER NOT NULL DEFAULT 1,
                        `pingId` TEXT,
                        `pingTimestamp` INTEGER,
                        `encryptedPayload` TEXT,
                        `retryCount` INTEGER NOT NULL DEFAULT 0,
                        `lastRetryTimestamp` INTEGER,
                        `nextRetryAtMs` INTEGER,
                        `lastError` TEXT,
                        `pingDelivered` INTEGER NOT NULL DEFAULT 0,
                        `messageDelivered` INTEGER NOT NULL DEFAULT 0,
                        `tapDelivered` INTEGER NOT NULL DEFAULT 0,
                        `pongDelivered` INTEGER,
                        `pingWireBytes` TEXT,
                        `paymentQuoteJson` TEXT,
                        `paymentStatus` TEXT,
                        `txSignature` TEXT,
                        `paymentToken` TEXT,
                        `paymentAmount` INTEGER,
                        `correlationId` TEXT,
                        `isPinned` INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY(`contactId`) REFERENCES `contacts`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                """.trimIndent())

                db.execSQL("""
                    INSERT INTO `messages_new` (
                        `id`, `contactId`, `messageId`, `encryptedContent`, `isSentByMe`,
                        `timestamp`, `status`, `signatureBase64`, `nonceBase64`, `messageNonce`,
                        `messageType`, `voiceDuration`, `voiceFilePath`, `attachmentType`, `attachmentData`,
                        `isRead`, `selfDestructAt`, `requiresReadReceipt`, `pingId`, `pingTimestamp`,
                        `encryptedPayload`, `retryCount`, `lastRetryTimestamp`, `nextRetryAtMs`, `lastError`,
                        `pingDelivered`, `messageDelivered`, `tapDelivered`, `pongDelivered`, `pingWireBytes`,
                        `paymentQuoteJson`, `paymentStatus`, `txSignature`, `paymentToken`, `paymentAmount`,
                        `correlationId`, `isPinned`
                    )
                    SELECT
                        `id`, `contactId`, `messageId`, `encryptedContent`, `isSentByMe`,
                        `timestamp`, `status`, `signatureBase64`, `nonceBase64`, `messageNonce`,
                        `messageType`, `voiceDuration`, `voiceFilePath`, `attachmentType`, `attachmentData`,
                        `isRead`, `selfDestructAt`, `requiresReadReceipt`, `pingId`, `pingTimestamp`,
                        `encryptedPayload`, `retryCount`, `lastRetryTimestamp`, `nextRetryAtMs`, `lastError`,
                        `pingDelivered`, `messageDelivered`, `tapDelivered`, `pongDelivered`, `pingWireBytes`,
                        `paymentQuoteJson`, `paymentStatus`, `txSignature`, `paymentToken`, `paymentAmount`,
                        `correlationId`, `isPinned`
                    FROM `messages`
                """.trimIndent())

                db.execSQL("DROP TABLE `messages`")
                db.execSQL("ALTER TABLE `messages_new` RENAME TO `messages`")

                db.execSQL("CREATE INDEX IF NOT EXISTS `index_messages_contactId` ON `messages` (`contactId`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_messages_timestamp` ON `messages` (`timestamp`)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_messages_messageId` ON `messages` (`messageId`)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_messages_pingId` ON `messages` (`pingId`)")

                db.execSQL("PRAGMA foreign_keys=ON")

                Log.i(TAG, "Migration 45→46 complete: pongDelivered now nullable (protocol v2)")
            }
        }

        /**
         * Migration 46→47: Add lastPongSentAt to ping_inbox for PONG resend rate limiting (M6).
         * Nullable column — simple ALTER TABLE (no table rebuild needed).
         */
        private val MIGRATION_46_47 = object : Migration(46, 47) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 46 to 47")
                db.execSQL("ALTER TABLE `ping_inbox` ADD COLUMN `lastPongSentAt` INTEGER")
                Log.i(TAG, "Migration 46→47 complete: added lastPongSentAt to ping_inbox")
            }
        }

        /**
         * Migration 47→48: Add message_reactions table for 1:1 emoji reactions.
         */
        private val MIGRATION_47_48 = object : Migration(47, 48) {
            override fun migrate(db: SupportSQLiteDatabase) {
                Log.i(TAG, "Migrating database from version 47 to 48")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `message_reactions` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `contactId` INTEGER NOT NULL,
                        `targetMessageId` TEXT NOT NULL,
                        `reactorPubKey` TEXT NOT NULL,
                        `emoji` TEXT NOT NULL,
                        `isRemoved` INTEGER NOT NULL DEFAULT 0,
                        `createdAt` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        FOREIGN KEY(`contactId`) REFERENCES `contacts`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_message_reactions_contactId` ON `message_reactions` (`contactId`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_message_reactions_targetMessageId` ON `message_reactions` (`targetMessageId`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_message_reactions_contactId_targetMessageId` ON `message_reactions` (`contactId`, `targetMessageId`)")
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_message_reactions_contactId_targetMessageId_reactorPubKey` ON `message_reactions` (`contactId`, `targetMessageId`, `reactorPubKey`)")
                Log.i(TAG, "Migration 47→48 complete: added message_reactions table")
            }
        }

        private val MIGRATION_48_49 = object : Migration(48, 49) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE groups ADD COLUMN unreadCount INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration 48→49 complete: added unreadCount to groups")
            }
        }

        private val MIGRATION_49_50 = object : Migration(49, 50) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE group_peers ADD COLUMN profilePictureBase64 TEXT")
                Log.i(TAG, "Migration 49→50 complete: added profilePictureBase64 to group_peers")
            }
        }

        private val MIGRATION_50_51 = object : Migration(50, 51) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN replyToMessageId TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN isEdited INTEGER NOT NULL DEFAULT 0")
                Log.i(TAG, "Migration 50→51: added replyToMessageId and isEdited to messages")
            }
        }

        private val MIGRATION_51_52 = object : Migration(51, 52) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE messages ADD COLUMN selfDestructTtl REAL")
                Log.i(TAG, "Migration 51→52: added selfDestructTtl to messages (disappearing messages start-on-read)")
            }
        }

        private val MIGRATION_52_53 = object : Migration(52, 53) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS pending_profile_photo (" +
                        "contactId INTEGER NOT NULL PRIMARY KEY, " +
                        "retryCount INTEGER NOT NULL DEFAULT 0, " +
                        "nextRetryAtMs INTEGER NOT NULL, " +
                        "createdAtMs INTEGER NOT NULL" +
                        ")"
                )
                Log.i(TAG, "Migration 52→53: added pending_profile_photo retry queue")
            }
        }

        private val MIGRATION_53_54 = object : Migration(53, 54) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS vault_items (" +
                        "id TEXT NOT NULL PRIMARY KEY, " +
                        "type TEXT NOT NULL, " +
                        "data TEXT, " +
                        "fileName TEXT, " +
                        "duration REAL, " +
                        "senderName TEXT, " +
                        "sourceTimestamp INTEGER, " +
                        "createdAtMs INTEGER NOT NULL" +
                        ")"
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS index_vault_items_type ON vault_items(type)")
                Log.i(TAG, "Migration 53→54: added vault_items table")
            }
        }

        private val MIGRATION_54_55 = object : Migration(54, 55) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS pending_group_apply_ack (" +
                        "groupId TEXT NOT NULL, " +
                        "authorDeviceIdHex TEXT NOT NULL, " +
                        "lamport INTEGER NOT NULL, " +
                        "targetPeerPubkeyHex TEXT NOT NULL, " +
                        "payload BLOB NOT NULL, " +
                        "attemptCount INTEGER NOT NULL DEFAULT 0, " +
                        "nextRetryAt INTEGER NOT NULL, " +
                        "createdAt INTEGER NOT NULL, " +
                        "PRIMARY KEY(groupId, authorDeviceIdHex, lamport, targetPeerPubkeyHex)" +
                        ")"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_group_apply_ack_nextRetryAt " +
                        "ON pending_group_apply_ack(nextRetryAt)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_group_apply_ack_createdAt " +
                        "ON pending_group_apply_ack(createdAt)"
                )
                Log.i(TAG, "Migration 54→55: added pending_group_apply_ack table")
            }
        }

        private val MIGRATION_55_56 = object : Migration(55, 56) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE pending_friend_requests ADD COLUMN leaseToken TEXT")
                db.execSQL("ALTER TABLE pending_friend_requests ADD COLUMN leaseExpiresAt INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_friend_requests_due " +
                        "ON pending_friend_requests(needsRetry, isCompleted, isFailed, nextRetryAt, leaseExpiresAt)"
                )
                Log.i(TAG, "Migration 55→56: added friend-request dispatcher leases")
            }
        }

        /**
         * Migration from version 56 to 57: remove the retired wallet fields.
         *
         * Room/SQLite cannot portably drop columns on every supported Android
         * version, so rebuild the table and copy only the supported wallet data.
         * Room wraps migrations in a transaction, leaving v56 intact on failure.
         */
        private val MIGRATION_56_57 = object : Migration(56, 57) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "UPDATE messages SET paymentToken = 'UNSUPPORTED' " +
                        "WHERE UPPER(paymentToken) = 'ZEC'"
                )
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS wallets_v57 (" +
                        "walletId TEXT NOT NULL, " +
                        "name TEXT NOT NULL, " +
                        "solanaAddress TEXT NOT NULL, " +
                        "isMainWallet INTEGER NOT NULL, " +
                        "createdAt INTEGER NOT NULL, " +
                        "lastUsedAt INTEGER NOT NULL, " +
                        "PRIMARY KEY(walletId)" +
                        ")"
                )
                db.execSQL(
                    "INSERT INTO wallets_v57 " +
                        "(walletId, name, solanaAddress, isMainWallet, createdAt, lastUsedAt) " +
                        "SELECT walletId, name, solanaAddress, isMainWallet, createdAt, lastUsedAt " +
                        "FROM wallets"
                )
                db.execSQL("DROP TABLE wallets")
                db.execSQL("ALTER TABLE wallets_v57 RENAME TO wallets")
                Log.i(TAG, "Migration 56→57: removed retired wallet columns")
            }
        }

        private val MIGRATION_57_58 = object : Migration(57, 58) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS `device_rosters` (`accountEd` TEXT NOT NULL, `epoch` INTEGER NOT NULL, `issuedAtMs` INTEGER NOT NULL, `primaryDeviceId` TEXT NOT NULL, `signedRoster` BLOB NOT NULL, `acceptedAtMs` INTEGER NOT NULL, PRIMARY KEY(`accountEd`))")
                db.execSQL("CREATE TABLE IF NOT EXISTS `authorized_devices` (`deviceId` TEXT NOT NULL, `accountEd` TEXT NOT NULL, `displayName` TEXT NOT NULL, `syncOnion` TEXT NOT NULL, `deviceEd` BLOB NOT NULL, `deviceX` BLOB NOT NULL, `mlKemPublic` BLOB NOT NULL, `certificate` BLOB NOT NULL, `capabilities` INTEGER NOT NULL, `issuedAtMs` INTEGER NOT NULL, `expiresAtMs` INTEGER NOT NULL, `rosterEpoch` INTEGER NOT NULL, `isSelf` INTEGER NOT NULL, PRIMARY KEY(`deviceId`))")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_authorized_devices_accountEd` ON `authorized_devices` (`accountEd`)")
            }
        }

        private val MIGRATION_58_59 = object : Migration(58, 59) {
            override fun migrate(db: SupportSQLiteDatabase) = createDeviceSyncTables(db)
        }

        private val MIGRATION_59_60 = object : Migration(59, 60) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Migration 58→59 creates the latest protocol tables for fresh
                // upgrades, while older 59 databases lack these two columns.
                if (!hasColumn(db, "device_sync_outbox", "is_live"))
                    db.execSQL("ALTER TABLE device_sync_outbox ADD COLUMN is_live " +
                        "INTEGER NOT NULL DEFAULT 0")
                if (!hasColumn(db, "device_sync_pending", "is_live"))
                    db.execSQL("ALTER TABLE device_sync_pending ADD COLUMN is_live " +
                        "INTEGER NOT NULL DEFAULT 0")
                db.execSQL("CREATE INDEX IF NOT EXISTS idx_device_sync_outbox_live_due " +
                    "ON device_sync_outbox(peer_device_id,is_live,next_try_at_ms)")
            }
        }

        private fun hasColumn(db: SupportSQLiteDatabase, table: String,
                              column: String): Boolean {
            require(table in setOf("device_sync_outbox", "device_sync_pending", "messages") &&
                column in setOf("is_live", "isDeviceSyncImported"))
            return db.query("PRAGMA table_info($table)").use { cursor ->
                val name = cursor.getColumnIndexOrThrow("name")
                var found = false
                while (cursor.moveToNext()) if (cursor.getString(name) == column) {
                    found = true
                    break
                }
                found
            }
        }

        private val MIGRATION_60_61 = object : Migration(60, 61) {
            override fun migrate(db: SupportSQLiteDatabase) = createDeviceLiveCaptureTables(db)
        }

        private val MIGRATION_61_62 = object : Migration(61, 62) {
            override fun migrate(db: SupportSQLiteDatabase) = createDeviceLivePeerTables(db)
        }

        private val MIGRATION_62_63 = object : Migration(62, 63) {
            override fun migrate(db: SupportSQLiteDatabase) = createDeviceContactCaptureTriggers(db)
        }

        private val MIGRATION_63_64 = object : Migration(63, 64) {
            override fun migrate(db: SupportSQLiteDatabase) {
                if (!hasColumn(db, "messages", "isDeviceSyncImported"))
                    db.execSQL("ALTER TABLE messages ADD COLUMN isDeviceSyncImported " +
                        "INTEGER NOT NULL DEFAULT 0")
            }
        }

        private val MIGRATION_64_65 = object : Migration(64, 65) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_contact_profiles " +
                    "(contact_id INTEGER NOT NULL PRIMARY KEY, timestamp_ms INTEGER NOT NULL, " +
                    "event_id TEXT NOT NULL)")
            }
        }

        private val MIGRATION_65_66 = object : Migration(65, 66) {
            override fun migrate(db: SupportSQLiteDatabase) = createDeviceContactPeerTables(db)
        }

        private val MIGRATION_66_67 = object : Migration(66, 67) {
            override fun migrate(db: SupportSQLiteDatabase) = DelegatedGroupTables.create(db)
        }

        private val MIGRATION_67_68 = object : Migration(67, 68) {
            override fun migrate(db: SupportSQLiteDatabase) {
                val exists = db.query("PRAGMA table_info(delegated_group_inbound_receipts)")
                    .use { cursor ->
                        val name = cursor.getColumnIndexOrThrow("name")
                        var found = false
                        while (cursor.moveToNext())
                            if (cursor.getString(name) == "account_ack_sent_at_ms") found = true
                        found
                    }
                if (!exists) db.execSQL("ALTER TABLE delegated_group_inbound_receipts " +
                    "ADD COLUMN account_ack_sent_at_ms INTEGER NOT NULL DEFAULT 0")
            }
        }

        private val MIGRATION_68_69 = object : Migration(68, 69) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // Older senders erased the first bootstrap before its recipient ACK.
                // Rotate those chains once; assigned packets stay exact until settled.
                db.execSQL("UPDATE device_transport_sessions SET state='retiring' " +
                    "WHERE direction='tx' AND state='ready' AND counter>0 " +
                    "AND initial_cipher IS NULL")
            }
        }

        private val MIGRATION_69_70 = object : Migration(69, 70) {
            override fun migrate(db: SupportSQLiteDatabase) = DeviceChatDeliveryStore.createTables(db)
        }

        /** Room owns the roster entities; these bounded protocol queues are managed by SQL. */
        private fun createDeviceSyncTables(db: SupportSQLiteDatabase) {
            val statements = arrayOf(
                "CREATE TABLE IF NOT EXISTS device_roster_notifications (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, onion TEXT NOT NULL, signing_key BLOB NOT NULL, roster_hash BLOB NOT NULL, next_try_at_ms INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account_ed,peer_device_id))",
                "CREATE TABLE IF NOT EXISTS device_roster_contact_bootstrap (owner_account TEXT NOT NULL,contact_account TEXT NOT NULL,onion TEXT NOT NULL,roster_hash BLOB NOT NULL,next_try_at_ms INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,acked INTEGER NOT NULL DEFAULT 0,ack_peer_device_id TEXT,PRIMARY KEY(owner_account,contact_account))",
                "CREATE TABLE IF NOT EXISTS enrollment_grant_outbox (transcript_id TEXT NOT NULL PRIMARY KEY, account_ed TEXT NOT NULL, candidate_device_id TEXT NOT NULL, wire_frame BLOB NOT NULL, expires_at_ms INTEGER NOT NULL, created_at_ms INTEGER NOT NULL)",
                "CREATE TABLE IF NOT EXISTS device_transport_epochs (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL, direction TEXT NOT NULL, next_generation INTEGER NOT NULL DEFAULT 2, retired_through INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(account_ed,peer_device_id,local_device_id,direction))",
                "CREATE TABLE IF NOT EXISTS device_transport_sessions (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL, session_id BLOB NOT NULL, direction TEXT NOT NULL, state TEXT NOT NULL, generation INTEGER NOT NULL, counter INTEGER NOT NULL DEFAULT 0, chain_key BLOB, initial_cipher BLOB, prekey_wire BLOB NOT NULL, prekey_x BLOB, prekey_kem BLOB, request_hash BLOB, created_at_ms INTEGER NOT NULL, PRIMARY KEY(account_ed,peer_device_id,local_device_id,session_id,direction))",
                "CREATE TABLE IF NOT EXISTS device_transport_jobs (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL, job_id BLOB NOT NULL, logical_id TEXT NOT NULL, session_id BLOB NOT NULL, plaintext BLOB, wire BLOB, wire_hash BLOB, counter INTEGER, attempts INTEGER NOT NULL DEFAULT 0, next_try_at_ms INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, PRIMARY KEY(account_ed,peer_device_id,local_device_id,job_id))",
                "CREATE INDEX IF NOT EXISTS idx_device_transport_jobs_due ON device_transport_jobs(next_try_at_ms,created_at_ms)",
                "CREATE TABLE IF NOT EXISTS device_transport_receipts (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL, session_id BLOB NOT NULL, counter INTEGER NOT NULL, job_id BLOB NOT NULL, wire_hash BLOB NOT NULL, ack_wire BLOB NOT NULL, committed_at_ms INTEGER NOT NULL, PRIMARY KEY(account_ed,peer_device_id,local_device_id,job_id))",
                "CREATE TABLE IF NOT EXISTS device_transport_skipped_keys (account_ed TEXT NOT NULL, peer_device_id TEXT NOT NULL, local_device_id TEXT NOT NULL, session_id BLOB NOT NULL, counter INTEGER NOT NULL, message_key BLOB NOT NULL, PRIMARY KEY(account_ed,peer_device_id,local_device_id,session_id,counter))",
                "CREATE TABLE IF NOT EXISTS device_sync_cursors (peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, pushed_seq INTEGER NOT NULL DEFAULT 0, received_seq INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL, PRIMARY KEY(peer_device_id,topic))",
                "CREATE TABLE IF NOT EXISTS device_sync_versions (peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, object_id TEXT NOT NULL, event_time_ms INTEGER NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(peer_device_id,topic,object_id))",
                "CREATE TABLE IF NOT EXISTS device_sync_pending (id INTEGER PRIMARY KEY AUTOINCREMENT, peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, object_id TEXT NOT NULL, sequence INTEGER NOT NULL, event_time_ms INTEGER NOT NULL, delta_json BLOB NOT NULL, reason TEXT NOT NULL, created_at_ms INTEGER NOT NULL, event_id TEXT, digest BLOB, is_live INTEGER NOT NULL DEFAULT 0, UNIQUE(peer_device_id,topic,object_id,event_time_ms))",
                "CREATE TABLE IF NOT EXISTS device_sync_chunks (peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, chunk_id TEXT NOT NULL, part_index INTEGER NOT NULL, part_total INTEGER NOT NULL, sequence INTEGER NOT NULL, event_time_ms INTEGER NOT NULL, event_digest BLOB NOT NULL, chunk_bytes BLOB NOT NULL, created_at_ms INTEGER NOT NULL, object_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY(peer_device_id,topic,chunk_id,part_index))",
                "CREATE TABLE IF NOT EXISTS device_sync_local_events (topic TEXT NOT NULL, object_id TEXT NOT NULL, event_time_ms INTEGER NOT NULL, digest BLOB NOT NULL, sequence INTEGER NOT NULL, delta_json BLOB NOT NULL, PRIMARY KEY(topic,object_id))",
                "CREATE TABLE IF NOT EXISTS device_sync_outbox (peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, object_id TEXT NOT NULL, event_id TEXT NOT NULL, event_time_ms INTEGER NOT NULL, digest BLOB NOT NULL, sequence INTEGER NOT NULL, delta_json BLOB NOT NULL, transport TEXT NOT NULL, next_try_at_ms INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, created_at_ms INTEGER NOT NULL, is_live INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(peer_device_id,topic,object_id))",
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_device_sync_outbox_event ON device_sync_outbox(peer_device_id,event_id)",
                "CREATE INDEX IF NOT EXISTS idx_device_sync_outbox_due ON device_sync_outbox(peer_device_id,next_try_at_ms)",
                "CREATE INDEX IF NOT EXISTS idx_device_sync_outbox_live_due ON device_sync_outbox(peer_device_id,is_live,next_try_at_ms)",
                "CREATE TABLE IF NOT EXISTS device_sync_acks (peer_device_id TEXT NOT NULL, topic TEXT NOT NULL, object_id TEXT NOT NULL, event_id TEXT NOT NULL, event_time_ms INTEGER NOT NULL, digest BLOB NOT NULL, acknowledged_at_ms INTEGER NOT NULL, PRIMARY KEY(peer_device_id,topic,object_id))",
                "CREATE TABLE IF NOT EXISTS device_transport_skips (peer_device_id TEXT NOT NULL, event_id TEXT NOT NULL, next_try_at_ms INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(peer_device_id,event_id))",
                "CREATE TABLE IF NOT EXISTS device_sync_settings (object_id TEXT NOT NULL PRIMARY KEY, delta_json BLOB NOT NULL, updated_at_ms INTEGER NOT NULL)",
                "CREATE TABLE IF NOT EXISTS device_sync_chat_controls (message_id TEXT NOT NULL, kind INTEGER NOT NULL, event_time_ms INTEGER NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY(message_id,kind))",
                "CREATE TABLE IF NOT EXISTS device_sync_deletions (topic TEXT NOT NULL, object_id TEXT NOT NULL, event_time_ms INTEGER NOT NULL, PRIMARY KEY(topic,object_id))"
            )
            statements.forEach(db::execSQL)
            createDeviceLiveCaptureTables(db)
            createDeviceLivePeerTables(db)
            createDeviceContactCaptureTriggers(db)
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_contact_profiles " +
                "(contact_id INTEGER NOT NULL PRIMARY KEY, timestamp_ms INTEGER NOT NULL, " +
                "event_id TEXT NOT NULL)")
            createDeviceContactPeerTables(db)
            DelegatedGroupTables.create(db)
        }

        private fun createDeviceContactPeerTables(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_contact_peers " +
                "(peer_device_id TEXT NOT NULL PRIMARY KEY, seed_snapshot_seq INTEGER NOT NULL, " +
                "seed_after_id INTEGER NOT NULL DEFAULT 0, " +
                "seed_after_deletion TEXT NOT NULL DEFAULT '', " +
                "discovered_seq INTEGER NOT NULL, " +
                "created_at_ms INTEGER NOT NULL)")
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_contact_work " +
                "(peer_device_id TEXT NOT NULL, source_seq INTEGER NOT NULL, " +
                "object_id TEXT NOT NULL, kind TEXT NOT NULL, next_try_at_ms INTEGER NOT NULL " +
                "DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, " +
                "PRIMARY KEY(peer_device_id,source_seq))")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_device_sync_contact_work_due " +
                "ON device_sync_contact_work(peer_device_id,next_try_at_ms,source_seq)")
            val guard = "(SELECT depth FROM device_sync_import_guard WHERE id=1)=0"
            val now = "CAST(strftime('%s','now') AS INTEGER)*1000"
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_contact_tombstone " +
                "AFTER DELETE ON contacts WHEN $guard AND length(OLD.publicKeyBase64)=44 BEGIN " +
                "INSERT INTO device_sync_deletions(topic,object_id,event_time_ms) " +
                "VALUES ('contacts',OLD.publicKeyBase64,$now) " +
                "ON CONFLICT(topic,object_id) DO UPDATE SET " +
                "event_time_ms=MAX(event_time_ms,excluded.event_time_ms); END")
            db.execSQL("INSERT OR IGNORE INTO device_sync_deletions " +
                "(topic,object_id,event_time_ms) " +
                "SELECT 'contacts',c.object_id,c.changed_at_ms " +
                "FROM device_sync_source_changes c WHERE c.topic='contacts' " +
                "AND c.kind='delete' AND c.seq=(SELECT MAX(x.seq) FROM " +
                "device_sync_source_changes x WHERE x.topic='contacts' " +
                "AND x.object_id=c.object_id)")
        }

        private fun createDeviceContactCaptureTriggers(db: SupportSQLiteDatabase) {
            val guard = "(SELECT depth FROM device_sync_import_guard WHERE id=1)=0"
            val now = "CAST(strftime('%s','now') AS INTEGER)*1000"
            val fields = listOf("displayName", "publicKeyBase64", "x25519PublicKeyBase64",
                "kyberPublicKeyBase64", "friendRequestOnion", "messagingOnion",
                "voiceOnion", "profilePictureBase64", "friendshipStatus", "isBlocked")
            val changed = fields.joinToString(" OR ") { "OLD.$it IS NOT NEW.$it" }
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_contact_insert " +
                "AFTER INSERT ON contacts WHEN $guard AND length(NEW.publicKeyBase64)=44 BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('contacts',NEW.publicKeyBase64,'upsert',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_contact_update " +
                "AFTER UPDATE ON contacts WHEN $guard AND length(NEW.publicKeyBase64)=44 " +
                "AND ($changed) BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('contacts',NEW.publicKeyBase64,'upsert',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_contact_delete " +
                "AFTER DELETE ON contacts WHEN $guard AND length(OLD.publicKeyBase64)=44 BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('contacts',OLD.publicKeyBase64,'delete',$now); END")
        }

        private fun createDeviceLivePeerTables(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_live_peers " +
                "(peer_device_id TEXT NOT NULL PRIMARY KEY, seed_snapshot_seq INTEGER NOT NULL, " +
                "discovered_seq INTEGER NOT NULL, created_at_ms INTEGER NOT NULL)")
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_live_seed " +
                "(peer_device_id TEXT NOT NULL, message_id TEXT NOT NULL, ordinal INTEGER NOT NULL, " +
                "PRIMARY KEY(peer_device_id,message_id))")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_device_sync_live_seed_ordinal " +
                "ON device_sync_live_seed(peer_device_id,ordinal)")
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_live_work " +
                "(peer_device_id TEXT NOT NULL, source_seq INTEGER NOT NULL, topic TEXT NOT NULL, " +
                "object_id TEXT NOT NULL, kind TEXT NOT NULL, next_try_at_ms INTEGER NOT NULL DEFAULT 0, " +
                "attempts INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(peer_device_id,source_seq))")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_device_sync_live_work_due " +
                "ON device_sync_live_work(peer_device_id,next_try_at_ms,source_seq)")
        }

        /** Triggers run in the message write transaction, including Room DAO writes. */
        private fun createDeviceLiveCaptureTables(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_import_guard " +
                "(id INTEGER NOT NULL PRIMARY KEY CHECK(id=1), depth INTEGER NOT NULL DEFAULT 0 CHECK(depth>=0))")
            db.execSQL("INSERT OR IGNORE INTO device_sync_import_guard(id,depth) VALUES (1,0)")
            db.execSQL("CREATE TABLE IF NOT EXISTS device_sync_source_changes " +
                "(seq INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL, object_id TEXT NOT NULL, " +
                "kind TEXT NOT NULL, changed_at_ms INTEGER NOT NULL)")
            db.execSQL("CREATE INDEX IF NOT EXISTS idx_device_sync_source_changes_seq " +
                "ON device_sync_source_changes(seq,topic)")
            val guard = "(SELECT depth FROM device_sync_import_guard WHERE id=1)=0"
            val now = "CAST(strftime('%s','now') AS INTEGER)*1000"
            val bodyChanged = listOf("encryptedContent", "signatureBase64", "nonceBase64",
                "messageType", "voiceDuration", "voiceFilePath", "attachmentType", "attachmentData",
                "isEdited", "replyToMessageId", "selfDestructTtl", "selfDestructAt",
                "requiresReadReceipt").joinToString(" OR ") { "OLD.$it IS NOT NEW.$it" }
            val receiptChanged = listOf("status", "isRead", "pingDelivered", "messageDelivered")
                .joinToString(" OR ") { "OLD.$it IS NOT NEW.$it" }
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_message_insert " +
                "AFTER INSERT ON messages WHEN $guard BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',NEW.messageId,'body',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_message_body " +
                "AFTER UPDATE ON messages WHEN $guard AND ($bodyChanged) BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',NEW.messageId,'body',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_message_receipt " +
                "AFTER UPDATE ON messages WHEN $guard AND ($receiptChanged) BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('receipts',NEW.messageId,'receipt',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_message_delete " +
                "AFTER DELETE ON messages WHEN $guard BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',OLD.messageId,'delete',$now); END")
            createDeviceReactionCaptureTriggers(db)
        }

        private fun createDeviceReactionCaptureTriggers(db: SupportSQLiteDatabase) {
            val guard = "(SELECT depth FROM device_sync_import_guard WHERE id=1)=0"
            val now = "CAST(strftime('%s','now') AS INTEGER)*1000"
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_reaction_insert " +
                "AFTER INSERT ON message_reactions WHEN $guard BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',NEW.targetMessageId,'body',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_reaction_update " +
                "AFTER UPDATE ON message_reactions WHEN $guard BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',NEW.targetMessageId,'body',$now); END")
            db.execSQL("CREATE TRIGGER IF NOT EXISTS device_sync_capture_reaction_delete " +
                "AFTER DELETE ON message_reactions WHEN $guard BEGIN " +
                "INSERT INTO device_sync_source_changes(topic,object_id,kind,changed_at_ms) " +
                "VALUES ('messages',OLD.targetMessageId,'body',$now); END")
        }

        /**
         * All migrations in a single array for DRY registration + validation.
         * RULE: When adding a new migration, append it here AND bump the @Database version.
         */
        private val ALL_MIGRATIONS = arrayOf(
            MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5,
            MIGRATION_5_6, MIGRATION_6_7, MIGRATION_7_8, MIGRATION_8_9,
            MIGRATION_9_10, MIGRATION_10_11, MIGRATION_11_12, MIGRATION_12_13,
            MIGRATION_13_14, MIGRATION_14_15, MIGRATION_15_16, MIGRATION_16_17,
            MIGRATION_17_18, MIGRATION_18_19, MIGRATION_19_20, MIGRATION_20_21,
            MIGRATION_21_22, MIGRATION_22_23, MIGRATION_23_24, MIGRATION_24_25,
            MIGRATION_25_26, MIGRATION_26_27, MIGRATION_27_28, MIGRATION_28_29,
            MIGRATION_29_30, MIGRATION_30_31, MIGRATION_31_32, MIGRATION_32_33,
            MIGRATION_33_34, MIGRATION_34_35, MIGRATION_35_36, MIGRATION_36_37,
            MIGRATION_37_38, MIGRATION_38_39, MIGRATION_39_40, MIGRATION_40_41,
            MIGRATION_41_42, MIGRATION_42_43, MIGRATION_43_44, MIGRATION_44_45,
            MIGRATION_45_46, MIGRATION_46_47, MIGRATION_47_48,
            MIGRATION_48_49, MIGRATION_49_50,
            MIGRATION_50_51, MIGRATION_51_52, MIGRATION_52_53, MIGRATION_53_54,
            MIGRATION_54_55, MIGRATION_55_56, MIGRATION_56_57, MIGRATION_57_58, MIGRATION_58_59,
            MIGRATION_59_60, MIGRATION_60_61, MIGRATION_61_62, MIGRATION_62_63,
            MIGRATION_63_64, MIGRATION_64_65, MIGRATION_65_66, MIGRATION_66_67,
            MIGRATION_67_68, MIGRATION_68_69, MIGRATION_69_70
        )

        /**
         * Validate that ALL_MIGRATIONS covers every version hop from 1→DB_VERSION.
         * Throws IllegalStateException if any gap exists. Runs once at build time.
         * This would have caught the 18→19 gap.
         */
        private fun validateMigrationChain(migrations: Array<out Migration>, dbVersion: Int) {
            val starts = migrations.map { it.startVersion }.toSet()
            for (v in 1 until dbVersion) {
                check(starts.contains(v)) {
                    "MIGRATION GAP: No migration from version $v → ${v + 1}! " +
                    "Add MIGRATION_${v}_${v + 1} and append it to ALL_MIGRATIONS."
                }
            }
            check(migrations.size == dbVersion - 1) {
                "MIGRATION COUNT: Expected ${dbVersion - 1}, got ${migrations.size}. " +
                "Check for duplicates or missing entries in ALL_MIGRATIONS."
            }
            Log.i(TAG, "Migration chain OK: ${migrations.size} migrations, versions 1→$dbVersion")
        }

        /**
         * Get database instance
         * @param context Application context
         * @param passphrase Encryption passphrase (should be derived from KeyManager)
         *
         * SECURITY: The passphrase will be zeroized after database initialization
         */
        fun getInstance(context: Context, passphrase: ByteArray): SecureLegionDatabase {
            // Double-checked locking to prevent race conditions
            val currentInstance = INSTANCE
            if (currentInstance != null) {
                // SECURITY: Zeroize passphrase even if instance already exists
                java.util.Arrays.fill(passphrase, 0.toByte())
                return currentInstance
            }

            return synchronized(this) {
                // Check again inside synchronized block
                val newInstance = INSTANCE
                if (newInstance != null) {
                    // SECURITY: Zeroize passphrase if instance was created by another thread
                    java.util.Arrays.fill(passphrase, 0.toByte())
                    newInstance
                } else {
                    try {
                        val instance = buildDatabase(context, passphrase)
                        INSTANCE = instance
                        // Initialize PendingPingStore DAO eagerly so it's ready before
                        // MessageRetryWorker or any sendPingForMessage() call.
                        // Previously deferred to TorService.onTorReady(), allowing a race
                        // where store() silently dropped signers (Scenario C).
                        if (!PendingPingStore.isInitialized) {
                            PendingPingStore.dao = instance.pendingPingDao()
                            Log.i(TAG, "PendingPingStore DAO initialized at DB creation")
                        }
                        instance
                    } finally {
                        // SECURITY: Always zeroize passphrase after use
                        java.util.Arrays.fill(passphrase, 0.toByte())
                    }
                }
            }
        }

        /**
         * Clear database instance (call after wipe)
         */
        fun clearInstance() {
            synchronized(this) {
                INSTANCE?.close()
                INSTANCE = null
                Log.i(TAG, "Database instance cleared")
            }
        }

        /**
         * Build encrypted database with SQLCipher
         */
        private fun buildDatabase(context: Context, passphrase: ByteArray): SecureLegionDatabase {
            Log.i(TAG, "Building encrypted database with SQLCipher")

            // Initialize SQLCipher native library
            System.loadLibrary("sqlcipher")

            // Create SQLCipher factory with passphrase
            val factory = SupportOpenHelperFactory(passphrase)

            return try {
                Room.databaseBuilder(
                    context.applicationContext,
                    SecureLegionDatabase::class.java,
                    DATABASE_NAME
                )
                    .openHelperFactory(factory)
                    .addMigrations(*ALL_MIGRATIONS.also { validateMigrationChain(it, 70) })
                    .addCallback(object : RoomDatabase.Callback() {
                        override fun onCreate(db: SupportSQLiteDatabase) {
                            super.onCreate(db)
                            createDeviceSyncTables(db)
                            DeviceChatDeliveryStore.createTables(db)
                            Log.i(TAG, "Database created")

                        try {
                            // Enable secure deletion (must use query() with SQLCipher)
                            var cursor = db.query("PRAGMA secure_delete = ON")
                            try {
                                if (cursor.moveToFirst()) {
                                    Log.i(TAG, "Secure delete: ${cursor.getString(0)}")
                                }
                            } finally {
                                cursor.close()
                            }

                            // Set journal mode
                            cursor = db.query("PRAGMA journal_mode = DELETE")
                            try {
                                if (cursor.moveToFirst()) {
                                    val mode = cursor.getString(0)
                                    Log.i(TAG, "Journal mode: $mode")
                                }
                            } finally {
                                cursor.close()
                            }

                            Log.i(TAG, "Security PRAGMAs applied successfully")
                        } catch (e: Exception) {
                            Log.e(TAG, "Failed to apply PRAGMAs", e)
                            throw e // Re-throw to see the actual error
                        }
                    }

                    override fun onOpen(db: SupportSQLiteDatabase) {
                        super.onOpen(db)
                        createDeviceReactionCaptureTriggers(db)

                        // Emergency CursorWindow protection: nuke oversized inline blobs.
                        // Break-glass recovery for legacy rows with multi-MB base64 data.
                        // Primary defense is LITE_COLS in MessageDao (CASE/NULL AS in queries).
                        // New images are stored as files (not inline base64), so this only
                        // fires for legacy data from before the file-based storage fix.
                        // Threshold 1.8MB: matches LITE_COLS CASE threshold.
                        try {
                            db.execSQL("""
                                UPDATE messages SET attachmentData = NULL
                                WHERE attachmentData IS NOT NULL AND length(attachmentData) > 1800000
                            """.trimIndent())
                            db.execSQL("""
                                UPDATE messages SET encryptedPayload = NULL
                                WHERE encryptedPayload IS NOT NULL AND length(encryptedPayload) > 1800000
                            """.trimIndent())
                        } catch (e: Exception) {
                            Log.e(TAG, "Failed to clean oversized blobs", e)
                        }

                        Log.i(TAG, "Database opened (blob cleanup applied)")
                    }
                })
                .build()
            } catch (e: Exception) {
                // If database creation fails (e.g., corrupted file), delete it and try again
                Log.e(TAG, "Failed to open database, attempting recovery", e)

                if (e.message?.contains("file is not a database") == true ||
                    e.message?.contains("not a database") == true ||
                    e.message?.contains("file is encrypted") == true) {

                    Log.w(TAG, "Detected corrupted database file, attempting secure deletion before recreating")

                    // Securely delete corrupted database files
                    try {
                        val dbPath = context.getDatabasePath(DATABASE_NAME)
                        if (dbPath.exists()) {
                            com.securelegion.utils.SecureWipe.secureDeleteFile(dbPath)
                            Log.i(TAG, "Securely deleted corrupted database file")
                        }

                        // Securely delete associated files
                        val dbJournal = context.getDatabasePath("$DATABASE_NAME-journal")
                        if (dbJournal.exists()) {
                            com.securelegion.utils.SecureWipe.secureDeleteFile(dbJournal)
                        }

                        val dbWal = context.getDatabasePath("$DATABASE_NAME-wal")
                        if (dbWal.exists()) {
                            com.securelegion.utils.SecureWipe.secureDeleteFile(dbWal)
                        }

                        val dbShm = context.getDatabasePath("$DATABASE_NAME-shm")
                        if (dbShm.exists()) {
                            com.securelegion.utils.SecureWipe.secureDeleteFile(dbShm)
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "Secure deletion failed, using simple delete as fallback", e)
                        // Fallback to simple delete if secure wipe fails
                        context.getDatabasePath(DATABASE_NAME).delete()
                        context.getDatabasePath("$DATABASE_NAME-journal").delete()
                        context.getDatabasePath("$DATABASE_NAME-wal").delete()
                        context.getDatabasePath("$DATABASE_NAME-shm").delete()
                    }

                    // Try creating database again
                    Log.i(TAG, "Attempting to create fresh database")
                    return Room.databaseBuilder(
                        context.applicationContext,
                        SecureLegionDatabase::class.java,
                        DATABASE_NAME
                    )
                        .openHelperFactory(SupportOpenHelperFactory(passphrase))
                        .addMigrations(*ALL_MIGRATIONS)
                        .addCallback(object : RoomDatabase.Callback() {
                            override fun onCreate(db: SupportSQLiteDatabase) {
                                super.onCreate(db)
                                createDeviceSyncTables(db)
                                DeviceChatDeliveryStore.createTables(db)
                                Log.i(TAG, "Database created after recovery")
                            }
                        })
                        .build()
                } else {
                    // Unknown error, rethrow
                    throw e
                }
            }
        }

        /**
         * Close and clear instance (for testing or account wipe)
         */
        fun closeDatabase() {
            synchronized(this) {
                INSTANCE?.close()
                INSTANCE = null
                Log.i(TAG, "Database closed")
            }
        }

        /**
         * Verify database encryption
         * @return true if database is encrypted
         */
        fun isDatabaseEncrypted(context: Context): Boolean {
            try {
                val dbFile = context.getDatabasePath(DATABASE_NAME)
                if (!dbFile.exists()) {
                    Log.d(TAG, "Database file does not exist yet")
                    return false
                }

                // Try to open database without passphrase (should fail if encrypted)
                SQLiteDatabase.openOrCreateDatabase(
                    dbFile,
                    ByteArray(0), // Empty passphrase - will fail if database is encrypted
                    null,
                    null
                ).close()

                Log.e(TAG, "WARNING: Database is NOT encrypted!")
                return false
            } catch (e: Exception) {
                // Exception expected if database is encrypted
                Log.i(TAG, "Database encryption verified")
                return true
            }
        }

        /**
         * Delete database file (for testing or account wipe)
         */
        fun deleteDatabase(context: Context): Boolean {
            closeDatabase()
            val dbFile = context.getDatabasePath(DATABASE_NAME)
            val deleted = dbFile.delete()
            if (deleted) {
                Log.i(TAG, "Database file deleted")
            } else {
                Log.w(TAG, "Failed to delete database file")
            }
            return deleted
        }
    }
}
