package com.securelegion

import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.securelegion.database.SecureLegionDatabase
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class HybridMigrationDeviceTest {
    @Test fun encryptedV70RollbackReopenAndRepeat() {
        val runner = InstrumentationRegistry.getInstrumentation()
        val app = runner.targetContext
        val name = "migration-test-" + UUID.randomUUID()
        System.loadLibrary("sqlcipher")
        fun factory() = SupportOpenHelperFactory(ByteArray(32) { 51 })
        try {
            val config = SupportSQLiteOpenHelper.Configuration.builder(app).name(name)
                .callback(object : SupportSQLiteOpenHelper.Callback(70) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        // DDL captured from the Room 70 release open delegate before rebuilding.
                        runner.context.assets.open("room-v70.sql").bufferedReader().useLines { lines ->
                            lines.forEach { db.execSQL(it) }
                        }
                        db.execSQL("""INSERT INTO contacts(id,displayName,solanaAddress,publicKeyBase64,
                            x25519PublicKeyBase64,friendRequestOnion,addedTimestamp,lastContactTimestamp,
                            trustLevel,isDistressContact,isBlocked,friendshipStatus,needsTapSync,isPinned)
                            VALUES(7,'test','a','ed','x','fr',1,2,0,0,0,'CONFIRMED',0,0)""")
                        db.execSQL("INSERT INTO contact_key_chains VALUES(5,7,'old','send','recv',42,90,1,2)")
                        db.execSQL("INSERT INTO skipped_message_keys VALUES('7_3',7,3,x'0123',4)")
                        db.execSQL("""INSERT INTO pending_friend_requests(id,recipientOnion,phase,direction,
                            needsRetry,isCompleted,isFailed,nextRetryAt,retryCount,createdAt,leaseExpiresAt,
                            phase2PayloadBase64) VALUES(8,'fr',2,'outgoing',1,0,0,100,3,5,0,'queued')""")
                    }
                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = error("unexpected")
                }).build()
            factory().create(config).use { helper ->
                val db = helper.writableDatabase
                db.beginTransaction()
                try {
                    SecureLegionDatabase.MIGRATION_70_71.migrate(db)
                    db.execSQL("UPDATE contact_key_chains SET sendCounter=0")
                    // Simulate interruption before commit.
                } finally { db.endTransaction() }
                db.query("SELECT * FROM contact_key_chains").use { assertEquals(-1, it.getColumnIndex("hybridState")) }
            }
            repeat(2) {
                val room = Room.databaseBuilder(app, SecureLegionDatabase::class.java, name).openHelperFactory(factory())
                    .addMigrations(SecureLegionDatabase.MIGRATION_70_71).build()
                try {
                        val db = room.openHelper.writableDatabase
                        assertEquals(71, db.version)
                        SecureLegionDatabase.MIGRATION_70_71.migrate(db)
                        db.query("""SELECT id FROM contact_key_chains WHERE id=5 AND contactId=7 AND
                            rootKeyBase64='old' AND sendChainKeyBase64='send' AND receiveChainKeyBase64='recv'
                            AND sendCounter=42 AND receiveCounter=90 AND hybridState=0
                            AND exchangeFingerprint IS NULL AND authenticatedPeerGeneration IS NULL""").use {
                            assertEquals(1, it.count)
                        }
                        db.query("SELECT id FROM skipped_message_keys WHERE contactId=7 AND messageKey=x'0123'").use {
                            assertEquals(1, it.count)
                        }
                        db.query("SELECT id FROM pending_friend_requests WHERE id=8 AND phase2PayloadBase64='queued' AND retryCount=3").use {
                            assertEquals(1, it.count)
                        }
                        db.query("PRAGMA foreign_key_check").use { assertEquals(0, it.count) }
                } finally { room.close() }
            }
        } finally { app.deleteDatabase(name) }
    }
}
