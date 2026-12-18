package com.securelegion.database

import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class DeviceChatPqeEvidenceTest {
    @Test fun disposableEvidenceCases() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val name = "pqe-fixture-" + UUID.randomUUID()
        System.loadLibrary("sqlcipher")
        val config = SupportSQLiteOpenHelper.Configuration.builder(app).name(name)
            .callback(object : SupportSQLiteOpenHelper.Callback(1) {
                override fun onCreate(db: SupportSQLiteDatabase) = Unit
                override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = error("Fresh DB required")
            }).build()
        try {
            SupportOpenHelperFactory(ByteArray(32) { 51 }).create(config).use {
                val db = it.writableDatabase
                db.beginTransaction()
                try { runEvidenceCases(db) } finally { db.endTransaction() }
            }
        } finally {
            app.deleteDatabase(name)
        }
    }
}
