package com.securelegion

import android.content.Context
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat

class BridgeActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_bridge)

        if (intent.getBooleanExtra("FROM_SPLASH", false)) {
            findViewById<View>(R.id.bottomNav).visibility = View.GONE
        } else {
            BottomNavigationHelper.setupBottomNavigation(this)
        }
        val testnet = findViewById<SwitchCompat>(R.id.testnetSwitch)
        testnet.isChecked = isTestnetEnabled(this)
        findViewById<View>(R.id.backButton).setOnClickListener { finish() }
        findViewById<View>(R.id.saveButton).setOnClickListener {
            getSharedPreferences("tor_settings", MODE_PRIVATE).edit()
                .putBoolean("testnet_mode", testnet.isChecked).apply()
            finish()
        }
    }

    companion object {
        /**
         * Check if testnet mode is enabled
         * Call this from other activities to determine which network to use
         */
        fun isTestnetEnabled(context: Context): Boolean {
            val prefs = context.getSharedPreferences("tor_settings", Context.MODE_PRIVATE)
            return prefs.getBoolean("testnet_mode", false)
        }
    }
}
