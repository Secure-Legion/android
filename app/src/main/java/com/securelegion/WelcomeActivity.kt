package com.securelegion

import android.content.Intent
import android.os.Bundle
import com.securelegion.design.welcomeSequence
import android.util.Log
import android.view.View
import android.view.WindowManager
import androidx.appcompat.app.AppCompatActivity

/**
 * Welcome screen for new users (no wallet exists)
 * Provides options to create a new account or import an existing one
 *
 * Security: This activity is separate from LockActivity to maintain
 * clear separation between authentication and onboarding flows
 */
class WelcomeActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Security: Prevent screenshots and screen recording
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        setContentView(R.layout.activity_welcome)

        setupClickListeners()
        welcomeSequence()
    }

    private fun setupClickListeners() {
        findViewById<View>(R.id.newAccountButton).setOnClickListener {
            Log.d("WelcomeActivity", "User selected 'Create New Account'")
            val intent = Intent(this, CreateAccountActivity::class.java)
            startActivity(intent)
        }
        findViewById<View>(R.id.linkExistingDeviceButton).setOnClickListener {
            startActivity(Intent(this, LinkDeviceActivity::class.java))
        }
        findViewById<View>(R.id.welcomeTerms).setOnClickListener {
            startActivity(Intent(this, TermsOfServiceActivity::class.java))
        }
        findViewById<View>(R.id.welcomePrivacy).setOnClickListener {
            startActivity(Intent(this, PrivacyPolicyActivity::class.java))
        }
        findViewById<View>(R.id.importText).setOnClickListener {
            startActivity(Intent(this, RestoreAccountActivity::class.java))
        }
    }
}
