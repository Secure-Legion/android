package com.securelegion

import com.securelegion.design.SettingsPage
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.EditText
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.securelegion.crypto.KeyManager
import com.securelegion.utils.PasswordValidator
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class DevicePasswordActivity : AppCompatActivity() {

    private lateinit var keyManager: KeyManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        keyManager = KeyManager.getInstance(this)
        val hasPassword = keyManager.hasUserDefinedPassword()
        val title = if (hasPassword) "Change Password" else "Set Password"
        val page = SettingsPage(this, title, R.drawable.ic_settings_key)
        val fields = page.card()
        if (hasPassword) {
            page.field(fields, R.id.currentPasswordInput, "Current password", "Enter current password")
        }
        page.field(fields, R.id.newPasswordInput, "New password", "Enter new password")
        page.field(fields, R.id.confirmPasswordInput, "Confirm password", "Repeat new password")
        page.button(R.id.changePasswordButton, title, primary = true)
        setupChangePasswordButton()
        if (hasPassword) {
            page.button(R.id.removePasswordButton, "Remove Password", danger = true)
            setupRemovePasswordButton()
        }
    }

    private fun setupChangePasswordButton() {
        findViewById<View>(R.id.changePasswordButton).setOnClickListener {
            val currentPassword = findViewById<EditText>(R.id.currentPasswordInput)?.text?.toString().orEmpty()
            val newPassword = findViewById<EditText>(R.id.newPasswordInput).text.toString()
            val confirmPassword = findViewById<EditText>(R.id.confirmPasswordInput).text.toString()

            val hasUserPassword = keyManager.hasUserDefinedPassword()

            if (hasUserPassword && currentPassword.isEmpty()) {
                ThemedToast.show(this, "Please enter your current password")
                return@setOnClickListener
            }

            if (newPassword.isEmpty() || confirmPassword.isEmpty()) {
                ThemedToast.show(this, "Please fill in all fields")
                return@setOnClickListener
            }

            if (newPassword != confirmPassword) {
                ThemedToast.show(this, "New passwords do not match")
                return@setOnClickListener
            }

            // Validate password complexity
            if (com.securelegion.privacy.Discreet.collides(this, newPassword)) {
                ThemedToast.show(this, "Choose a different password")
                return@setOnClickListener
            }
            val validation = PasswordValidator.validate(newPassword)
            if (!validation.isValid) {
                ThemedToast.showLong(this, validation.errorMessage ?: "Invalid password")
                return@setOnClickListener
            }

            if (
                DuressPinActivity.isDuressPinSet(this) &&
                DuressPinActivity.verifyDuressPin(this, newPassword)
            ) {
                ThemedToast.showLong(this, "Unlock password must be different from your duress PIN")
                return@setOnClickListener
            }

            // Disable button while changing password
            findViewById<View>(R.id.changePasswordButton).isEnabled = false

            lifecycleScope.launch {
                try {
                    Log.i("DevicePassword", "Attempting to change device password")

                    // Determine old password: if user has no user-defined password, get the system password
                    val oldPassword = if (hasUserPassword) {
                        // Verify current password is correct
                        val isCurrentPasswordValid = withContext(Dispatchers.IO) {
                            keyManager.verifyDevicePassword(currentPassword)
                        }
                        if (!isCurrentPasswordValid) {
                            withContext(Dispatchers.Main) {
                                ThemedToast.show(this@DevicePasswordActivity, "Current password is incorrect")
                                findViewById<View>(R.id.changePasswordButton).isEnabled = true
                            }
                            return@launch
                        }
                        currentPassword
                    } else {
                        // No user-defined password — use system password as old password
                        withContext(Dispatchers.IO) {
                            keyManager.getSystemPassword()
                        } ?: throw Exception("Cannot retrieve system password")
                    }

                    // Re-wrap seed with new password
                    withContext(Dispatchers.IO) {
                        if (!keyManager.rewrapSeed(oldPassword, newPassword, isNewUserDefined = true)) {
                            throw Exception("Failed to re-wrap seed with new password")
                        }
                    }

                    Log.i("DevicePassword", "Password changed successfully")

                    withContext(Dispatchers.Main) {
                        ThemedToast.show(this@DevicePasswordActivity, "Password changed successfully!")

                        // Clear input fields
                        findViewById<EditText>(R.id.currentPasswordInput)?.text?.clear()
                        findViewById<EditText>(R.id.newPasswordInput).setText("")
                        findViewById<EditText>(R.id.confirmPasswordInput).setText("")

                        findViewById<View>(R.id.changePasswordButton).isEnabled = true
                        finish()
                    }

                } catch (e: Exception) {
                    Log.e("DevicePassword", "Failed to change password", e)
                    withContext(Dispatchers.Main) {
                        ThemedToast.showLong(this@DevicePasswordActivity, "Failed to change password: ${e.message}")
                        findViewById<View>(R.id.changePasswordButton).isEnabled = true
                    }
                }
            }
        }
    }

    private fun setupRemovePasswordButton() {
        findViewById<View>(R.id.removePasswordButton).setOnClickListener {
            val currentPassword = findViewById<EditText>(R.id.currentPasswordInput).text.toString()
            if (currentPassword.isEmpty()) {
                ThemedToast.show(this, "Enter current password to confirm")
                return@setOnClickListener
            }
            if (!keyManager.verifyDevicePassword(currentPassword)) {
                ThemedToast.show(this, "Incorrect password")
                return@setOnClickListener
            }

            // Disable button while removing password
            findViewById<View>(R.id.removePasswordButton).isEnabled = false

            lifecycleScope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val newSystemPassword = keyManager.generateSystemPasswordPublic()
                        if (!keyManager.rewrapSeed(currentPassword, newSystemPassword, isNewUserDefined = false)) {
                            throw Exception("Failed to remove password")
                        }
                    }
                    ThemedToast.show(this@DevicePasswordActivity, "Password removed")
                    finish()
                } catch (e: Exception) {
                    Log.e("DevicePassword", "Failed to remove password", e)
                    withContext(Dispatchers.Main) {
                        ThemedToast.show(this@DevicePasswordActivity, "Failed: ${e.message}")
                        findViewById<View>(R.id.removePasswordButton).isEnabled = true
                    }
                }
            }
        }
    }

    override fun onStop() {
        for (id in intArrayOf(R.id.currentPasswordInput, R.id.newPasswordInput, R.id.confirmPasswordInput)) {
            findViewById<EditText>(id)?.text?.clear()
        }
        super.onStop()
    }
}
