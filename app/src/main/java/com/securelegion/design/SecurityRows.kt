package com.securelegion.design

import android.content.Context
import android.content.Intent
import android.view.View
import android.view.WindowManager
import android.widget.EditText
import android.widget.LinearLayout
import androidx.appcompat.widget.SwitchCompat
import androidx.lifecycle.lifecycleScope
import com.securelegion.*
import com.securelegion.crypto.KeyManager
import com.securelegion.privacy.AppGuard
import com.securelegion.utils.GlassBottomSheetDialog
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.*

internal class SecurityRows(private val owner: SecurityModeActivity) {
    private val style = Design(owner)
    private val prefs = owner.getSharedPreferences("security_prefs", Context.MODE_PRIVATE)
    private val keys = KeyManager.getInstance(owner)
    private val password: SwitchCompat
    private val change: LinearLayout

    init {
        val page = SettingsPage(owner, "Security", 0, design = style)
        password = style.settingSwitch(View.NO_ID)
        page.item(View.NO_ID, R.drawable.ic_settings_key, "Password Lock", toggle = password)
            .setOnClickListener { password.performClick() }
        change = page.item(R.id.devicePasswordItem, R.drawable.ic_settings_key,
            "Change Password", labelId = R.id.devicePasswordLabel)
        page.toggle(R.id.biometricSwitch, R.drawable.ic_settings_fingerprint, "Biometric Unlock",
            rowId = R.id.biometricItem)
        page.toggle(R.id.autoWipeSwitch, R.drawable.ic_warning, "Wipe on 10 failed logins",
            "Includes local Vault files", R.id.autoWipeItem)
        val privacy = style.settingSwitch(View.NO_ID)
        page.item(View.NO_ID, R.drawable.ic_settings_privacy, "Screen Privacy",
            "Block screenshots and sharing of chats. Vault and recent apps stay protected.", privacy)
            .setOnClickListener { if (privacy.isEnabled) privacy.performClick() }
        page.item(R.id.autoLockItem, R.drawable.ic_timer, "Auto-Lock", noteId = R.id.autoLockStatus)
        page.item(R.id.duressPinItem, R.drawable.ic_settings_duress, "Duress PIN")
        page.item(R.id.messageEncryptionItem, R.drawable.ic_lock, owner.getString(R.string.pqe_title),
            "Check encryption by contact", labelId = R.id.messageEncryptionLabel)
        page.item(R.id.qrSettingsItem, R.drawable.ic_qr_code, "QR code settings",
            "Expiry time and scan limit")
        privacy.isChecked = prefs.getBoolean(AppGuard.SCREEN_PRIVACY,true)
        if (android.os.Build.VERSION.SDK_INT < 33) {
            privacy.isChecked = true
            privacy.isEnabled = false
        }
        privacy.setOnClickListener {
            prefs.edit().putBoolean(AppGuard.SCREEN_PRIVACY,privacy.isChecked).apply()
        }
        password.setOnClickListener {
            val enabled = keys.hasUserDefinedPassword()
            password.isChecked = enabled
            if (enabled) confirmRemoval() else owner.startActivity(Intent(owner,DevicePasswordActivity::class.java))
        }
        refresh()
    }

    fun refresh() {
        password.isChecked = keys.hasUserDefinedPassword()
        change.visibility = if (password.isChecked) View.VISIBLE else View.GONE
    }

    private fun confirmRemoval() = with(style) {
        val sheet = GlassBottomSheetDialog(owner)
        val input = secretInput("Current password")
        val body = column().apply {
            background = shape(panel,24)
            setPadding(d(20),d(18),d(20),d(32))
            line(row().apply {
                flex(text("Remove password?",22,true))
                addView(action("Cancel") { sheet.dismiss() })
            },0)
            line(text("Enter your current password to turn off Password Lock.",15,false,muted))
            line(input)
        }
        val submit = action("Turn off Password Lock", true) {}
        body.line(submit)
        val epoch = AppGuard.generation
        submit.setOnClickListener {
            val value = input.text.toString()
            input.text.clear()
            if (value.isEmpty()) { input.error = "Enter your current password"; return@setOnClickListener }
            submit.isEnabled = false
            owner.lifecycleScope.launch {
                try {
                    val ok = withContext(Dispatchers.IO) { keys.verifyDevicePassword(value) }
                    if (epoch != AppGuard.generation || !sheet.isShowing) return@launch
                    if (!ok) { input.error = "Incorrect password"; return@launch }
                    sheet.setCancelable(false)
                    val changed = withContext(Dispatchers.IO) {
                        keys.rewrapSeed(value, keys.generateSystemPasswordPublic(), false)
                    }
                    if (!changed) error("Password removal failed")
                    refresh()
                    sheet.dismiss()
                    ThemedToast.show(owner,"Password Lock turned off")
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { input.error = "Unable to change protection" }
                finally { submit.isEnabled = true; sheet.setCancelable(true) }
            }
        }
        sheet.setContentView(body)
        sheet.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        sheet.setOnDismissListener { input.text.clear(); refresh() }
        sheet.show()
        input.requestFocus()
    }
}

internal fun Design.secretInput(title: String, numeric: Boolean = false) = EditText(ctx).apply {
    hint = title
    isSaveEnabled = false
    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    setSingleLine()
    inputType = if (numeric) android.text.InputType.TYPE_CLASS_NUMBER or android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD
        else android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
    textSize = 16f
    background = shape(canvas,14,0x557B8795)
    setTextColor(ink)
    setHintTextColor(muted)
    setPadding(d(16),d(14),d(16),d(14))
    minHeight = d(54)
}
