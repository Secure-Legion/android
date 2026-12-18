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
    private val change = owner.findViewById<View>(R.id.devicePasswordItem)
    private val host = change.parent as LinearLayout
    private val prefs = owner.getSharedPreferences("security_prefs",Context.MODE_PRIVATE)
    private val password = SwitchCompat(owner)
    private val privacy = SwitchCompat(owner)
    private val keys = KeyManager.getInstance(owner)

    init {
        fun insert(label: String, note: String, toggle: SwitchCompat, index: Int) = with(style) {
            val row = row().apply {
                background = shape(panel,18,0x447A899A)
                setPadding(d(18),d(16),d(12),d(16))
                flex(column().apply {
                    line(text(label,16,true),0)
                    if (note.isNotEmpty()) line(text(note,13,false,muted),5)
                })
                toggle.contentDescription = label
                toggle.minHeight = d(48)
                toggle.isSaveEnabled = false
                addView(toggle)
                setOnClickListener { toggle.performClick() }
            }
            host.addView(row,index,LinearLayout.LayoutParams(-1,-2).apply { bottomMargin = d(12) })
        }
        insert("Password Lock","",password,0)
        insert("Screen Privacy","Block screenshots and sharing of chats. Vault and recent apps stay protected.",privacy,
            host.indexOfChild(owner.findViewById(R.id.autoLockItem)))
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
