package com.securelegion

import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.LinearLayout
import android.widget.EditText
import android.widget.ImageView
import android.widget.FrameLayout
import com.securelegion.design.*
import androidx.core.view.children
import androidx.core.view.descendants
import androidx.core.widget.doAfterTextChanged
import android.widget.RadioButton
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.securelegion.design.DisplayMode
import androidx.appcompat.widget.SwitchCompat
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.securelegion.crypto.KeyManager
import com.securelegion.utils.BiometricAuthHelper
import com.securelegion.utils.ThemedToast

class SettingsActivity : BaseActivity() {

    private lateinit var biometricHelper: BiometricAuthHelper

    private var palette: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val design = Design(this)
        palette = design.palette
        val (body,hero) = design.section(this,"Settings",R.drawable.secure_shield)
        val search = EditText(this).apply {
            hint = "Search settings"
            background = design.shape(0x22777777,28)
            setTextColor(design.onContour)
            setHintTextColor(androidx.core.graphics.ColorUtils.setAlphaComponent(design.onContour,190))
            textSize = 15f
            isSingleLine = true
            minimumHeight = design.d(48)
            gravity = android.view.Gravity.CENTER_VERTICAL
            imeOptions = android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            setPadding(design.d(18),0,design.d(18),0)
            setCompoundDrawablesRelativeWithIntrinsicBounds(R.drawable.ic_search,0,0,0)
            compoundDrawablesRelative[0]?.mutate()?.setTint(design.onContour)
            compoundDrawablePadding = design.d(8)
        }
        hero.line(search,14)
        val rows = layoutInflater.inflate(R.layout.activity_settings,body,false) as LinearLayout
        body.line(rows,16)

        biometricHelper = BiometricAuthHelper(this)

        setupBottomNavigation()
        setupClickListeners()
        // Capture availability only after the flavor and device checks have run.
        val available = rows.children.filterIsInstance<LinearLayout>().filter { it.visibility == View.VISIBLE }.toList()
        for (row in available) with(design) {
            if (row.id == R.id.premiumFeaturesItem) {
                row.background = ContourPanel(design,24,1)
                row.minimumHeight = d(78)
                row.descendants.filterIsInstance<TextView>().forEach { it.setTextColor(android.graphics.Color.WHITE) }
                val crown = row.getChildAt(0) as ImageView
                crown.background = shape(accent,16)
                crown.setColorFilter(android.graphics.Color.BLACK)
                crown.setPadding(d(9),d(9),d(9),d(9))
                crown.layoutParams = crown.layoutParams.apply { width = d(42); height = d(42) }
            } else {
                val destructive = row.id == R.id.wipeAccountButton
                val tint = if (destructive) warning else highlight
                row.background = shape(if (destructive) canvas else panel,20)
                row.children.filterIsInstance<TextView>().forEach {
                    it.setTextColor(if (destructive) warning else ink)
                    it.typeface = resources.getFont(R.font.space_grotesk_bold)
                }
                val frames = row.children.filterIsInstance<FrameLayout>().toList()
                frames.firstOrNull()?.let { icon ->
                    icon.background = shape(androidx.core.graphics.ColorUtils.setAlphaComponent(tint, 22),14)
                    icon.layoutParams = icon.layoutParams.apply { width = d(36); height = d(36) }
                    (icon.getChildAt(0) as? ImageView)?.setColorFilter(tint)
                }
                if (frames.size > 1) {
                    val arrow = frames.last()
                    arrow.background = null
                    (arrow.getChildAt(0) as? ImageView)?.setColorFilter(if (destructive) warning else muted)
                    if (row.id == R.id.appearanceItem && resources.configuration.fontScale <= 1.2f &&
                        resources.configuration.screenWidthDp >= 355) {
                        row.addView(text(design.palette.replaceFirstChar { it.uppercase() }, 14, false, muted),
                            row.indexOfChild(arrow))
                    }
                }
            }
        }
        val empty = design.text("No matching settings",15,false,design.muted).apply { visibility = View.GONE }
        body.line(empty)
        search.doAfterTextChanged { value ->
            val query = value.toString().trim()
            for (row in available) {
                val match = row.descendants.filterIsInstance<TextView>().any { it.text.contains(query,ignoreCase = true) }
                row.visibility = if (query.isEmpty() || match) View.VISIBLE else View.GONE
            }
            empty.visibility = if (available.any { it.visibility == View.VISIBLE }) View.GONE else View.VISIBLE
        }
        // setupAutoWipeToggle() and setupBiometricToggle() moved to SecurityModeActivity
    }

    private fun setupClickListeners() {
        // Back Button
        findViewById<View>(R.id.backButton).setOnClickListener {
            finish()
        }

        // Premium Features
        findViewById<View>(R.id.premiumFeaturesItem)?.setOnClickListener {
            startActivity(Intent(this, PremiumActivity::class.java))
        }

        // Help
        findViewById<View>(R.id.helpItem)?.setOnClickListener {
            startActivity(Intent(this, HelpActivity::class.java))
        }

        // Duress PIN
        findViewById<View>(R.id.duressPinItem).setOnClickListener {
            startActivity(Intent(this, DuressPinActivity::class.java))
        }

        // Device Password
        findViewById<View>(R.id.devicePasswordItem).setOnClickListener {
            startActivity(Intent(this, DevicePasswordActivity::class.java))
        }

        // Notifications
        findViewById<View>(R.id.notificationsItem).setOnClickListener {
            startActivity(Intent(this, NotificationsActivity::class.java))
        }

        // About
        findViewById<View>(R.id.aboutItem).setOnClickListener {
            startActivity(Intent(this, AboutActivity::class.java))
        }

        // Wipe Account
        findViewById<View>(R.id.wipeAccountButton).setOnClickListener {
            startActivity(Intent(this, WipeAccountActivity::class.java))
        }

        // Communication Mode
        findViewById<View>(R.id.communicationModeItem).setOnClickListener {
            startActivity(Intent(this, CommunicationModeActivity::class.java))
        }

        // Developer (master flavor only)
        val developerItem = findViewById<View>(R.id.developerItem)
        if (BuildConfig.ENABLE_DEVELOPER_MENU) {
            developerItem.setOnClickListener {
                startActivity(Intent(this, DeveloperActivity::class.java))
            }
        } else {
            developerItem.visibility = View.GONE
        }

        // Security Mode (includes auto-lock timer)
        findViewById<View>(R.id.securityModeItem).setOnClickListener {
            startActivity(Intent(this, SecurityModeActivity::class.java))
        }

        // Tor Health
        findViewById<View>(R.id.torHealthItem).setOnClickListener {
            startActivity(Intent(this, TorHealthActivity::class.java))
        }

        // QR Code Settings
        findViewById<View>(R.id.qrSettingsItem).setOnClickListener {
            startActivity(Intent(this, QrSettingsActivity::class.java))
        }

        // Appearance
        findViewById<View>(R.id.appearanceItem).setOnClickListener {
            startActivity(Intent(this, AppearanceActivity::class.java))
        }

        // Devices
        findViewById<View>(R.id.devicesItem).setOnClickListener {
            startActivity(Intent(this, DevicesActivity::class.java))
        }
    }

    private fun setupAutoWipeToggle() {
        val autoWipeSwitch = findViewById<SwitchCompat>(R.id.autoWipeSwitch)
        val prefs = getSharedPreferences("security_prefs", MODE_PRIVATE)

        // Load saved state (default off)
        autoWipeSwitch.isChecked = prefs.getBoolean("auto_wipe_enabled", false)

        // Save state when toggled
        autoWipeSwitch.setOnCheckedChangeListener { _, isChecked ->
            prefs.edit().putBoolean("auto_wipe_enabled", isChecked).apply()

            // Reset failed attempts counter when toggling
            if (!isChecked) {
                prefs.edit().putInt("failed_password_attempts", 0).apply()
            }
        }
    }

    private fun setupBiometricToggle() {
        val biometricItem = findViewById<LinearLayout>(R.id.biometricItem)
        val biometricSwitch = findViewById<SwitchCompat>(R.id.biometricSwitch)

        // Check if biometric hardware is available
        when (biometricHelper.isBiometricAvailable()) {
            BiometricAuthHelper.BiometricStatus.AVAILABLE -> {
                // Show biometric toggle
                biometricItem.visibility = View.VISIBLE

                // Load current state
                val isCurrentlyEnabled = biometricHelper.isBiometricEnabled()
                biometricSwitch.isChecked = isCurrentlyEnabled

                // Handle toggle - prevent listener from firing during programmatic changes
                var isUserInteraction = true
                biometricSwitch.setOnCheckedChangeListener { _, isChecked ->
                    if (!isUserInteraction) return@setOnCheckedChangeListener

                    if (isChecked) {
                        // User wants to enable - show biometric prompt
                        enableBiometric()
                    } else {
                        // User wants to disable - just disable it
                        disableBiometric()
                    }
                }
            }
            BiometricAuthHelper.BiometricStatus.NONE_ENROLLED -> {
                // Show item but disabled
                biometricItem.visibility = View.VISIBLE
                biometricSwitch.isEnabled = false
                Log.d("SettingsActivity", "Biometric not enrolled - showing disabled toggle")
            }
            else -> {
                // Hide biometric option if no hardware
                biometricItem.visibility = View.GONE
                Log.d("SettingsActivity", "No biometric hardware - hiding toggle")
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (palette != Design.readPalette(this)) {
            recreate()
            return
        }
        // Refresh biometric toggle state when returning to settings
        refreshBiometricToggle()
        updatePasswordLabel()
    }

    private fun updatePasswordLabel() {
        val keyManager = KeyManager.getInstance(this)
        val label = findViewById<TextView>(R.id.devicePasswordLabel)
        if (keyManager.hasUserDefinedPassword()) {
            label?.text = "Change Password"
        } else {
            label?.text = "Set Password"
        }
    }

    private fun refreshBiometricToggle() {
        val biometricSwitch = findViewById<SwitchCompat>(R.id.biometricSwitch)
        val isEnabled = biometricHelper.isBiometricEnabled()

        // Update switch to match actual state (without triggering listener)
        biometricSwitch.setOnCheckedChangeListener(null)
        biometricSwitch.isChecked = isEnabled

        // Re-attach listener
        biometricSwitch.setOnCheckedChangeListener { _, isChecked ->
            if (isChecked) {
                enableBiometric()
            } else {
                disableBiometric()
            }
        }
    }

    private fun enableBiometric() {
        val biometricSwitch = findViewById<SwitchCompat>(R.id.biometricSwitch)

        try {
            val keyManager = KeyManager.getInstance(this)
            // Need the actual password (not hash) to derive the seed-wrapping key on unlock.
            // For system-generated passwords we can retrieve it; for user-defined passwords
            // the user must re-enter it (handled by Task 8 settings flow).
            val password = keyManager.getSystemPassword()

            if (password == null) {
                ThemedToast.show(this, "Please re-enter your password to enable biometric")
                biometricSwitch.isChecked = false
                return
            }

            biometricHelper.enableBiometric(
                password = password,
                activity = this,
                onSuccess = {
                    Log.i("SettingsActivity", "Biometric enabled successfully")
                    ThemedToast.show(this, "Biometric unlock enabled")
                },
                onError = { error ->
                    Log.e("SettingsActivity", "Failed to enable biometric: $error")
                    ThemedToast.showLong(this, "Failed to enable: $error")
                    biometricSwitch.isChecked = false
                }
            )
        } catch (e: Exception) {
            Log.e("SettingsActivity", "Error enabling biometric", e)
            ThemedToast.show(this, "Error: ${e.message}")
            biometricSwitch.isChecked = false
        }
    }

    private fun disableBiometric() {
        val biometricSwitch = findViewById<SwitchCompat>(R.id.biometricSwitch)

        try {
            biometricHelper.disableBiometric()
            Log.i("SettingsActivity", "Biometric disabled")
            ThemedToast.show(this, "Biometric unlock disabled")
        } catch (e: Exception) {
            Log.e("SettingsActivity", "Error disabling biometric", e)
            ThemedToast.show(this, "Error: ${e.message}")
            biometricSwitch.isChecked = true
        }
    }

    private fun setupBottomNavigation() {
        BottomNavigationHelper.setupBottomNavigation(this)
    }

    private fun showAppearanceSheet() {
        val sheetView = layoutInflater.inflate(R.layout.bottom_sheet_appearance, null)
        val dialog = BottomSheetDialog(this)
        dialog.setContentView(sheetView)

        val prefs = getSharedPreferences("app_settings", MODE_PRIVATE)
        val currentMode = DisplayMode.current(prefs)

        val radioDark = sheetView.findViewById<RadioButton>(R.id.radioDark)
        val radioLight = sheetView.findViewById<RadioButton>(R.id.radioLight)
        val radioSystem = sheetView.findViewById<RadioButton>(R.id.radioSystem)

        when (currentMode) {
            "dark" -> radioDark.isChecked = true
            "light" -> radioLight.isChecked = true
            "system" -> radioSystem.isChecked = true
        }

        fun applyTheme(mode: String) {
            DisplayMode.select(prefs, mode)
            dialog.dismiss()
        }

        sheetView.findViewById<View>(R.id.optionDark).setOnClickListener {
            radioDark.isChecked = true
            applyTheme("dark")
        }
        sheetView.findViewById<View>(R.id.optionLight).setOnClickListener {
            radioLight.isChecked = true
            applyTheme("light")
        }
        sheetView.findViewById<View>(R.id.optionSystem).setOnClickListener {
            radioSystem.isChecked = true
            applyTheme("system")
        }

        dialog.show()
    }

}
