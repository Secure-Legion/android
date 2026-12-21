package com.securelegion

import com.securelegion.design.SettingsPage
import android.os.Bundle

class PrivacyPolicyActivity : BaseActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val page = SettingsPage(this, "Privacy Policy", R.drawable.ic_shield)
        page.sections(R.layout.activity_privacy_policy)
    }
}
