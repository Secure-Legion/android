package com.securelegion

import com.securelegion.design.SettingsPage
import android.os.Bundle

class TermsOfServiceActivity : BaseActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val page = SettingsPage(this, "Terms of Service", R.drawable.ic_folder)
        page.sections(R.layout.activity_terms_of_service)
    }
}
