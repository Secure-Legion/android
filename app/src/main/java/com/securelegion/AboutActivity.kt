package com.securelegion

import android.content.Intent
import android.os.Bundle
import android.widget.*
import android.view.Gravity
import com.securelegion.design.*

class AboutActivity : BaseActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        with(Design(this)) {
            val (body,hero) = section(this@AboutActivity,"About",0,centered = true)
            hero.gravity = Gravity.CENTER_HORIZONTAL
            hero.addView(ImageView(ctx).apply {
                setImageResource(R.drawable.secure_shield)
                setPadding(d(17),d(17),d(17),d(17))
                background = shape(android.graphics.Color.BLACK,24)
            },d(98),d(98))
            hero.line(text("Secure",32,false,onContour).apply { gravity = Gravity.CENTER })
            hero.line(text("End-to-end encrypted messaging over Tor",15,false,onContour).apply { gravity = Gravity.CENTER },4)
            hero.addView(text("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",14,true,onContour).apply {
                background = shape(0x22777777,24)
                setPadding(d(14),d(8),d(14),d(8))
            },LinearLayout.LayoutParams(-2,-2).apply { topMargin = d(14) })
            val links = column().apply { background = shape(panel,24) }
            fun link(title: String, image: Int, target: Class<*>) {
                links.line(row().apply {
                    setPadding(d(16),d(12),d(16),d(12))
                    minimumHeight = d(60)
                    addView(ImageView(ctx).apply {
                        setImageResource(image)
                        setColorFilter(highlight)
                    },d(22),d(22))
                    flex(text(title,16,true),14)
                    addView(text("›",24,false,muted))
                    isFocusable = true
                    setOnClickListener { startActivity(Intent(ctx,target)) }
                },0)
            }
            link("Terms of Service",R.drawable.ic_folder,TermsOfServiceActivity::class.java)
            link("Privacy Policy",R.drawable.ic_shield,PrivacyPolicyActivity::class.java)
            body.line(links,22)
        }
    }
}
