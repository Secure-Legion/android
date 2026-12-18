package com.securelegion

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.*
import com.securelegion.design.*
import com.securelegion.privacy.Discreet

class PremiumActivity : BaseActivity() {
    private var status: TextView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (BuildConfig.APPLICATION_ID != "com.securelegion.fdroid.pqtest") {
            setContentView(R.layout.activity_premium)
            findViewById<View>(R.id.backButton).setOnClickListener { finish() }
            return
        }
        with(Design(this)) {
            val body = page(this@PremiumActivity,"Premium",R.drawable.ic_crown)
            fun feature(title: String, detail: String, calculator: Boolean, destination: Class<*>) {
                val card = row().apply {
                    val end = if (lime) 0xFF151A12.toInt() else 0xFF10161F.toInt()
                    background = if (calculator) gradient(glow,end,20).apply {
                        setStroke(d(1),androidx.core.graphics.ColorUtils.setAlphaComponent(accent,66))
                    } else shape(end,20,0x24FFFFFF)
                    setPadding(d(17),d(17),d(14),d(17))
                    isFocusable = true
                    setOnClickListener { startActivity(Intent(ctx,destination)) }
                }
                val mark = ImageView(ctx).apply {
                    if (calculator) {
                        setImageResource(R.drawable.secure_calculator)
                        background = shape(Color.BLACK,15)
                        clipToOutline = true
                    } else {
                        setImageResource(R.drawable.ic_lock)
                        setPadding(d(14),d(14),d(14),d(14))
                        setColorFilter(Color.WHITE)
                        background = shape(0xFF13202B.toInt(),27,0x7756A3B4)
                    }
                }
                card.addView(mark,d(53),d(53))
                val description = text(detail,14,false,0xFFB8C4CE.toInt())
                if (calculator) status = description
                card.flex(column().apply {
                    line(text(title,18,true,Color.WHITE),0)
                    line(description,4)
                },14)
                card.addView(ImageView(ctx).apply {
                    setImageResource(R.drawable.ic_chevron_right)
                    setColorFilter(if (calculator) accent else 0xFFB8C4CE.toInt())
                },d(18),d(18))
                body.line(card,if (calculator) 2 else 16)
            }
            feature("Discreet Mode","Open to a working calculator",true,DiscreetActivity::class.java)
            feature("Secure Vault","Private photos and files on this device",false,LibraryActivity::class.java)
            fun upcoming(title: String, explanation: String, icon: View) {
                val box = column().apply {
                    background = shape(panel,14,if (dark) 0x22FFFFFF else 0x1A000000)
                    setPadding(d(16),d(14),d(16),d(14))
                }
                val titleLine = row().apply {
                    icon.background = shape(Color.BLACK,18)
                    addView(icon,d(36),d(36))
                    flex(text(title,16,true),10)
                    addView(text("Coming Soon",11,true,0xFFFBAF42.toInt()).apply {
                        background = shape(Color.BLACK,8)
                        setPadding(d(9),d(5),d(9),d(5))
                    })
                }
                box.line(titleLine,0)
                box.line(text(explanation,13,false,muted).apply { setPadding(d(46),0,0,0) },8)
                body.line(box,16)
            }
            upcoming("Custom Username","Choose a unique handle for your profile",
                text("@",18,true,Color.WHITE).apply { gravity = Gravity.CENTER })
            upcoming("Advanced Settings","Fine-tune privacy, network, and security options",
                ImageView(ctx).apply {
                    setImageResource(R.drawable.ic_settings)
                    setColorFilter(Color.WHITE)
                    setPadding(d(8),d(8),d(8),d(8))
                })
            body.line(text("Original Vault",15,true,highlight).apply {
                gravity = Gravity.CENTER
                minHeight = d(48)
                isFocusable = true
                setOnClickListener { startActivity(Intent(ctx,VaultActivity::class.java)) }
            },18)
        }
    }

    override fun onResume() {
        super.onResume()
        status?.text = if (Discreet.active(this)) "Calculator is on" else "Open to a working calculator"
    }
}
