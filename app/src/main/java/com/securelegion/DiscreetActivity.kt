package com.securelegion

import android.content.Intent
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.*
import androidx.activity.addCallback
import androidx.lifecycle.lifecycleScope
import com.securelegion.design.*
import com.securelegion.privacy.AppGuard
import com.securelegion.privacy.Discreet
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.*

class DiscreetActivity : BaseActivity() {
    private val design by lazy { Design(this) }
    private var childPage = false
    private var clearPin: (() -> Unit)? = null
    private var busy = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (BuildConfig.APPLICATION_ID != "com.securelegion.fdroid.pqtest") { finish(); return }
        onBackPressedDispatcher.addCallback(this) {
            if (!busy) { if (childPage) showOptions() else finish() }
        }
        if (intent.getBooleanExtra("fromIconPicker",false) && !Discreet.active(this)) setup() else showOptions()
    }

    private fun Design.art(size: Int) = ImageView(ctx).apply {
        setImageResource(R.drawable.secure_calculator)
        background = shape(Color.BLACK,size / 4)
        clipToOutline = true
    }

    private fun showOptions(): Unit = with(design) {
        clearPin?.invoke()
        clearPin = null
        childPage = false
        val on = Discreet.active(ctx)
        val body = page(this@DiscreetActivity,"Discreet Mode")
        val hero = row().apply {
            background = gradient(0xFF11151D.toInt(),glow,26).apply { setStroke(d(1),0x20FFFFFF) }
            setPadding(d(19),d(20),d(18),d(20))
        }
        val info = column()
        info.line(text(if (on) "●  ON" else "●  OFF",12,true,if (on) accent else 0xFFB9BEC8.toInt()),0)
        info.line(text("Calculator",27,true,Color.WHITE),8)
        info.line(text(if (on) "Lock now to try your PIN. Enter six digits, then tap =." else
            "A working calculator appears when you open the app.",15,false,0xFFC9CED4.toInt()),7)
        info.addView(action(if (on) "▶  Preview only" else "▶  Preview") {
            startActivity(Intent(ctx,CalculatorActivity::class.java).putExtra("preview",true))
        }.apply {
            background = shape(androidx.core.graphics.ColorUtils.setAlphaComponent(accent,28),25)
            setTextColor(accent)
            textSize = 14f
        },LinearLayout.LayoutParams(-2,d(48)).apply { topMargin = d(13) })
        hero.flex(info)
        val size = if (resources.configuration.screenWidthDp < 370) 76 else 92
        hero.addView(art(size).apply { rotation = 10f },LinearLayout.LayoutParams(d(size),d(size)).apply { marginStart = d(10) })
        body.line(hero,0)
        fun detail(iconId: Int,title: String,description: String,link: (() -> Unit)? = null) {
            val group = row()
            group.addView(ImageView(ctx).apply {
                setImageResource(iconId)
                setColorFilter(highlight)
                setPadding(d(9),d(9),d(9),d(9))
                background = shape(androidx.core.graphics.ColorUtils.setAlphaComponent(highlight,23),19)
            },d(38),d(38))
            group.flex(column().apply {
                line(text(title,16,true),0)
                line(text(description,13,false,muted),5)
            },12)
            if (link != null) {
                group.background = shape(panel,20)
                group.setPadding(d(12),d(14),d(14),d(14))
                group.addView(text("›",24,true,muted))
                group.isFocusable = true
                group.setOnClickListener { link() }
            }
            body.line(group,18)
        }
        if (!on) {
            detail(R.drawable.ic_lock,"Enter your PIN, then tap =","Your usual app lock or device verification comes next.")
            detail(R.drawable.ic_bell_muted,"Quiet by default","Alerts and badges stay off. You can allow generic alerts later.")
            detail(R.drawable.ic_clock,"Recover access","Hold AC for two seconds to verify your identity.")
        } else {
            val settings = column().apply {
                background = shape(panel,20)
                setPadding(d(16),d(10),d(16),d(10))
            }
            settings.line(androidx.appcompat.widget.SwitchCompat(ctx).apply {
                text = "Generic alerts"
                textSize = 16f
                setTextColor(ink)
                isChecked = Discreet.generic(ctx)
                isSaveEnabled = false
                minHeight = d(48)
                setOnClickListener { Discreet.alerts(ctx,isChecked) }
            },0)
            settings.line(text("When on, alerts say “New activity”. Android may still show the app name, icon and required service notices.",13,false,muted),4)
            settings.line(action("Change calculator PIN") { setup() })
            body.line(settings,16)
        }
        detail(R.drawable.ic_qr_code,"Home Screen Setup","Choose the launcher icon and app name.") { guide() }
        if (on) {
            body.line(text("Forgot your PIN? Hold AC for two seconds to verify your identity. You can set a new PIN here.",14,false,muted))
            body.line(action("Turn off Discreet Mode") {
                AppGuard.verify(this@DiscreetActivity,"Turn off Discreet Mode") {
                    runCatching { Discreet.disable(ctx) }.onSuccess { showOptions() }
                        .onFailure { ThemedToast.show(ctx,"Couldn’t change protection") }
                }
            }.apply { setTextColor(if (dark) 0xFFFF7474.toInt() else 0xFFAD2222.toInt()) })
        }
        val root = body.parent.parent as LinearLayout
        root.addView(action(if (on) "Lock now" else "Set up calculator PIN",true) {
            if (on) AppGuard.lock(this@DiscreetActivity) else setup()
        },LinearLayout.LayoutParams(-1,-2).apply { setMargins(d(20),d(10),d(20),d(14)) })
    }

    private fun guide(): Unit = with(design) {
        childPage = true
        val body = page(this@DiscreetActivity,"Home Screen Setup",back = ::showOptions)
        body.addView(art(82),LinearLayout.LayoutParams(d(82),d(82)).apply { gravity = Gravity.CENTER; topMargin = d(18) })
        body.line(text("Calculator",20,true).apply { gravity = Gravity.CENTER })
        body.line(text("Choose Calculator for the launcher icon and name. Secure remains identifiable in Android Settings. Discreet Mode keeps the regular sign-in checks.",15,false,muted))
        body.line(action("App icon and name",true) { startActivity(Intent(ctx,AppIconActivity::class.java)) },20)
        body.line(text("Switch back anytime",19,true),26)
        body.line(text("Select Secure PQ Test in Appearance or turn off Discreet Mode to restore the shield.",14,false,muted))
    }

    private fun setup(): Unit = with(design) {
        childPage = true
        val body = page(this@DiscreetActivity,"Calculator PIN",back = { if (!busy) showOptions() })
        val compact = resources.configuration.screenHeightDp < 700
        val iconSize = d(if (compact) 42 else 54)
        body.addView(ImageView(ctx).apply {
            setImageResource(R.drawable.ic_lock)
            setColorFilter(highlight)
            background = shape(androidx.core.graphics.ColorUtils.setAlphaComponent(highlight,26),28)
            setPadding(iconSize/4,iconSize/4,iconSize/4,iconSize/4)
        },LinearLayout.LayoutParams(iconSize,iconSize).apply { gravity = Gravity.CENTER; topMargin = d(if (compact) 4 else 38) })
        val title = text("",26,true).apply { gravity = Gravity.CENTER; accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        val note = text("",16,false,muted).apply { gravity = Gravity.CENTER; minLines = 2 }
        body.line(title,if (compact) 10 else 20)
        body.line(note,12)
        val dots = row().apply { gravity = Gravity.CENTER }
        repeat(6) {
            dots.addView(View(ctx),LinearLayout.LayoutParams(d(15),d(15)).apply { setMargins(d(9),0,d(9),0) })
        }
        body.line(dots,if (compact) 14 else 26)
        var first: String? = null
        val digits = StringBuilder()
        fun refresh(message: String? = null) {
            title.text = if (first == null) "Choose a PIN" else "Confirm your PIN"
            note.text = message ?: if (first == null) "Choose six digits different from your other codes."
                else "Enter the same six digits again. On the calculator, tap = after your PIN."
            for (i in 0..5) dots.getChildAt(i).background = shape(if (i < digits.length) highlight else 0xFF62666D.toInt(),9)
            dots.contentDescription = "${digits.length} of 6 digits entered"
        }
        fun wipe() {
            first = null
            for (i in digits.indices) digits.setCharAt(i,0.toChar())
            digits.clear()
        }
        clearPin = { wipe(); refresh() }
        fun accept(value: String) {
            if (busy) return
            if (value == "⌫") {
                if (digits.isNotEmpty()) digits.deleteCharAt(digits.lastIndex)
            } else digits.append(value)
            if (digits.length != 6) { refresh(); return }
            if (first == null) {
                first = digits.toString()
                digits.clear()
                refresh()
                return
            }
            val candidate = digits.toString()
            val matches = first == candidate
            wipe()
            if (!matches) { refresh("PINs didn’t match. Choose a PIN again."); return }
            refresh("Verify your identity to save the PIN.")
            busy = true
            AppGuard.verify(this@DiscreetActivity,"Confirm calculator setup",{ busy = false; refresh() }) {
                val epoch = AppGuard.generation
                lifecycleScope.launch {
                    try {
                        withContext(Dispatchers.IO) { Discreet.enable(ctx,candidate,epoch) }
                        if (epoch == AppGuard.generation) {
                            if (intent.getBooleanExtra("fromIconPicker",false)) {
                                startActivity(Intent(ctx,AppIconActivity::class.java).putExtra("chooseCalculator",true))
                                finish()
                            } else showOptions()
                        }
                    } catch (_: IllegalArgumentException) { refresh("Choose a PIN different from your password and distress PIN.") }
                    catch (_: Exception) { refresh("Couldn’t save the PIN. Try again.") }
                    finally { busy = false }
                }
            }
        }
        val pad = column()
        val side = d(minOf(78,((resources.configuration.screenHeightDp - 315)/4 - 10).coerceAtLeast(54),
            (resources.configuration.screenWidthDp*.21f).toInt()))
        for (r in 0..3) {
            val line = row().apply { gravity = Gravity.CENTER }
            for (c in 0..2) {
                val key = listOf("1","2","3","4","5","6","7","8","9","","0","⌫")[r*3+c]
                val button = when (key) {
                    "" -> Space(ctx)
                    "⌫" -> icon(android.R.drawable.ic_input_delete,"Delete digit",ink) { accept(key) }.apply {
                        background = null
                        setPadding(side/3,side/3,side/3,side/3)
                    }
                    else -> action(key) { accept(key) }.apply {
                        background = shape(panel,45)
                        setPadding(0,0,0,0)
                        textSize = 29f
                        typeface = android.graphics.Typeface.DEFAULT
                    }
                }
                line.addView(button,LinearLayout.LayoutParams(side,side).apply { setMargins(d(7),0,d(7),0) })
            }
            pad.line(line,if (compact) 7 else 12)
        }
        body.line(pad,if (compact) 12 else 46)
        refresh()
    }

    override fun onStop() {
        clearPin?.invoke()
        super.onStop()
    }
}
