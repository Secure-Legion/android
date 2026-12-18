package com.securelegion

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.*
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import com.securelegion.design.*
import com.securelegion.privacy.*
import com.securelegion.utils.SessionManager
import com.securelegion.utils.ThemedToast
import kotlinx.coroutines.*

class CalculatorActivity : AppCompatActivity() {
    private val calc = Calculation()
    private lateinit var result: TextView
    private lateinit var expression: TextView
    private var preview = false
    private var work: Job? = null
    private var held: Job? = null
    private var serial = 0L

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        preview = intent.getBooleanExtra("preview",false)
        if (!preview && !Discreet.active(this)) { finish(); return }
        if (!preview) SessionManager.setLocked(this)
        onBackPressedDispatcher.addCallback(this,object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() { if (preview) finish() else moveTaskToBack(true) }
        })
        with(Design(this)) {
            val landscape = resources.configuration.screenWidthDp > resources.configuration.screenHeightDp * 1.18
            val root = if (landscape) row() else column()
            root.gravity = Gravity.CENTER
            root.setBackgroundColor(0xFF0C0D10.toInt())
            root.setPadding(d(14),d(5),d(14),d(12))
            val display = column()
            if (landscape) root.addView(display,LinearLayout.LayoutParams(0,-1,1f))
            else root.addView(display,LinearLayout.LayoutParams(-1,0,1f))
            val top = row()
            if (preview) {
                top.addView(icon(R.drawable.ic_close,"Close preview",Color.WHITE) {
                    clearDisplay()
                    finish()
                },d(48),d(48))
            } else {
                top.addView(ImageView(ctx).apply {
                    setImageResource(R.drawable.secure_calculator)
                    background = shape(Color.BLACK,9)
                    clipToOutline = true
                },d(34),d(34))
            }
            top.flex(text(if (preview) "Calculator preview" else "Calculator",19,true,Color.WHITE).apply {
                maxLines = 1
                setAutoSizeTextTypeUniformWithConfiguration(12,19,1,android.util.TypedValue.COMPLEX_UNIT_SP)
            },10)
            top.addView(icon(android.R.drawable.ic_input_delete,"Backspace",Color.WHITE) { press("⌫") },d(48),d(48))
            display.line(top,0)
            expression = text("",24,false,0xFFA4A4AE.toInt()).apply {
                gravity = Gravity.BOTTOM or Gravity.END
                maxLines = 1
            }
            display.addView(expression,LinearLayout.LayoutParams(-1,0,0.8f))
            result = text("0",88,false,0xFF999BA2.toInt()).apply {
                isSaveEnabled = false
                gravity = Gravity.END or Gravity.CENTER_VERTICAL
                typeface = Typeface.create("sans-serif-light",Typeface.NORMAL)
                maxLines = 1
                setHorizontallyScrolling(false)
                setAutoSizeTextTypeUniformWithConfiguration(16,94,2,android.util.TypedValue.COMPLEX_UNIT_SP)
                importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            }
            display.addView(result,LinearLayout.LayoutParams(-1,0,1.3f))
            val pad = object : LinearLayout(ctx) {
                init { orientation = VERTICAL; gravity = Gravity.CENTER }
                override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                    val availableWidth = MeasureSpec.getSize(widthMeasureSpec)
                    val availableHeight = MeasureSpec.getSize(heightMeasureSpec)
                    val w = if (landscape) (availableWidth * .56f).toInt() else availableWidth
                    val h = if (landscape) availableHeight else (availableHeight * .66f).toInt()
                    val cell = minOf(w / 4,h / 5,d(122))
                    super.onMeasure(MeasureSpec.makeMeasureSpec(cell * 4,MeasureSpec.EXACTLY),
                        MeasureSpec.makeMeasureSpec(cell * 5,MeasureSpec.EXACTLY))
                }
            }
            root.addView(pad,LinearLayout.LayoutParams(-2,-2).apply { gravity = Gravity.CENTER })
            val keys = listOf("AC ± % ÷","7 8 9 ×","4 5 6 −","1 2 3 +","0 . =")
            keys.forEachIndexed { index, chars ->
                val line = row()
                for (key in chars.split(" ")) {
                    val operator = key in listOf("÷","×","−","+")
                    val button = action(key) {
                        root.performHapticFeedback(android.view.HapticFeedbackConstants.KEYBOARD_TAP)
                        press(key)
                    }.apply {
                        minHeight = 0
                        minWidth = 0
                        typeface = Typeface.DEFAULT
                        setPadding(0,0,0,0)
                        setAutoSizeTextTypeUniformWithConfiguration(16,if (key == "AC") 29 else 38,1,
                            android.util.TypedValue.COMPLEX_UNIT_SP)
                        val fill = when {
                            key == "=" -> accent
                            operator -> androidx.core.graphics.ColorUtils.blendARGB(Color.BLACK,accent,0.17f)
                            index == 0 -> 0xFF424244.toInt()
                            else -> 0xFF232325.toInt()
                        }
                        val states = android.graphics.drawable.StateListDrawable().apply {
                            addState(intArrayOf(android.R.attr.state_pressed),shape(
                                androidx.core.graphics.ColorUtils.blendARGB(fill,Color.WHITE,.28f),34))
                            addState(intArrayOf(),shape(fill,34))
                        }
                        background = android.graphics.drawable.RippleDrawable(
                            android.content.res.ColorStateList.valueOf(0x36FFFFFF),states,null)
                        setTextColor(when { operator -> accent; key == "=" -> Color.BLACK; else -> Color.WHITE })
                        if (key == "AC" && !preview) setOnTouchListener { _,event ->
                            when (event.actionMasked) {
                                android.view.MotionEvent.ACTION_DOWN -> {
                                    held?.cancel()
                                    held = lifecycleScope.launch { delay(2000); recover() }
                                }
                                android.view.MotionEvent.ACTION_UP, android.view.MotionEvent.ACTION_CANCEL -> held?.cancel()
                            }
                            false
                        }
                    }
                    line.addView(button,LinearLayout.LayoutParams(0,-1,if (key == "0") 2f else 1f).apply {
                        setMargins(d(5),d(5),d(5),d(5))
                    })
                }
                pad.addView(line,LinearLayout.LayoutParams(-1,0,1f))
            }
            setContentView(root)
        }
    }

    private fun press(key: String) {
        if (key == "AC") { clearDisplay(); return }
        val attempt = calc.press(key)
        render()
        if (attempt == null || preview || work?.isActive == true) return
        val epoch = AppGuard.generation
        val ticket = ++serial
        work = lifecycleScope.launch {
            val verified = withContext(Dispatchers.IO) { runCatching {
                Discreet.attempt(this@CalculatorActivity,attempt)
            }.getOrDefault(false) }
            if (verified && epoch == AppGuard.generation && serial == ticket &&
                lifecycle.currentState == Lifecycle.State.RESUMED) {
                calc.reset()
                render()
                if (AppGuard.protected(this@CalculatorActivity)) enter()
                else AppGuard.verify(this@CalculatorActivity,"Verify device owner") { enter() }
            }
        }
    }

    private fun enter() {
        AppGuard.allowRegularEntry()
        startActivity(Intent(this,LockActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
        })
    }

    private fun recover() {
        AppGuard.verify(this,"Verify device owner") {
            runCatching { Discreet.disable(this) }.onSuccess {
                ThemedToast.showLong(this,"Discreet Mode is off. Set a new PIN under Premium Features.")
                enter()
            }.onFailure { ThemedToast.show(this,"Could not change protection") }
        }
    }

    private fun render() {
        result.setTextColor(if (calc.isEmpty) 0xFF999BA2.toInt() else Color.WHITE)
        result.text = calc.display
        expression.text = calc.expression
    }

    internal fun clearDisplay() {
        serial++
        work?.cancel()
        held?.cancel()
        calc.reset()
        if (::result.isInitialized) render()
    }
}
