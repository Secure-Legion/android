package com.securelegion.privacy

import java.math.BigDecimal
import java.math.MathContext

/** Raw digits are temporary and only count for a standalone entry followed by equals. */
internal class Calculation {
    var display = "0"
        private set
    var expression = ""
        private set
    private var digits: String? = ""
    val isEmpty: Boolean get() = digits == "" && display == "0"
    private var saved: BigDecimal? = null
    private var operator: String? = null
    private var repeat: Pair<String,BigDecimal>? = null
    private var fresh = true
    private val precision = MathContext.DECIMAL64

    fun reset() {
        display = "0"
        expression = ""
        digits = ""
        saved = null
        operator = null
        repeat = null
        fresh = true
    }

    private fun show(value: BigDecimal) {
        val n = value.round(precision).stripTrailingZeros()
        display = if (n.scale() in -14..16) n.toPlainString() else n.toEngineeringString()
    }

    private fun apply(a: BigDecimal, op: String, b: BigDecimal) {
        expression = "${a.toPlainString()} $op ${b.toPlainString()}"
        show(when (op) {
            "+" -> a.add(b,precision)
            "−" -> a.subtract(b,precision)
            "×" -> a.multiply(b,precision)
            "÷" -> a.divide(b,precision)
            else -> error("Unknown operation")
        })
    }

    fun press(key: String): String? {
        if (key == "AC") { reset(); return null }
        if (display == "Error") reset()
        if (key.length == 1 && key[0] in '0'..'9') {
            if (fresh && operator == null) reset()
            if (!fresh && display.count { it.isDigit() } >= 16) return null
            // During standalone entry, show exactly what will be submitted, including every zero.
            if (operator == null) digits = digits?.plus(key)
            display = digits ?: if (fresh || display == "0") key else display + key
            fresh = false
            return null
        }
        val attempt = if (key == "=" && operator == null) digits?.takeIf { it.length == 6 } else null
        if (key != "⌫") digits = null
        try {
            val value = display.toBigDecimal()
            when (key) {
                "⌫" -> if (!fresh) {
                    digits = digits?.dropLast(1)
                    display = digits?.ifEmpty { "0" }
                        ?: display.dropLast(1).takeIf { it.toBigDecimalOrNull() != null } ?: "0"
                }
                "." -> {
                    if (fresh) display = "0"
                    if ('.' !in display) display += "."
                    fresh = false
                }
                "±" -> { show(-value); fresh = false }
                "%" -> {
                    val part = value.movePointLeft(2)
                    show(if (operator == "+" || operator == "−") saved!! * part else part)
                    fresh = false
                }
                "+","−","×","÷" -> {
                    if (!fresh && operator != null) apply(saved!!,operator!!,value)
                    saved = display.toBigDecimal()
                    expression = "$display $key"
                    operator = key
                    fresh = true
                    repeat = null
                }
                "=" -> {
                    if (operator != null) {
                        apply(saved!!,operator!!,value)
                        repeat = operator!! to value
                    } else if (repeat != null) {
                        repeat?.let { apply(value,it.first,it.second) }
                    } else show(value)
                    if (expression.isNotEmpty()) expression += " ="
                    fresh = true
                    saved = null
                    operator = null
                }
            }
        } catch (_: ArithmeticException) { reset(); display = "Error" }
        return attempt
    }

    companion object {
        fun delaySeconds(failures: Int) = when {
            failures < 5 -> 0
            failures >= 10 -> 900
            else -> 30 shl (failures - 5)
        }
    }
}
