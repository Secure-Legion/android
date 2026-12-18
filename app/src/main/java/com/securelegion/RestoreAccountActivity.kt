package com.securelegion

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.LinearLayout
import androidx.core.widget.doAfterTextChanged
import com.securelegion.design.*
import android.view.View
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.securelegion.utils.RestoreSeedSession
import com.securelegion.utils.ThemedToast
import org.web3j.crypto.MnemonicUtils

class RestoreAccountActivity : AppCompatActivity() {

    private val words = mutableListOf<EditText>()
    private var distributing = false
    private lateinit var importButton: TextView
    private var handoffStarted = false

    // BIP39 word list for per-word validation (2048 standard English words)
    private val bip39Words: Set<String> by lazy {
        MnemonicUtils.getWords().toSet()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Security: Prevent screenshots and screen recording
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        setContentView(R.layout.activity_restore_account)

        RestoreSeedSession.clear()
        RestoreSeedSession.clearLegacyDiskCopy(this)

        initializeViews()
        setupClickListeners()
    }

    private fun initializeViews() {
        val style = Design(this)
        style.accountHeader(this,"Import account","Enter your 12 recovery words in order.")
        importButton = findViewById(R.id.importButton)
        importButton.background = style.shape(style.accent,30)
        findViewById<TextView>(R.id.seedDescriptionText).setTextColor(style.muted)
        val rows = findViewById<LinearLayout>(R.id.wordRows)
        repeat(6) {
            val row = style.row()
            repeat(2) { column ->
                val number = words.size + 1
                val input = EditText(this).apply {
                    hint = number.toString()
                    contentDescription = "Recovery word $number"
                    setTextColor(style.ink)
                    setHintTextColor(style.muted)
                    textSize = 16f
                    isSingleLine = true
                    isSaveEnabled = false
                    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
                    inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                    imeOptions = android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or
                        if (number == 12) android.view.inputmethod.EditorInfo.IME_ACTION_DONE
                        else android.view.inputmethod.EditorInfo.IME_ACTION_NEXT
                    minHeight = style.d(50)
                    setPadding(style.d(14),0,style.d(12),0)
                    background = style.shape(style.panel,16,0x40777777)
                    setOnFocusChangeListener { _,on ->
                        background = style.shape(style.panel,16,if (on) style.highlight else 0x40777777)
                    }
                    doAfterTextChanged { entry ->
                        if (distributing || entry.isNullOrEmpty()) return@doAfterTextChanged
                        val parts = entry.toString().trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
                        if (parts.size > 1 && (number != 1 || parts.size != 12)) {
                            error = "Paste all 12 words in the first field or enter one word here."
                            return@doAfterTextChanged
                        }
                        if (parts.size == 12) {
                            distributing = true
                            try { words.forEachIndexed { i,field -> field.setText(parts[i]) } }
                            finally { distributing = false }
                            words.last().requestFocus()
                        } else if (parts.size == 1 && entry.last().isWhitespace() && number < 12) {
                            words[number].requestFocus()
                        }
                    }
                }
                words.add(input)
                row.flex(input,if (column == 0) 0 else 10)
            }
            rows.line(row,8)
        }
    }

    private fun setupClickListeners() {
        // Back button
        findViewById<View>(R.id.backButton).setOnClickListener {
            RestoreSeedSession.clear()
            finish()
        }

        // Import button — validate seed, then go to CreateAccountActivity
        importButton.setOnClickListener {
            val seedPhrase = collectSeedPhrase()

            if (seedPhrase.isEmpty()) {
                ThemedToast.show(this, "Please enter all 12 seed words")
                return@setOnClickListener
            }

            val words = seedPhrase.split(" ")
            if (words.size != 12) {
                ThemedToast.show(this, "Need exactly 12 words (got ${words.size})")
                return@setOnClickListener
            }

            // Check each word individually and report which are invalid
            val invalidWords = mutableListOf<Int>()
            for (i in words.indices) {
                if (!bip39Words.contains(words[i])) {
                    invalidWords.add(i + 1)
                }
            }
            if (invalidWords.isNotEmpty()) {
                val wordNums = invalidWords.joinToString(", ") { "#$it" }
                ThemedToast.show(this, "Invalid word $wordNums — check spelling")
                return@setOnClickListener
            }

            // Validate full seed phrase checksum
            if (!MnemonicUtils.validateMnemonic(seedPhrase)) {
                ThemedToast.show(this, "Invalid seed phrase — checksum failed")
                return@setOnClickListener
            }

            // Keep the phrase only in this process. If Android kills the process,
            // the user must re-enter it instead of leaving a disk residue.
            RestoreSeedSession.put(seedPhrase)
            this.words.forEach { it.text.clear() }
            handoffStarted = true

            val intent = Intent(this, CreateAccountActivity::class.java)
            intent.putExtra("is_restore", true)
            intent.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            startActivity(intent)
            finish()
        }
    }

    private fun collectSeedPhrase(): String {
        val entries = words.map { it.text.toString().trim().lowercase() }
        if (entries.any { it.isBlank() || it.any(Char::isWhitespace) }) return ""
        return entries.joinToString(" ")
    }

    override fun onDestroy() {
        words.forEach { it.text.clear() }
        if (isFinishing && !handoffStarted) {
            RestoreSeedSession.clear()
        }
        super.onDestroy()
    }

}
