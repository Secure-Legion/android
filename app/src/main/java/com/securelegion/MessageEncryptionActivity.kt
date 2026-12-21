package com.securelegion

import com.securelegion.design.Design
import com.securelegion.design.ContourPanel
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ProgressBar
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.securelegion.database.dao.DirectReport
import com.securelegion.database.dao.DirectSession
import com.securelegion.database.dao.DirectStatus
import com.securelegion.views.*

class MessageEncryptionActivity : BaseActivity() {
    private val style by lazy { Design(this) }
    private val report = ReportAdapter()
    private val observer = DirectSessionObserver(this, null, report::render)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_message_encryption)
        findViewById<View>(R.id.header).background = ContourPanel(style, 30)
        findViewById<android.widget.TextView>(R.id.reportTitle).setTextColor(style.onContour)
        for (id in listOf(R.id.backButton, R.id.refreshEncryption)) {
            findViewById<ImageView>(id).apply {
                background = style.shape(0x22777777, 24)
                imageTintList = android.content.res.ColorStateList.valueOf(style.onContour)
                setPadding(dp(12), dp(12), dp(12), dp(12))
            }
        }
        findViewById<View>(R.id.backButton).setOnClickListener { finish() }
        findViewById<View>(R.id.refreshEncryption).setOnClickListener { observer.retry() }
        findViewById<RecyclerView>(R.id.sessionReport).apply {
            layoutManager = LinearLayoutManager(context)
            itemAnimator = null
            adapter = report
        }
        observer.start()
    }

    private fun column() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }

    private fun LinearLayout.line(view: View, top: Int = 0) {
        addView(view, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(top) })
    }

    private fun LinearLayout.heading(label: Int, top: Int = 0) {
        line(sessionText(18, true).apply { setText(label); isAccessibilityHeading = true }, top)
    }

    private fun LinearLayout.summary(data: DirectReport) {
        heading(R.string.pqe_direct)
        val vertical = resources.configuration.fontScale > 1.25f || resources.configuration.screenWidthDp < 355
        val counts = LinearLayout(context).apply {
            orientation = if (vertical) LinearLayout.VERTICAL else LinearLayout.HORIZONTAL
            setPadding(dp(6), dp(16), dp(6), dp(16))
            background = style.shape(style.panel, 22)
        }
        fun count(number: Int, label: Int, status: DirectStatus) {
            val cell = column().apply {
                gravity = Gravity.CENTER
                if (vertical) orientation = LinearLayout.HORIZONTAL
                isScreenReaderFocusable = true
                addView(sessionText(26, true, status.textColor).apply {
                    text = number.toString()
                    gravity = Gravity.CENTER
                })
                addView(sessionText(14).apply {
                    setText(label)
                    gravity = Gravity.CENTER
                    if (vertical) setPadding(dp(12), 0, 0, 0)
                })
            }
            counts.addView(cell, if (vertical) LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
                else LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        }
        count(data.verified, R.string.pqe_count_verified, DirectStatus.VERIFIED)
        count(data.awaiting, R.string.pqe_count_awaiting, DirectStatus.AWAITING)
        count(data.unknown, R.string.pqe_count_unknown, DirectStatus.UNKNOWN)
        line(counts, 12)
        if (data.pending > 0) line(sessionText(14, true).apply {
            text = resources.getString(R.string.pqe_pending_total, data.pending)
        }, 12)
        line(sessionText(14, color = R.color.pqe_neutral_text).apply { setText(R.string.pqe_scope) }, 14)
        heading(R.string.pqe_contacts, 22)
        if (data.contacts.isEmpty()) line(sessionText(15).apply { setText(R.string.pqe_no_contacts) }, 14)
    }

    private fun LinearLayout.contactRow(item: DirectSession, expanded: Boolean, toggle: () -> Unit) {
        val card = column().apply {
            setPadding(dp(14), dp(16), dp(14), dp(16))
            background = style.shape(style.panel, 22)
            isFocusable = true
            isScreenReaderFocusable = true
            setOnClickListener { toggle() }
        }
        val status = item.status
        val label = when (status) {
            DirectStatus.VERIFIED -> R.string.pqe_row_verified
            DirectStatus.AWAITING -> R.string.pqe_row_awaiting
            else -> status.title
        }
        val row = LinearLayout(context).apply { gravity = Gravity.CENTER_VERTICAL }
        row.addView(SessionMark(context).apply { this.status = status }, dp(34), dp(34))
        row.addView(column().apply {
            setPadding(dp(14), 0, dp(6), 0)
            line(sessionText(17, true).apply { text = item.name })
            item.handle?.let { line(sessionText(14, color = R.color.pqe_neutral_text).apply { text = it }, 2) }
            line(sessionText(15, color = status.textColor).apply { setText(label) }, 4)
            if (item.pending) line(sessionText(14, true).apply { setText(R.string.pqe_pending) }, 4)
        }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
        row.addView(ImageView(context).apply {
            setImageResource(R.drawable.ic_chevron_down)
            setColorFilter(getColor(R.color.pqe_neutral_text))
            rotation = if (expanded) 180f else 0f
        }, dp(18), dp(18))
        card.line(row)
        if (expanded) {
            card.line(sessionText(14, color = R.color.text_settings).apply { setText(status.detail(item.deviceSession)) }, 14)
            if (item.pending) card.line(sessionText(14).apply { setText(R.string.pqe_pending_detail) }, 10)
        }
        line(card, 12)
    }

    private class Holder(val container: LinearLayout) : RecyclerView.ViewHolder(container)

    private inner class ReportAdapter : RecyclerView.Adapter<Holder>() {
        private var current: SessionRead = SessionRead.Hidden
        private val expanded = mutableSetOf<Long>()

        fun render(read: SessionRead) {
            current = read
            if (read !is SessionRead.Ready) expanded.clear()
            notifyDataSetChanged()
        }

        override fun getItemCount() = when (val state = current) {
            SessionRead.Hidden -> 0
            is SessionRead.Ready -> 1 + state.report.contacts.size
            else -> 1
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int) = Holder(column().apply {
            layoutParams = RecyclerView.LayoutParams(MATCH_PARENT, WRAP_CONTENT)
        })

        override fun onBindViewHolder(holder: Holder, position: Int) = with(holder.container) {
            removeAllViews()
            when (val state = current) {
                SessionRead.Loading -> addView(ProgressBar(context).apply {
                    contentDescription = getString(R.string.pqe_loading)
                }, LinearLayout.LayoutParams(dp(36), dp(36)).apply { gravity = Gravity.CENTER })
                SessionRead.Unavailable -> {
                    heading(R.string.pqe_unavailable)
                    line(sessionText(15).apply { setText(R.string.pqe_unavailable_detail) }, 12)
                    line(sessionAction(R.string.pqe_retry, R.color.pqe_awaiting_text, observer::retry), 16)
                }
                is SessionRead.Ready -> if (position == 0) summary(state.report) else {
                    val item = state.report.contacts[position - 1]
                    contactRow(item, item.contactId in expanded) {
                        val index = holder.bindingAdapterPosition
                        if (index > 0) {
                            if (!expanded.add(item.contactId)) expanded.remove(item.contactId)
                            notifyItemChanged(index)
                        }
                    }
                }
                SessionRead.Hidden, is SessionRead.Linked -> Unit
            }
        }
    }
}
