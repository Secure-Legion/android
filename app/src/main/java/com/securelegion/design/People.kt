package com.securelegion.design

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Color
import android.text.TextUtils
import android.util.AttributeSet
import android.view.*
import android.view.accessibility.AccessibilityManager
import android.widget.*
import androidx.core.view.isVisible
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.securelegion.MainActivity
import com.securelegion.R
import com.securelegion.adapters.ContactAdapter
import com.securelegion.models.Contact
import com.securelegion.views.AvatarView
import com.securelegion.views.dp
import java.text.Normalizer
import kotlin.math.abs

/** Swipe once to advance one identity, regardless of swipe speed or the number of columns. */
class ContactDeck(context: Context, attrs: AttributeSet?) : FrameLayout(context,attrs) {
    var advance: (Int) -> Unit = {}
    private var startX = 0f
    private var startY = 0f
    private fun vertical(e: MotionEvent, distance: Int): Boolean {
        val dy = abs(e.y-startY)
        return dy > context.dp(distance) && dy > abs(e.x-startX)
    }
    override fun onInterceptTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> { startX = event.x; startY = event.y }
            MotionEvent.ACTION_MOVE -> return vertical(event,15)
        }
        return false
    }
    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_UP && vertical(event,24)) {
            advance(if (event.y < startY) 1 else -1)
        }
        return true
    }
}

internal class People(private val owner: MainActivity, private val open: (Contact) -> Unit) {
    private val style = Design(owner)
    private val prefs = owner.getSharedPreferences("app_settings",Context.MODE_PRIVATE)
    private val list = owner.findViewById<RecyclerView>(R.id.contactsList)
    private val deck = owner.findViewById<ContactDeck>(R.id.spotlight)
    private val index = owner.findViewById<LinearLayout>(R.id.letterIndex)
    private val panel = owner.findViewById<View>(R.id.peoplePanel)
    private val mode = owner.findViewById<View>(R.id.peopleMode)
    private var rows = emptyList<Contact>()
    private var lead = 0
    private var useList = prefs.getBoolean("accessible_people",false)
    private var query = ""
    private val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ#"
    private var sections = emptyMap<Char,Int>()
    private fun label(c: Contact) = c.nickname?.takeIf { it.isNotBlank() } ?: c.name.removePrefix("@")
    private val marks = Regex("\\p{M}+")
    private fun sortName(c: Contact) = Normalizer.normalize(label(c).trimStart('@',' '),Normalizer.Form.NFD)
        .replace(marks,"").uppercase()
    private fun letter(c: Contact) = sortName(c).firstOrNull()?.takeIf { it in 'A'..'Z' } ?: '#'

    init {
        list.layoutManager = LinearLayoutManager(owner)
        mode.setOnClickListener {
            useList = !useList
            prefs.edit().putBoolean("accessible_people",useList).apply()
            render()
        }
        panel.addOnLayoutChangeListener { _, l,t,r,b,ol,ot,or,ob ->
            if (r-l != or-ol || b-t != ob-ot) panel.post { render() }
        }
        deck.advance = { direction -> moveTo(lead+direction) }
        for (ch in alphabet) {
            val mark = style.text(ch.toString(),14,true).apply {
                gravity = Gravity.CENTER
                isSingleLine = true
                setAutoSizeTextTypeUniformWithConfiguration(8,14,1,android.util.TypedValue.COMPLEX_UNIT_DIP)
            }
            index.addView(mark,LinearLayout.LayoutParams(style.d(24),0,1f).apply { gravity = Gravity.CENTER_HORIZONTAL })
        }
        index.setOnTouchListener { view, event ->
            if (event.actionMasked == MotionEvent.ACTION_MOVE || event.actionMasked == MotionEvent.ACTION_DOWN) {
                val i = (event.y * alphabet.length / view.height.coerceAtLeast(1)).toInt().coerceIn(alphabet.indices)
                sections[alphabet[i]]?.let { moveTo(it) }
            }
            if (event.actionMasked == MotionEvent.ACTION_UP) view.performClick()
            true
        }
    }

    fun show(contacts: List<Contact>, query: String) {
        val found = contacts.filter { label(it).contains(query,true) || it.name.contains(query,true) }
            .sortedWith(compareBy<Contact> { letter(it) == '#' }.thenBy { sortName(it) }.thenBy { it.id })
        if (found == rows && query == this.query && (list.isVisible || deck.isVisible) && found.isNotEmpty()) return
        val previous = if (this.query == query) rows.getOrNull(lead)?.id else null
        this.query = query
        rows = found
        lead = rows.indexOfFirst { it.id == previous }.coerceAtLeast(0)
        sections = buildMap {
            rows.forEachIndexed { i, contact -> putIfAbsent(letter(contact),i) }
        }
        render()
    }

    private fun render() {
        if (!panel.isVisible || panel.height <= 0) return
        val config = owner.resources.configuration
        val accessible = owner.getSystemService(AccessibilityManager::class.java).isTouchExplorationEnabled
        val cards = !useList && !accessible && panel.height >= style.d(340) &&
            panel.width >= style.d(300) && config.fontScale <= 1.3f
        val empty = rows.isEmpty()
        owner.findViewById<View>(R.id.emptyContactsState).isVisible = empty
        owner.findViewById<TextView>(R.id.peopleEmptyTitle).text = if (query.isBlank()) "No contacts yet" else "No matches"
        owner.findViewById<TextView>(R.id.peopleEmptyHint).text = if (query.isBlank()) "Tap + to add a friend." else "Try a different name."
        list.isVisible = !empty && !cards
        deck.isVisible = !empty && cards
        index.isVisible = deck.isVisible
        if (list.isVisible) list.adapter = ContactAdapter(rows,open) else list.adapter = null
        if (deck.isVisible) drawCards(false) else deck.removeAllViews()
    }

    private fun moveTo(newLead: Int) {
        if (newLead == lead || newLead !in rows.indices) return
        lead = newLead
        drawCards(true)
    }

    private fun drawCards(animate: Boolean) = with(style) {
        val width = this@People.panel.width - d(54)
        val gap = d(7)
        val height = (this@People.panel.height - gap*2)/3
        val half = (width-gap)/2
        val previous = (0 until deck.childCount).associate {
            val v = deck.getChildAt(it)
            v.tag to android.graphics.Rect(v.left,v.top,v.right,v.bottom)
        }
        deck.removeAllViews()
        rows.subList(lead,minOf(lead+5,rows.size)).forEachIndexed { slot, person ->
            val hero = slot == 0
            val x = d(10) + if (slot == 2 || slot == 4) half+gap else 0
            val y = (slot+1)/2*(height+gap)
            val w = if (hero) width else half
            val view = card(person,slot,w,height)
            deck.addView(view,FrameLayout.LayoutParams(w,height).apply { leftMargin = x; topMargin = y })
            if (animate && ValueAnimator.areAnimatorsEnabled()) {
                val old = previous[person.id]
                if (old == null) view.alpha = 0f else {
                    view.translationX = old.exactCenterX()-x-w/2f
                    view.translationY = old.exactCenterY()-y-height/2f
                    view.scaleX = (old.width().toFloat()/w).coerceIn(.7f,1.25f)
                }
                view.animate().translationX(0f).translationY(0f).scaleX(1f).alpha(1f)
                    .setDuration(420).setInterpolator(android.view.animation.PathInterpolator(.2f,0f,0f,1f)).start()
            }
        }
        deck.getChildAt(0)?.bringToFront()
        alphabet.forEachIndexed { i,ch ->
            val current = letter(rows[lead]) == ch
            (index.getChildAt(i) as TextView).apply {
                background = if (current) shape(accent,8) else null
                setTextColor(if (current) Color.BLACK else ink)
                alpha = if (ch in sections) 1f else .32f
            }
        }
    }

    private fun card(c: Contact, slot: Int, w: Int, h: Int) = with(style) {
        val large = slot == 0
        val color = if (large && lime) Color.BLACK else Color.WHITE
        val area = h - d(25)
        val size = minOf((w*.43f).toInt(),(area * if (large) .66f else .44f).toInt())
        val container = column().apply {
            tag = c.id
            isFocusable = true
            contentDescription = label(c) + ", @" + c.name.removePrefix("@")
            setOnClickListener { open(c) }
            addView(text(letter(c).toString(),17,true).apply { setPadding(d(8),0,0,0) },-1,d(25))
        }
        val surface = if (large) row() else column().apply { gravity = Gravity.CENTER }
        surface.background = ContourPanel(style,29,slot)
        val pad = d(if (large) 24 else 10)
        surface.setPadding(pad,0,pad,0)
        surface.addView(AvatarView(owner).apply {
            setName(label(c).take(1))
            if (!c.profilePhotoBase64.isNullOrBlank()) setPhotoBase64(c.profilePhotoBase64)
        },size,size)
        val small = area < d(135)
        val labels = column().apply {
            addView(text(label(c),if (large) 24 else if (small) 16 else 19,true,color).apply {
                maxLines = if (large || small || area < d(165)) 1 else 2
                ellipsize = TextUtils.TruncateAt.END
            })
            addView(text("@" + c.name.removePrefix("@"),if (large) 17 else if (small) 12 else 14,false,color).apply {
                maxLines = 1
                ellipsize = TextUtils.TruncateAt.END
            })
        }
        if (large) surface.flex(labels,16) else surface.addView(labels,LinearLayout.LayoutParams(-2,-2).apply { topMargin = d(5) })
        container.addView(surface,-1,area)
        container
    }
}
