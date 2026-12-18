package com.securelegion.design

import android.app.Activity
import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.widget.*
import androidx.core.graphics.ColorUtils
import com.securelegion.R
import com.securelegion.views.AvatarView

internal fun Design.glyph(icon: Int, tint: Int, side: Int) = ctx.getDrawable(icon)!!.mutate().apply {
    setTint(tint)
    setBounds(0,0,d(side),d(side))
}

/** Profile and a contact share a card and typography, with separate action lists. */
internal class ProfilePanel(private val owner: Activity, private val own: Boolean) {
    private val style = Design(owner)
    private val panelInk = if (style.lime) Color.BLACK else Color.WHITE
    private val strip = owner.findViewById<LinearLayout>(R.id.portraitActions)
    private val compact = owner.resources.configuration.screenWidthDp < 365
    init {
        with(style) {
            owner.findViewById<View>(R.id.portraitPanel).background = ContourPanel(this,46)
            owner.findViewById<TextView>(R.id.portraitTitle).apply {
                text = if (own) "Profile" else ""
                setTextColor(panelInk)
            }
            for (id in listOf(R.id.backButton,R.id.settingsButton)) {
                owner.findViewById<ImageButton>(id).apply {
                    if (id == R.id.settingsButton && !own) {
                        setImageResource(R.drawable.ic_profile_more)
                        contentDescription = "Contact options"
                    }
                    setColorFilter(panelInk)
                    background = shape(ColorUtils.setAlphaComponent(panelInk,26),24)
                }
            }
            owner.findViewById<AvatarView>(R.id.profilePhotoAvatar).portraitRadius = .30f
            if (compact) owner.findViewById<View>(R.id.portraitFrame).apply {
                layoutParams = layoutParams.apply { width = d(92); height = d(92) }
            }
            owner.findViewById<TextView>(R.id.usernameText).setTextColor(panelInk)
            owner.findViewById<TextView>(R.id.editProfilePhotoButton).apply {
                setTextColor(panelInk)
                alpha = .85f
                setCompoundDrawablesRelative(glyph(R.drawable.ic_edit_pencil,panelInk,17),null,null,null)
            }
            if (own) {
                control(R.id.shareProfileQr,"Share profile",R.drawable.ic_profile_share,1f,true)
                control(R.id.scanProfileQr,"Scan QR",R.drawable.ic_qr_scanner,1f,false)
            } else {
                control(R.id.actionMessage,"Message",R.drawable.ic_nav_chat,1.12f,true)
                control(R.id.actionMute,"Mute",R.drawable.ic_bell,.88f,false)
                control(R.id.actionFav,"Favorite",R.drawable.ic_star_outline,1.12f,false)
            }
        }
    }

    private fun control(identifier: Int, label: String, icon: Int, weight: Float, primary: Boolean) = with(style) {
        val tint = if (!primary) panelInk else if (lime) accent else 0xFF051D1B.toInt()
        val bg = if (!primary) ColorUtils.setAlphaComponent(panelInk,26) else if (lime) Color.BLACK else accent
        val view = text(label,15,true,tint).apply {
            id = identifier
            isFocusable = true
            gravity = Gravity.CENTER
            maxLines = 1
            background = shape(bg,26)
            val side = if (own) 18 else if (compact) 14 else 16
            compoundDrawablePadding = d(if (compact) 3 else 5)
            setPadding(d(if (compact) 6 else 10),0,d(if (compact) 6 else 10),0)
            setCompoundDrawablesRelative(glyph(icon,tint,side),null,null,null)
            setAutoSizeTextTypeUniformWithConfiguration(10,16,1,android.util.TypedValue.COMPLEX_UNIT_SP)
        }
        strip.addView(view,LinearLayout.LayoutParams(0,d(48),weight).apply {
            if (strip.childCount > 0) marginStart = d(if (compact) 5 else 8)
        })
    }

    fun update(id: Int, label: String, icon: Int) {
        owner.findViewById<TextView>(id).apply {
            text = label
            setCompoundDrawablesRelative(style.glyph(icon,panelInk,if (compact) 14 else 16),null,null,null)
        }
    }
}
