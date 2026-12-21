package com.securelegion.design

import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.ScrollView
import androidx.core.graphics.ColorUtils
import com.securelegion.R

internal fun Design.addFriendPanel(
    close: () -> Unit,
    scan: () -> Unit,
    gallery: () -> Unit,
    share: (() -> Unit)? = null,
    error: String? = null
): View {
    val content = column().apply { setPadding(d(10),d(8),d(10),d(22)) }
    if (share != null) {
        content.addView(View(ctx).apply { background = shape(ColorUtils.setAlphaComponent(muted,100),3) },
            android.widget.LinearLayout.LayoutParams(d(38),d(5)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                bottomMargin = d(10)
            })
    }
    val hero = column().apply {
        background = ContourPanel(this@addFriendPanel,33)
        setPadding(d(18),d(16),d(14),d(20))
    }
    hero.line(row().apply {
        addView(ImageView(ctx).apply {
            setImageResource(R.drawable.ic_add_friend)
            background = shape(if (lime) Color.BLACK else accent,15)
            setColorFilter(if (lime) accent else Color.BLACK)
            setPadding(d(10),d(10),d(10),d(10))
        },d(42),d(42))
        flex(text("Add friend",27,true,onContour).apply { isAccessibilityHeading = true },12)
        addView(icon(R.drawable.ic_close,"Close",onContour,close),d(48),d(48))
    },0)
    hero.line(text("Scan a friend’s Secure QR code or choose a saved image to send a friend request.",
        15,false,ColorUtils.setAlphaComponent(onContour,222)),12)
    content.line(hero,0)
    val options = column().apply { setPadding(d(9),0,d(9),0) }
    if (error != null) options.line(text(error,15,true,ink).apply {
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
    },0)
    fun option(id: Int, label: String, hint: String, image: Int, primary: Boolean, click: () -> Unit) {
        options.line(row().apply {
            this.id = id
            isFocusable = true
            background = shape(panel,26)
            setPadding(d(16),d(16),d(14),d(16))
            addView(ImageView(ctx).apply {
                setImageResource(image)
                background = shape(if (primary) accent else ColorUtils.setAlphaComponent(highlight,32),17)
                setColorFilter(if (primary) Color.BLACK else highlight)
                setPadding(d(13),d(13),d(13),d(13))
            },d(52),d(52))
            flex(column().apply {
                line(text(label,17,true),0)
                line(text(hint,14,false,muted),4)
            },14)
            addView(ImageView(ctx).apply {
                setImageResource(R.drawable.ic_chevron_right)
                setColorFilter(muted)
            },d(16),d(16))
            setOnClickListener { click() }
        },if (options.childCount == 0) 0 else 14)
    }
    option(R.id.optionScanQr,"Scan QR code","Use your camera",R.drawable.ic_qr_scanner,true,scan)
    option(R.id.optionGalleryQr,"Choose from Photos","Use a saved QR code",R.drawable.ic_image,false,gallery)
    if (share != null) options.line(text("Share invite",15,true,highlight).apply {
        id = R.id.optionShareInvite
        gravity = Gravity.CENTER
        minHeight = d(48)
        isFocusable = true
        setOnClickListener { share() }
    },4)
    content.line(options,14)
    return ScrollView(ctx).apply {
        fitsSystemWindows = share == null
        background = shape(canvas,if (share == null) 0 else 34)
        clipToOutline = share != null
        addView(content,ViewGroup.LayoutParams.MATCH_PARENT,ViewGroup.LayoutParams.WRAP_CONTENT)
    }
}
