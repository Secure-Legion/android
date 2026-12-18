package com.securelegion

import android.app.Activity
import android.content.Intent
import android.view.View
import com.securelegion.utils.BadgeUtils

object BottomNavigationHelper {

    internal fun select(activity: Activity, active: Int) {
        val style = com.securelegion.design.Design(activity)
        if (style.gray) {
            activity.findViewById<View>(R.id.bottomNav)?.background = style.shape(0xF02A2B2E.toInt(), 31, 0x33FFFFFF)
        }
        for (id in listOf(R.id.navMessages,R.id.navContacts,R.id.navProfile)) {
            val tab = activity.findViewById<android.view.ViewGroup>(id) ?: continue
            val color = if (id == active) android.graphics.Color.WHITE
                else if (style.gray) 0xFFB6B6BA.toInt() else 0xFFA5B3C4.toInt()
            tab.isSelected = id == active
            fun tint(group: android.view.ViewGroup) {
                for (i in 0 until group.childCount) {
                    val v = group.getChildAt(i)
                    when (v) {
                        is android.widget.ImageView -> v.setColorFilter(color)
                        is android.widget.TextView -> if (v.id != R.id.friendRequestBadge && v.id != R.id.unreadMessagesBadge)
                            v.setTextColor(color)
                        is android.view.ViewGroup -> tint(v)
                    }
                }
            }
            tint(tab)
        }
    }

    fun setupBottomNavigation(activity: Activity) {
        if (activity is WalletIdentityActivity) select(activity,R.id.navProfile)
        // Update badges on the shared nav
        val rootView = activity.findViewById<View>(android.R.id.content)
        BadgeUtils.updateFriendRequestBadge(activity, rootView)

        activity.findViewById<View>(R.id.navMessages)?.setOnClickListener {
            if (activity !is MainActivity) {
                val intent = Intent(activity, MainActivity::class.java)
                intent.flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                activity.startActivity(intent)
                activity.finish()
                @Suppress("DEPRECATION")
                activity.overridePendingTransition(0, 0)
            }
        }

        activity.findViewById<View>(R.id.navContacts)?.setOnClickListener {
            if (activity is MainActivity) {
                // MainActivity will handle showing contacts tab
            } else {
                val intent = Intent(activity, MainActivity::class.java)
                intent.putExtra("SHOW_CONTACTS", true)
                intent.flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                activity.startActivity(intent)
                activity.finish()
                @Suppress("DEPRECATION")
                activity.overridePendingTransition(0, 0)
            }
        }

        activity.findViewById<View>(R.id.navProfile)?.setOnClickListener {
            if (activity !is WalletIdentityActivity) {
                val intent = Intent(activity, WalletIdentityActivity::class.java)
                activity.startActivity(intent)
                @Suppress("DEPRECATION")
                activity.overridePendingTransition(0, 0)
            }
        }
    }
}
