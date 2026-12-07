package com.securelegion

import android.app.Activity
import android.content.Intent
import android.view.View
import com.securelegion.utils.BadgeUtils

object BottomNavigationHelper {

    fun setupBottomNavigation(activity: Activity) {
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
