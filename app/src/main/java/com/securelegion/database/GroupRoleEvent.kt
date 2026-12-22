package com.securelegion.database

import org.json.JSONArray

/** Local projection of a verified role change. Names are resolved again on every display. */
internal data class GroupRoleEvent(
    val operationId: String,
    val target: String,
    val timestampMs: Long,
    val promoted: Boolean
) {
    companion object {
        private val targetId = Regex("[0-9a-f]{32}")
        private val opIdPattern = Regex("[0-9a-f]{32}:[0-9a-f]{16}:[0-9a-f]{16}")

        fun fromNative(events: JSONArray?): List<GroupRoleEvent> {
            if (events == null) return emptyList()
            val seen = HashSet<String>()
            return buildList {
                for (i in 0 until minOf(events.length(), 128)) {
                    val event = events.optJSONObject(i) ?: continue
                    val op = event.optString("op_id")
                    val target = event.optString("target")
                    val stamp = event.optLong("timestamp_ms")
                    val promoted = when (event.optString("kind")) {
                        "admin_promoted" -> true
                        "admin_demoted" -> false
                        else -> continue
                    }
                    if (stamp > 0 && opIdPattern.matches(op) && targetId.matches(target) && seen.add(op)) {
                        add(GroupRoleEvent(op, target, stamp, promoted))
                    }
                }
            }
        }
    }
}
