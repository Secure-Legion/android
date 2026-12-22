package com.securelegion.database

/** Rust's recent slice has no backwards cursor. Keep page boundaries and verified
 * role metadata for one snapshot. Never cache message text, names or group keys. */
internal object GroupHistoryWindow {
    const val PAGE_SIZE = 100
    data class Index(val snapshot: String, val count: Int, val starts: List<String?>,
                     val roleEvents: List<GroupRoleEvent>)
    data class Page<T>(val rows: List<T>, val more: Boolean, val next: String?,
                       val roleEvents: List<GroupRoleEvent> = emptyList())
    data class Window<T>(val rows: List<T>, val hasOlder: Boolean, val index: Index?,
                         val roleEvents: List<GroupRoleEvent>)

    fun <T> read(snapshot: String, maxRows: Int, limit: Int, previous: Index?,
                 id: (T) -> String, fetch: (recent: Boolean, after: String?) -> Page<T>): Window<T> {
        require(limit >= PAGE_SIZE && maxRows >= 0)
        if (limit == PAGE_SIZE) {
            val page = fetch(true, null)
            return Window(page.rows.distinctBy(id), page.more, null, page.roleEvents)
        }
        val index = previous?.takeIf { it.snapshot == snapshot }
        val skip = ((index?.count ?: 0) - limit).coerceAtLeast(0) / PAGE_SIZE
        val starts = index?.starts?.take(skip + 1)?.toMutableList() ?: mutableListOf<String?>(null)
        val seen = HashSet<String>()
        val window = ArrayDeque<T>()
        // Only the first native page carries role events. A reused cursor can skip it.
        var roleEvents = index?.roleEvents.orEmpty()
        var reusable = true
        while (true) {
            val after = starts.last()
            val page = fetch(false, after)
            if (after == null) roleEvents = page.roleEvents
            require(page.rows.size <= PAGE_SIZE)
            for (row in page.rows) {
                if (!seen.add(id(row))) {
                    reusable = false
                    continue
                }
                if (window.size == limit) window.removeFirst()
                window.addLast(row)
            }
            require(seen.size <= maxRows)
            if (!page.more) break
            val next = requireNotNull(page.next)
            require(page.rows.isNotEmpty() && id(page.rows.last()) == next &&
                next.isNotBlank() && next !in starts && starts.size <= maxRows)
            if (page.rows.size != PAGE_SIZE) reusable = false
            starts.add(next)
        }
        val total = skip * PAGE_SIZE + seen.size
        require(total <= maxRows && (index == null || total == index.count))
        return Window(window.toList(), total > limit,
            if (reusable) Index(snapshot, total, starts, roleEvents) else null, roleEvents)
    }
}
