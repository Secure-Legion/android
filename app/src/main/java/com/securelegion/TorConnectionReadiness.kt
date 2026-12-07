package com.securelegion

/** Whether the local onion service publisher is ready to receive traffic. */
internal object TorConnectionReadiness {
    private val READY_PUBLISHER_STATES = setOf("Running", "DegradedReachable")

    fun isPublished(
        hasValidatedInternet: Boolean,
        bootstrapPercent: Int,
        circuitsEstablished: Int,
        hsPublisherStatus: String?
    ): Boolean {
        return hasValidatedInternet &&
            bootstrapPercent >= 100 &&
            circuitsEstablished >= 1 &&
            hsPublisherStatus in READY_PUBLISHER_STATES
    }
}
