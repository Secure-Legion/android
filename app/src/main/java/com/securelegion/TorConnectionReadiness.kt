package com.securelegion

/**
 * User-facing Tor readiness.
 *
 * Reachability proof is intentionally not part of this decision. It is diagnostic state and
 * must not keep a fully bootstrapped, routed, and published client stuck on "Connecting".
 */
internal object TorConnectionReadiness {
    private val READY_PUBLISHER_STATES = setOf("Running", "DegradedReachable")

    fun isConnected(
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
