package com.securelegion.services

import androidx.annotation.StringRes
import com.securelegion.R
import com.securelegion.crypto.RustBridge

/** A green Tor network indicator means the service has opened its verified transport gate. */
internal object TorConnectionUiStatus {
    fun isConnected(state: TorService.TorState, validatedInternet: Boolean,
                    bootstrapPercent: Int, circuitsEstablished: Int,
                    transportGateOpen: Boolean): Boolean =
        validatedInternet && state == TorService.TorState.RUNNING &&
            bootstrapPercent >= 100 && circuitsEstablished == 1 && transportGateOpen

    @StringRes
    fun connectedBanner(receivable: Boolean, bridgesEnabled: Boolean? = RustBridge.activeArtiBridgesEnabled()): Int = when (bridgesEnabled) {
        true -> if (receivable) R.string.tor_receivable_via_bridges else R.string.tor_connected_via_bridges
        false -> if (receivable) R.string.tor_receivable_direct else R.string.tor_connected_direct
        null -> if (receivable) R.string.tor_receivable_bridge_unknown else R.string.tor_connected_bridge_unknown
    }
}
