package com.securelegion.services

import com.securelegion.R
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TorConnectionUiStatusTest {
    @Test fun bridgeClaimsRequireAnAffirmativeRuntimeMode() {
        assertEquals(R.string.tor_connected_direct, TorConnectionUiStatus.connectedBanner(receivable = false, bridgesEnabled = false))
        assertEquals(R.string.tor_receivable_direct, TorConnectionUiStatus.connectedBanner(receivable = true, bridgesEnabled = false))
        assertEquals(R.string.tor_connected_bridge_unknown, TorConnectionUiStatus.connectedBanner(receivable = false, bridgesEnabled = null))
        assertEquals(R.string.tor_receivable_bridge_unknown, TorConnectionUiStatus.connectedBanner(receivable = true, bridgesEnabled = null))
        assertEquals(R.string.tor_connected_via_bridges, TorConnectionUiStatus.connectedBanner(receivable = false, bridgesEnabled = true))
        assertEquals(R.string.tor_receivable_via_bridges, TorConnectionUiStatus.connectedBanner(receivable = true, bridgesEnabled = true))
    }

    @Test fun verifiedTransportIsConnectedWithoutOnionSelfTest() {
        assertTrue(TorConnectionUiStatus.isConnected(
            TorService.TorState.RUNNING, true, 100, 1, true))
    }

    @Test fun networkChangeAndIncompleteTransportStayConnecting() {
        assertFalse(TorConnectionUiStatus.isConnected(
            TorService.TorState.RUNNING, true, 100, 1, false))
        assertFalse(TorConnectionUiStatus.isConnected(
            TorService.TorState.RUNNING, false, 100, 1, true))
        assertFalse(TorConnectionUiStatus.isConnected(
            TorService.TorState.BOOTSTRAPPING, true, 100, 1, true))
        assertFalse(TorConnectionUiStatus.isConnected(
            TorService.TorState.RUNNING, true, 100, 0, true))
    }
}
