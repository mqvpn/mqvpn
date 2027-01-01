// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.sdk.native_

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ServerAddrJniTest {
    init { System.loadLibrary("mqvpn_jni") }

    @Test
    fun setServerAddr_refusesWhatIsNoPortOrNoHost() {
        val reactor = NativeBridge.reactorNew()
        val cfg = NativeBridge.configNew()
        var client = 0L
        try {
            client = NativeBridge.clientNew(cfg, NoopCallbacks())
            assertTrue(client != 0L)
            assertEquals(OK, NativeBridge.clientSetServerAddr(client, "192.0.2.1", 443))
            assertEquals(OK, NativeBridge.clientSetServerAddr(client, "2001:db8::1", 65535))
            assertEquals(ERR_INVALID_ARG, NativeBridge.clientSetServerAddr(client, "192.0.2.1", -1))
            assertEquals(ERR_INVALID_ARG, NativeBridge.clientSetServerAddr(client, "192.0.2.1", 65536))
            assertEquals(ERR_INVALID_ARG, NativeBridge.clientSetServerAddr(client, "", 443))
            assertEquals(ERR_INVALID_ARG, NativeBridge.clientSetServerAddr(0L, "192.0.2.1", 443))
        } finally {
            if (client != 0L) NativeBridge.reactorClientDestroy(reactor, client)
            NativeBridge.configFree(cfg)
            NativeBridge.reactorFree(reactor)
        }
    }

    private class NoopCallbacks {
        fun onNativeTunnelConfigReady(assignedIp: ByteArray, prefix: Int, assignedIp6: ByteArray?, prefix6: Int,
                                      serverIp: ByteArray, serverPrefix: Int, mtu: Int, hasV6: Boolean,
                                      hasServerScheduler: Boolean, serverScheduler: Int) {}
        fun onNativeTunnelClosed(errorCode: Int) {}
        fun onNativeStateChanged(oldState: Int, newState: Int) {}
        fun onNativePathEvent(pathHandle: Long, newStatus: Int) {}
        fun onNativeLog(level: Int, message: String) {}
        fun onNativeReconnectScheduled(delaySec: Int) {}
    }

    private companion object {
        const val OK = 0
        const val ERR_INVALID_ARG = -1
    }
}
