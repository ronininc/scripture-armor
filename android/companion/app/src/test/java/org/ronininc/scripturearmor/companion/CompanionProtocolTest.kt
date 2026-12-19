package org.ronininc.scripturearmor.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CompanionProtocolTest {
    @Test
    fun parsesSetupQrAndKeepsPairToken() {
        val target = CompanionProtocol.parseQrOrLink("http://mac-studio.local:3090/setup#pair=0123456789abcdef0123456789abcdef")
        assertEquals("mac-studio.local", target.host)
        assertEquals(3091, target.appPort)
        assertEquals(3090, target.setupPort)
        assertEquals("0123456789abcdef0123456789abcdef", target.pairToken)
    }

    @Test
    fun parsesHttpsAppQr() {
        val target = CompanionProtocol.parseQrOrLink("https://192.168.1.20:3091/?pair=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        assertEquals("192.168.1.20", target.host)
        assertEquals(3091, target.appPort)
        assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", target.pairToken)
        assertTrue(target.https)
    }

    @Test
    fun refusesPublicAndTailscaleHosts() {
        assertFalse(CompanionProtocol.isLanHost("8.8.8.8"))
        assertFalse(CompanionProtocol.isLanHost("example.com"))
        assertFalse(CompanionProtocol.isLanHost("100.64.1.9"))
        assertFalse(CompanionProtocol.isLanHost("mac.tailnet.ts.net"))
        assertTrue(CompanionProtocol.isLanHost("10.0.0.8"))
        assertTrue(CompanionProtocol.isLanHost("172.16.4.2"))
        assertTrue(CompanionProtocol.isLanHost("192.168.0.12"))
        assertTrue(CompanionProtocol.isLanHost("macbook-pro.local"))
    }

    @Test
    fun humanGateRequiresExplicitConfirmation() {
        try {
            CompanionProtocol.arsenalRunJson(listOf("mac-local"), listOf("colosseum-a-004"), confirmed = false)
            fail("unconfirmed run must throw")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("human confirmation"))
        }
        val json = CompanionProtocol.arsenalRunJson(listOf("mac-local"), listOf("colosseum-a-004"), confirmed = true)
        assertTrue(json.contains("\"arsenalConfirm\":\"RUN_ARSENAL_PASS\""))
        assertTrue(json.contains("\"humanIntake\":\"manual\""))
        assertTrue(json.contains("\"intakeSource\":\"mobile-manual\""))
        assertTrue(json.contains("\"confirmed\":true"))
    }

    @Test
    fun extractsSessionCookie() {
        val cookie = CompanionProtocol.cookieFromSetCookie(
            listOf("km=0123456789abcdef0123456789abcdef0123456789abcdef; Path=/; HttpOnly; Secure"),
        )
        assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef", cookie)
    }

    @Test
    fun readsLocalMacFromFamilyJson() {
        val json = """{"ok":true,"family":{"macs":[{"id":"mac-local","name":"Mac Studio","host":"local","local":true,"kind":"mac"}]},"me":{"kind":"android"}}"""
        assertEquals("mac-local", CompanionProtocol.localMacId(json))
        assertEquals("Mac Studio", CompanionProtocol.localMacName(json))
    }
}
