package org.ronininc.scripturearmor.companion

import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import javax.crypto.spec.SecretKeySpec
import org.ronininc.security.ArmorV4

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk = [35])
class SecureFilesTest {
    @get:Rule val dir = TemporaryFolder()
    private val key = SecretKeySpec(ByteArray(32) { 42 }, "AES")
    private fun vault(label: String) = PhoneVault(dir.newFolder(label)) { key }
    @Test fun ownerActivationPinRoundtripReplayAndTamper() {
        val v = vault("a")
        val a = SecureFiles(v); val b = SecureFiles(vault("b"))
        assertEquals(SecureFiles.Status.INACTIVE, a.status())
        a.activate(); b.activate()
        assertFails { a.activate() }
        assertEquals(SecureFiles.Status.NO_PEER, a.status())
        assertFails { a.seal(byteArrayOf(8)) }
        val ap = a.parsePeer(a.exportPublic()); val bp = b.parsePeer(b.exportPublic())
        assertEquals(4, a.fingerprints(bp).split("\n\n").size)
        a.approvePeer(bp); b.approvePeer(ap)
        val bytes = "synthetic-only".toByteArray()
        val envelope = a.seal(bytes)
        assertFails { a.open(envelope) }  // wrong recipient
        val changed = envelope.clone()
        changed[changed.size - 4] = (changed[changed.size-4].toInt() xor 1).toByte()
        assertFails { b.open(changed) } // never yields plaintext
        assertArrayEquals(bytes, b.open(envelope))
        assertFails { b.open(envelope) }
        val c = SecureFiles(v)
        assertEquals(SecureFiles.Status.READY, c.status())
        assertEquals(a.fingerprints(ap), c.fingerprints(c.parsePeer(c.exportPublic())))
        assertArrayEquals(bytes, c.open(b.seal(bytes)))
    }
    @Test fun missingIdentityOrReplayFailsClosed() {
        val v = vault("broken")
        val s = SecureFiles(v); s.activate()
        v.delete("pqc-replay-v4")
        assertEquals(SecureFiles.Status.BROKEN,s.status())
        assertFails { s.activate() }
        v.delete("pqc-identity-v4")
        assertEquals(SecureFiles.Status.BROKEN,s.status())
        assertFails { s.activate() }
    }
    @Test fun badKeyFailsClosed() {
        val f = dir.newFolder("keychange")
        SecureFiles(PhoneVault(f){key}).activate()
        val wrong = SecureFiles(PhoneVault(f){SecretKeySpec(ByteArray(32), "AES")})
        assertEquals(SecureFiles.Status.BROKEN, wrong.status())
        assertFails { wrong.activate() }
    }
    private fun assertFails(action: () -> Any?) {
        try { action(); fail("expected rejection") } catch (_: Exception) {}
    }
}
