package org.ronininc.scripturearmor.companion

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.KeyStoreException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

private fun newKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

/** A computer has no phone key store, so tests lend the vault an ordinary key. */
fun lendTestKey() { val key = newKey(); PhoneVault.keySource = { key } }

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
@org.robolectric.annotation.GraphicsMode(org.robolectric.annotation.GraphicsMode.Mode.NATIVE)
class PhoneVaultTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val node = MacNode("1", "Studio", "192.168.1.20", 3091, 3090, "PEM", cookie = "c0".repeat(24), localMacId = "mac-local")
    private fun kept() = (context.filesDir.walk() + context.cacheDir.walk() + File(context.applicationInfo.dataDir, "shared_prefs").walk()).filter { it.isFile }

    @Before fun key() = lendTestKey()

    @Test fun keepsNothingInTheClear() {
        NodeStore(context).save(listOf(node))
        assertEquals(node.cookie, NodeStore(context).load().single().cookie)
        val vault = PhoneVault(context)
        vault.write("field-1.jpg", "a private photo".toByteArray())
        val files = kept().toList()
        assertTrue(files.size >= 2)
        for (f in files) for (secret in listOf(node.cookie!!, node.host, "private photo")) assertFalse(f.name, f.readBytes().toString(Charsets.ISO_8859_1).contains(secret))
    }

    @Test fun sealsWhatOlderVersionsLeftOpenAndRemovesIt() {
        val old = File(context.filesDir, "paired-mac-nodes.json")
        old.writeText("""{"schema":1,"nodes":[{"id":"1","host":"192.168.1.20","caPem":"PEM","cookie":"${node.cookie}"}]}""")
        val photo = File(context.cacheDir, "field-1700000000000.jpg").apply { writeBytes(byteArrayOf(1, 2, 3)) }
        Robolectric.buildActivity(MainActivity::class.java).setup()
        assertFalse(old.exists()); assertFalse(photo.exists())
        assertEquals(node.cookie, NodeStore(context).load().single().cookie)
        assertArrayEquals(byteArrayOf(1, 2, 3), PhoneVault(context).read("field-1700000000000.jpg"))
    }

    /** Android 9 and older move the old record aside first, so a cut-off save leaves only that. */
    @Test fun findsARecordWhoseSaveWasCutOff() {
        NodeStore(context).save(listOf(node))
        val sealed = File(context.filesDir, "vault").listFiles()!!.single { it.name.endsWith(".sealed") }
        assertTrue(sealed.renameTo(File(sealed.path + ".bak")))
        assertEquals(1, PhoneVault(context).names().size)
        assertEquals(node.cookie, NodeStore(context).load().single().cookie)
    }

    @Test fun marksWhichWayUpAPhotoIs() {
        val out = java.io.ByteArrayOutputStream()
        android.graphics.Bitmap.createBitmap(40, 20, android.graphics.Bitmap.Config.ARGB_8888).compress(android.graphics.Bitmap.CompressFormat.JPEG, 90, out)
        val jpeg = out.toByteArray()
        assertEquals(0, PhotoTurn.degrees(jpeg)); assertArrayEquals(jpeg, PhotoTurn.marked(jpeg, 0))
        for (turn in listOf(90, 180, 270)) assertEquals(turn, PhotoTurn.degrees(PhotoTurn.marked(jpeg, turn)))
        val marked = PhotoTurn.marked(jpeg, 90)
        assertArrayEquals(marked, PhotoTurn.marked(marked, 90))   // the camera already said so
        assertEquals(marked.size, PhotoTurn.marked(marked, 180).size)   // replaced, not added twice
        val shown = PhotoTurn.upright(marked)!!
        assertEquals(20 to 40, shown.width to shown.height)
    }

    @Test fun refusesAlteredSwappedAndForeignRecords() {
        val vault = PhoneVault(context)
        vault.write("a", "one".toByteArray()); vault.write("b", "two".toByteArray())
        val a = File(context.filesDir, "vault/a.sealed"); val b = File(context.filesDir, "vault/b.sealed")
        val good = a.readBytes()
        for (i in good.indices) {
            a.writeBytes(good.clone().also { it[i] = (it[i].toInt() xor 1).toByte() })
            assertThrows(VaultUnreadable::class.java) { vault.read("a") }
        }
        a.writeBytes(good.copyOf(10)); assertThrows(VaultUnreadable::class.java) { vault.read("a") }
        a.writeBytes(b.readBytes()); assertThrows(VaultUnreadable::class.java) { vault.read("a") }
        a.writeBytes(good); assertEquals("one", vault.read("a")!!.toString(Charsets.UTF_8))
        assertNull(vault.read("missing"))
        lendTestKey()
        assertThrows(VaultUnreadable::class.java) { PhoneVault(context).read("a") }
        assertThrows(IllegalArgumentException::class.java) { vault.read("../a") }
    }

    @Test fun savingFailsRatherThanSavingInTheClear() {
        PhoneVault.keySource = { throw KeyStoreException("no key store") }
        val old = File(context.filesDir, "paired-mac-nodes.json").apply { writeText("""{"nodes":[]}""") }
        assertThrows(KeyStoreException::class.java) { PhoneVault(context).write("a", "secret".toByteArray()) }
        assertThrows(KeyStoreException::class.java) { NodeStore(context).load() }
        assertTrue("the old copy stays until it is safely sealed", old.exists())
        assertEquals(listOf(old), kept().filter { it.readText().contains("nodes") || it.readText().contains("secret") }.toList())
    }

    @Test fun leavesPairingsAloneWhenTheyCannotBeOpened() {
        NodeStore(context).save(listOf(node))
        val file = File(context.filesDir, "vault/paired-macs.sealed"); val before = file.readBytes()
        lendTestKey()
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        assertFalse(activity.isFinishing)
        assertArrayEquals(before, file.readBytes())
    }
}
