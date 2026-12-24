package org.ronininc.scripturearmor.companion

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore

/** The vault with the real Android key store: the key cannot be taken out of it. */
@RunWith(AndroidJUnit4::class)
class PhoneVaultDeviceTest {
    @Test fun sealsWithAKeyThatNeverLeavesTheKeyStore() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        PhoneVault(context).write("device-test", "kept".toByteArray())
        assertEquals("kept", PhoneVault(context).read("device-test")!!.toString(Charsets.UTF_8))
        val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey("scripture-armor-phone-vault", null)
        assertNull(key.encoded)
        PhoneVault(context).delete("device-test")
        assertNull(PhoneVault(context).read("device-test"))
    }
}
