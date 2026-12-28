package org.ronininc.scripturearmor.companion

import android.content.Intent
import android.net.Uri
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.MessageDigest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SealDocumentPolicyTest {
    private val caller = "org.ronininc.synthetic"
    private val cert = byteArrayOf(1,2,3)
    private val uri = Uri.parse("content://org.ronininc.synthetic.files/one")
    private val pin = MessageDigest.getInstance("SHA-256").digest(cert).joinToString("") { "%02x".format(it.toInt() and 255) }
    private val pins = mapOf(caller to pin)
    private fun request() = Intent(SealDocumentPolicy.ACTION).setDataAndType(uri, "application/octet-stream")
        .putExtra(SealDocumentPolicy.VERSION, 1).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    private fun accept(intent: Intent = request(), pkg: String? = caller, activity: String? = caller, signer: List<ByteArray> = listOf(cert), provider: String? = caller, allowed: Map<String,String> = pins) =
        SealDocumentPolicy.acceptedCaller(pkg, activity, signer, provider, intent.data, intent, allowed)
    @Test fun exactContract() {
        assertTrue(accept())
        assertFalse(accept(allowed = emptyMap()))
        assertFalse(accept(pkg = null))
        assertFalse(accept(activity = null))
        assertFalse(accept(activity = "other"))
        assertFalse(accept(provider = "other"))
        assertFalse(accept(signer = listOf(byteArrayOf(2))))
        assertFalse(accept(signer = listOf(cert,cert)))
        assertFalse(accept(signer = emptyList()))
    }
    @Test fun malformedGrantsAndContractsRejected() {
        assertFalse(accept(request().setAction("other")))
        assertFalse(accept(request().putExtra(SealDocumentPolicy.VERSION, 2)))
        assertFalse(accept(request().setDataAndType(uri, "text/plain")))
        assertFalse(accept(request().setDataAndType(Uri.parse("file:///tmp/x"), "application/octet-stream")))
        assertFalse(accept(request().setFlags(0)))
        for (f in listOf(Intent.FLAG_GRANT_WRITE_URI_PERMISSION,Intent.FLAG_GRANT_PREFIX_URI_PERMISSION,Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)) {
            assertFalse(accept(request().addFlags(f)))
        }
        assertFalse(accept(request().apply { clipData = android.content.ClipData.newRawUri("extra",uri) }))
    }
    @Test fun privatePolicyConfigFailsClosed() {
        assertEquals(pins,SealDocumentPolicy.parseAllowlist("$caller=$pin"))
        assertTrue(SealDocumentPolicy.parseAllowlist("").isEmpty())
        assertTrue(SealDocumentPolicy.parseAllowlist("$caller=bad").isEmpty())
        assertTrue(SealDocumentPolicy.parseAllowlist("$caller=$pin;$caller=$pin").isEmpty())
    }
}
