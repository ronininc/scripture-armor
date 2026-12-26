package org.ronininc.scripturearmor.companion

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

/**
 * Export-only, explicitly invoked for result. Does not read an untrusted caller's URI before
 * OS-verified package, provider ownership, signer, exact contract and real owner confirmation.
 */
class SealDocumentActivity : AppCompatActivity() {
    private var sealed: ByteArray? = null
    private var consumed = false
    private val destination = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = sealed
        sealed = null
        if (uri == null || bytes == null || uri == intent.data || uri.scheme != "content") {
            bytes?.fill(0); fail(); return@registerForActivityResult
        }
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: error("No output")
                }
                setResult(RESULT_OK); finish()
            } catch (_: Exception) { fail() }
            finally { bytes.fill(0) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED) // fail closed on interruption
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        val caller = callingPackage
        val uri = intent.data
        // A restart/recreation does not replay a previously approved export.
        if (savedInstanceState != null || caller == null || uri == null) { fail(); return }
        if (!callerAllowed(caller, uri)) { fail(); return }
        val documentName = try {
            contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                if (it.moveToFirst()) it.getString(0)?.filterNot(Char::isISOControl)?.take(100) else null
            }?.takeIf { it.isNotBlank() } ?: "Selected document"
        } catch (_: Exception) { "Selected document" }
        val service = SecureFiles(PhoneVault(this))
        val pins = try { service.trustedPeerFingerprints() } catch (_: Exception) { fail(); return }
        val confirm = AlertDialog.Builder(this).setTitle("Seal a document with Armor")
            .setMessage("Request from signed app: $caller\nDocument: $documentName\n\nThe selected document will be sealed locally to this currently pinned peer. No scan clearance or remote transfer. Compare the trusted recipient:\n\n$pins")
            .setNegativeButton("Cancel") { _, _ -> fail() }
            .setPositiveButton("Seal selected file") { _, _ ->
                if (consumed) { fail(); return@setPositiveButton }
                consumed = true
                lifecycleScope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            // Recheck pinned recipient with the same state lock during the seal.
                            check(callerAllowed(caller, uri))
                            val bytes = bounded(uri)
                            try { service.sealToConfirmedPeer(bytes, pins) } finally { bytes.fill(0) }
                        }
                        sealed = result
                        destination.launch("sealed.scripture")
                    } catch (_: Exception) { fail() }
                }
            }.setOnCancelListener { fail() }.create()
        confirm.setOnShowListener {
            confirm.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= 31) confirm.window?.setHideOverlayWindows(true)
            confirm.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
            confirm.getButton(AlertDialog.BUTTON_NEGATIVE).filterTouchesWhenObscured = true
        }
        confirm.show()
    }

    private fun callerAllowed(caller: String, uri: Uri): Boolean = try {
        val provider = packageManager.resolveContentProvider(uri.authority ?: "", 0)?.packageName
        SealDocumentPolicy.acceptedCaller(caller, callingActivity?.packageName, currentCerts(caller), provider, uri, intent) &&
            checkUriPermission(uri, android.os.Process.myPid(), android.os.Process.myUid(), Intent.FLAG_GRANT_READ_URI_PERMISSION) == PackageManager.PERMISSION_GRANTED
    } catch (_: Exception) { false }

    @Suppress("DEPRECATION")
    private fun currentCerts(caller: String): List<ByteArray> {
        val info = if (Build.VERSION.SDK_INT >= 28) {
            val p = packageManager.getPackageInfo(caller, PackageManager.GET_SIGNING_CERTIFICATES)
            val s = p.signingInfo ?: return emptyList()
            if (s.hasMultipleSigners()) return emptyList()
            s.apkContentsSigners
        } else packageManager.getPackageInfo(caller, PackageManager.GET_SIGNATURES).signatures
        return info.orEmpty().map { it.toByteArray() }
    }
    private fun bounded(uri: Uri): ByteArray {
        val out = ByteArrayOutputStream()
        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(64 * 1024)
            try {
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(out.size() + count <= SecureFiles.MAX_FILE)
                    out.write(buffer, 0, count)
                }
            } finally { buffer.fill(0) }
        } ?: error("Unreadable")
        return out.toByteArray()
    }
    private fun fail() { sealed?.fill(0); sealed = null; setResult(RESULT_CANCELED); finish() }
    override fun onDestroy() { sealed?.fill(0); sealed = null; super.onDestroy() }
}
