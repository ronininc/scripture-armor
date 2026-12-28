package org.ronininc.scripturearmor.companion

import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

/** Separate, local owner-operated cryptographic file flow; never invoked by scanning or pairing. */
class SecureFilesActivity : AppCompatActivity() {
    private lateinit var service: SecureFiles
    private lateinit var status: TextView
    private lateinit var identity: MaterialButton
    private lateinit var exportPublic: MaterialButton
    private lateinit var peer: MaterialButton
    private lateinit var seal: MaterialButton
    private lateinit var open: MaterialButton
    private var busy = false
    private var pendingExport: ByteArray? = null
    private var exportKind = ""
    private val readPeer = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) execute {
            val raw = bounded(uri, 64 * 1024)
            val proposed = service.parsePeer(raw)
            raw.fill(0)
            withContext(Dispatchers.Main) {
                AlertDialog.Builder(this@SecureFilesActivity)
                    .setTitle("Verify all four fingerprints")
                    .setMessage(service.fingerprints(proposed) + "\n\nCompare every fingerprint with the trusted owner over an independent channel. Confirm only if all four match. This replaces any previous peer.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("All four match") { _, _ -> execute { service.approvePeer(proposed); message("Trusted peer stored locally.") } }
                    .show()
            }
        }
    }
    private val readSeal = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) confirm("Seal selected file?", "Encrypt to the currently pinned peer. This does not scan the file or grant scan clearance. The original is unchanged.", "Seal") {
            execute {
                val bytes = bounded(uri, SecureFiles.MAX_FILE)
                try { offerExport(service.seal(bytes), "sealed", "sealed.scripture") }
                finally { bytes.fill(0) }
            }
        }
    }
    private val readOpen = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) confirm("Open selected envelope?", "Check the pinned sender, both signatures, recipient, expiry and local replay history. Reject on failure. Plaintext is kept only in memory until you explicitly choose an output file.", "Verify and open") {
            execute {
                val envelope = bounded(uri, SecureFiles.MAX_ENVELOPE)
                try { offerExport(service.open(envelope), "opened", "opened.bin") }
                finally { envelope.fill(0) }
            }
        }
    }
    private val createOutput = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val bytes = pendingExport
        val kind = exportKind
        pendingExport = null
        busy = false
        if (bytes != null) {
            if (uri == null) { bytes.fill(0); status.text = "Output cancelled." }
            else execute {
                try {
                    contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes) } ?: error("Could not write output.")
                    message(if (kind == "opened") "Plaintext exported by your request." else "File exported.")
                } finally { bytes.fill(0) }
            }
        } else if (uri != null) status.text = "No output remains in memory; choose the operation again."
        refresh()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CompanionInsets.enableEdgeToEdge(this)
        // This page handles potentially sensitive plaintext in memory and never permits screenshots.
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        service = SecureFiles(PhoneVault(this))
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setBackgroundResource(R.drawable.glass_back) }
        CompanionInsets.applySystemBars(root, includeIme = true)
        val header = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = android.view.Gravity.CENTER_VERTICAL; setPadding(dp(12), dp(4), dp(12), dp(4)) }
        val back = MaterialButton(this).apply { text = "Back"; setOnClickListener { finish() } }
        header.addView(back, LinearLayout.LayoutParams(dp(88), dp(52)))
        header.addView(TextView(this).apply { text = "Secure files"; textSize = 21f; setPadding(dp(12), 0, 0, 0) }, LinearLayout.LayoutParams(0, -2, 1f))
        root.addView(header)
        val scroll = ScrollView(this).apply { isFillViewport = true }
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(12), dp(16), dp(20)) }
        scroll.addView(content); root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        content.addView(TextView(this).apply { text = "Local hybrid encryption · ML-KEM-768 and ML-DSA-65 with classical cryptography. Separate from scan-only checks."; textSize = 16f; setPadding(0, 0, 0, dp(14)) })
        status = TextView(this).apply { textSize = 15f; setPadding(0, dp(12), 0, dp(12)); setTextIsSelectable(true) }
        content.addView(status)
        fun button(label: String, action: () -> Unit) = MaterialButton(this).apply { text = label; minHeight = dp(48); setOnClickListener { action() }; content.addView(this, LinearLayout.LayoutParams(-1, -2)) }
        identity = button("Activate local identity") {
            confirm("Activate local PQ identity?", "Generate four new keys on this device and protect private material in this app’s existing sealed vault. No export or activation occurs without your approval. Loss of the vault key prevents recovery.", "Activate") { execute { service.activate(); message("Local identity activated.") } }
        }
        exportPublic = button("Export public identity") { execute { offerExport(service.exportPublic(), "public", "armor-public.txt") } }
        peer = button("Import trusted public identity") { readPeer.launch(arrayOf("*/*")) }
        seal = button("Seal a file") { readSeal.launch(arrayOf("*/*")) }
        open = button("Open a sealed file") { readOpen.launch(arrayOf("*/*")) }
        setContentView(root)
        refresh()
    }
    private fun dp(x: Int) = (x * resources.displayMetrics.density).toInt()
    private fun confirm(title: String, body: String, yes: String, action: () -> Unit) {
        AlertDialog.Builder(this).setTitle(title).setMessage(body).setNegativeButton("Cancel", null).setPositiveButton(yes) { _, _ -> action() }.show()
    }
    private fun refresh() {
        val state = service.status()
        identity.isEnabled = !busy && state == SecureFiles.Status.INACTIVE
        exportPublic.isEnabled = !busy && state != SecureFiles.Status.INACTIVE && state != SecureFiles.Status.BROKEN
        peer.isEnabled = exportPublic.isEnabled
        seal.isEnabled = !busy && state == SecureFiles.Status.READY
        open.isEnabled = seal.isEnabled
        if (status.text.isEmpty()) status.text = when (state) {
            SecureFiles.Status.INACTIVE -> "Identity inactive. Activate only when ready."
            SecureFiles.Status.NO_PEER -> "Local identity active. No trusted peer."
            SecureFiles.Status.READY -> "Local identity and pinned peer available."
            SecureFiles.Status.BROKEN -> "Vault records are missing or unreadable. No automatic regeneration."
        }
    }
    private fun execute(block: suspend () -> Unit) {
        if (busy) return
        busy = true; refresh()
        lifecycleScope.launch {
            try { withContext(Dispatchers.IO) { block() } }
            catch (_: Exception) { status.text = "Operation rejected or unavailable. No unverified output was released." }
            finally { busy = pendingExport != null; refresh() }
        }
    }
    private suspend fun message(text: String) = withContext(Dispatchers.Main) { status.text = text }
    private suspend fun offerExport(bytes: ByteArray, kind: String, name: String) = withContext(Dispatchers.Main) {
        pendingExport?.fill(0); pendingExport = bytes; exportKind = kind
        if (kind == "opened") {
            AlertDialog.Builder(this@SecureFilesActivity).setTitle("Authenticated envelope opened")
                .setMessage("Save plaintext only if you intend to give the selected document provider access. The replay reservation is already consumed, even if you cancel.")
                .setNegativeButton("Discard") { _, _ -> discard() }
                .setPositiveButton("Choose output") { _, _ -> createOutput.launch(name) }
                .setOnCancelListener { discard() }.show()
        } else createOutput.launch(name)
    }
    private fun discard() { pendingExport?.fill(0); pendingExport = null; busy = false; status.text = "Output discarded."; refresh() }
    private fun bounded(uri: Uri, cap: Int): ByteArray {
        require(uri.scheme == "content")
        val out = ByteArrayOutputStream()
        contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(64 * 1024)
            try {
                while (true) {
                    val n = input.read(buffer); if (n < 0) break
                    require(out.size() + n <= cap)
                    out.write(buffer, 0, n)
                }
            } finally { buffer.fill(0) }
        } ?: error("Could not read file.")
        return out.toByteArray()
    }
    override fun onDestroy() { pendingExport?.fill(0); pendingExport = null; super.onDestroy() }
}
