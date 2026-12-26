package org.ronininc.scripturearmor.companion

import android.content.Intent
import android.net.Uri
import java.security.MessageDigest

/** Closed versioned contract. No wildcards, signer-history fallback, or package-only trust. */
internal object SealDocumentPolicy {
    const val ACTION = "org.ronininc.scripturearmor.action.SEAL_DOCUMENT"
    const val VERSION = "org.ronininc.scripturearmor.extra.CONTRACT_VERSION"
    const val CONTRACT = 1
    // Updated only with the owner's explicitly approved release certificate pins.
    val approvedCallers: Map<String, String> = parseAllowlist(BuildConfig.SEAL_CALLER_POLICY)
    internal fun parseAllowlist(raw: String): Map<String,String> {
        if (raw.isEmpty()) return emptyMap()
        val entries = raw.split(";")
        if (entries.size > 32 || entries.any { !it.matches(Regex("[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+=[a-f0-9]{64}")) }) return emptyMap()
        val map = entries.associate { it.substringBefore("=") to it.substringAfter("=") }
        return if (map.size == entries.size) map else emptyMap()
    }
    fun acceptedCaller(
        caller: String?,
        callerActivityPackage: String?,
        currentCerts: List<ByteArray>,
        providerPackage: String?,
        uri: Uri?,
        intent: Intent,
        allowlist: Map<String, String> = approvedCallers,
    ): Boolean {
        if (caller == null || callerActivityPackage != caller || providerPackage != caller) return false
        if (intent.action != ACTION || intent.getIntExtra(VERSION, 0) != CONTRACT || intent.type != "application/octet-stream") return false
        if (uri?.scheme != "content" || uri.authority.isNullOrBlank() || uri.userInfo != null || uri.fragment != null) return false
        if (intent.clipData != null || intent.selector != null || currentCerts.size != 1) return false
        val forbidden = Intent.FLAG_GRANT_WRITE_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION or Intent.FLAG_GRANT_PREFIX_URI_PERMISSION
        if (intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION == 0 || intent.flags and forbidden != 0) return false
        val pinned = allowlist[caller] ?: return false
        val actual = MessageDigest.getInstance("SHA-256").digest(currentCerts.single()).joinToString("") { "%02x".format(it.toInt() and 255) }
        return MessageDigest.isEqual(actual.toByteArray(Charsets.US_ASCII), pinned.toByteArray(Charsets.US_ASCII))
    }
}
