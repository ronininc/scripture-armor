package org.ronininc.scripturearmor.companion

import java.net.InetAddress
import java.net.URI
import java.security.MessageDigest
import java.util.Locale

/**
 * Exact contracts from lib/phone-companion.mjs and scripture-armor/arsenal-runner.mjs.
 * The human-gate token is a protocol constant, never a stored secret, and is sent only
 * after the owner confirms a manual-intake run on this phone.
 */
object CompanionProtocol {
    const val DEFAULT_APP_PORT = 3091
    const val DEFAULT_SETUP_PORT = 3090
    const val HUMAN_GATE_TOKEN = "RUN_ARSENAL_PASS"
    const val HUMAN_INTAKE = "manual"
    const val INTAKE_SOURCE = "mobile-manual"
    const val USER_AGENT = "ScriptureArmorCompanion/1.0 (Linux; Android 15; Pixel)"
    const val COOKIE_NAME = "km"

    data class PairTarget(
        val host: String,
        val appPort: Int,
        val setupPort: Int,
        val pairToken: String? = null,
        val pairCode: String? = null,
        val https: Boolean = false,
    )

    data class HumanGate(
        val confirmed: Boolean,
        val token: String,
        val intake: String,
        val source: String,
    )

    fun parseQrOrLink(raw: String): PairTarget {
        val text = raw.trim()
        require(text.isNotEmpty()) { "empty pairing payload" }
        val withScheme = if (text.contains("://")) text else "http://$text"
        val uri = URI(withScheme)
        val host = uri.host ?: throw IllegalArgumentException("pairing payload has no host")
        requireLanHost(host)
        val https = uri.scheme.equals("https", ignoreCase = true)
        val port = if (uri.port > 0) uri.port else if (https) DEFAULT_APP_PORT else DEFAULT_SETUP_PORT
        val appPort = if (https) port else if (port == DEFAULT_SETUP_PORT) DEFAULT_APP_PORT else port + 1
        val setupPort = if (https) port - 1 else port
        val fragment = uri.fragment.orEmpty()
        val query = uri.query.orEmpty()
        val token = tokenFrom("pair", fragment) ?: tokenFrom("pair", query)
        return PairTarget(host = host, appPort = appPort, setupPort = setupPort, pairToken = token, https = https)
    }

    fun targetFromHost(hostRaw: String, code: String? = null): PairTarget {
        val host = hostRaw.trim().removePrefix("https://").removePrefix("http://").substringBefore("/").substringBefore(":")
        requireLanHost(host)
        val digits = code?.filter { it.isDigit() }.orEmpty()
        if (digits.isNotEmpty()) require(digits.length == 6) { "pairing code must be six digits" }
        return PairTarget(
            host = host,
            appPort = DEFAULT_APP_PORT,
            setupPort = DEFAULT_SETUP_PORT,
            pairCode = digits.ifEmpty { null },
        )
    }

    fun requireLanHost(host: String) {
        val h = host.trim().lowercase(Locale.US).removePrefix("[").removeSuffix("]")
        require(h.isNotEmpty()) { "host required" }
        require(!h.endsWith(".ts.net")) { "Tailscale hosts are refused; pair on local Wi-Fi / LAN only" }
        require(h != "localhost" && h != "127.0.0.1" && h != "::1" || isLoopbackAllowed()) {
            "loopback is only for local tests"
        }
        if (h.endsWith(".local") || h == "localhost") return
        val ip = parseIpv4(h)
        if (ip != null) {
            require(isLanIpv4(ip)) { "only RFC1918, link-local, or .local Mac addresses may be paired" }
            return
        }
        throw IllegalArgumentException("pair by LAN IP or .local name only")
    }

    fun isLanHost(host: String): Boolean = try {
        requireLanHost(host)
        true
    } catch (_: Exception) {
        false
    }

    fun cookieFromSetCookie(headers: List<String>): String? {
        for (header in headers) {
            val first = header.substringBefore(';').trim()
            if (first.startsWith("$COOKIE_NAME=")) {
                val value = first.substringAfter('=')
                if (value.matches(Regex("[a-f0-9]{48}"))) return value
            }
        }
        return null
    }

    fun caPemFromMobileconfig(xml: String): String? {
        val match = Regex("<key>PayloadContent</key>\\s*<data>([A-Za-z0-9+/=\\s]+)</data>", RegexOption.IGNORE_CASE)
            .find(xml) ?: Regex("<data>([A-Za-z0-9+/=\\s]+)</data>").find(xml)
        val b64 = match?.groupValues?.get(1)?.replace("\\s".toRegex(), "") ?: return null
        val der = java.util.Base64.getDecoder().decode(b64)
        val body = java.util.Base64.getEncoder().encodeToString(der).chunked(64).joinToString("\n")
        return "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n"
    }

    fun fingerprintSha256(pemOrDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(pemOrDer)
        return digest.joinToString(":") { b -> "%02X".format(b) }
    }

    fun humanGate(confirmed: Boolean): HumanGate {
        require(confirmed) { "explicit human confirmation of manual intake is required" }
        return HumanGate(
            confirmed = true,
            token = HUMAN_GATE_TOKEN,
            intake = HUMAN_INTAKE,
            source = INTAKE_SOURCE,
        )
    }

    fun arsenalRunJson(macIds: List<String>, toolIds: List<String>, confirmed: Boolean): String {
        val gate = humanGate(confirmed)
        val macs = macIds.joinToString(",") { "\"${escape(it)}\"" }
        val tools = toolIds.joinToString(",") { "\"${escape(it)}\"" }
        return """{"macIds":[$macs],"toolIds":[$tools],"confirmed":true,"arsenalConfirm":"${gate.token}","humanIntake":"${gate.intake}","intakeSource":"${gate.source}"}"""
    }

    fun pairMacsJson(macIds: List<String>): String {
        val macs = macIds.joinToString(",") { "\"${escape(it)}\"" }
        return """{"macIds":[$macs]}"""
    }

    fun pairCodeJson(code: String): String {
        val digits = code.filter { it.isDigit() }
        require(digits.length == 6) { "pairing code must be six digits" }
        return """{"code":"$digits"}"""
    }

    fun localMacId(familyJson: String): String? {
        val local = Regex(""""id"\s*:\s*"([^"]+)"[^}]*"local"\s*:\s*true""").find(familyJson)
            ?: Regex(""""local"\s*:\s*true[^}]*"id"\s*:\s*"([^"]+)"""").find(familyJson)
        return local?.groupValues?.get(1)
    }

    fun localMacName(familyJson: String): String? {
        val block = Regex("""\{[^{}]*"local"\s*:\s*true[^{}]*\}""").find(familyJson)?.value
            ?: Regex("""\{[^{}]*"id"\s*:\s*"[^"]+"[^{}]*"local"\s*:\s*true[^{}]*\}""").find(familyJson)?.value
        return block?.let { Regex(""""name"\s*:\s*"([^"]+)"""").find(it)?.groupValues?.get(1) }
    }

    private fun tokenFrom(key: String, blob: String): String? {
        val m = Regex("""(?:^|[?#&])$key=([a-f0-9]{32})(?:&|$)""").find(blob)
            ?: Regex("""(?:^|[?#&])$key=([a-f0-9]{32})(?:&|$)""").find("?$blob")
        return m?.groupValues?.get(1)
    }

    private fun parseIpv4(host: String): IntArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val nums = parts.map { it.toIntOrNull() ?: return null }
        if (nums.any { it !in 0..255 }) return null
        return nums.toIntArray()
    }

    private fun isLanIpv4(ip: IntArray): Boolean {
        val a = ip[0]
        val b = ip[1]
        if (a == 10) return true
        if (a == 192 && b == 168) return true
        if (a == 172 && b in 16..31) return true
        if (a == 169 && b == 254) return true
        if (a == 127 && isLoopbackAllowed()) return true
        // 100.64.0.0/10 is Tailscale CGNAT: refused for LAN-only pairing.
        return false
    }

    private fun isLoopbackAllowed(): Boolean =
        System.getProperty("scripture.companion.allowLoopback") == "1"

    private fun escape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")

    fun resolveLanOrRefuse(host: String): InetAddress {
        requireLanHost(host)
        val addr = InetAddress.getByName(host)
        val ip = addr.hostAddress ?: throw IllegalArgumentException("unresolved host")
        if (ip.contains(':')) {
            require(addr.isLinkLocalAddress || addr.isSiteLocalAddress || (addr.isLoopbackAddress && isLoopbackAllowed())) {
                "resolved address is not on the local LAN"
            }
        } else {
            requireLanHost(ip)
        }
        return addr
    }
}
