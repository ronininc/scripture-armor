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
    const val NOW_SOURCE = "ronin-os-android-companion"
    const val NOW_STUDIO_STACK = "scripture-armor"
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
        val host = uri.host?.let { normalizeHost(it) } ?: throw IllegalArgumentException("pairing payload has no host")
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
        val trimmed = hostRaw.trim().removePrefix("https://").removePrefix("http://").substringBefore("/")
        val host = if (trimmed.startsWith("[")) {
            trimmed.substringAfter("[").substringBefore("]")
        } else if (trimmed.count { it == ':' } == 1) {
            trimmed.substringBefore(":")
        } else {
            trimmed
        }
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
        val h = normalizeHost(host)
        require(h.isNotEmpty()) { "host required" }
        require(h != "localhost" && h != "127.0.0.1" && h != "::1" || isLoopbackAllowed()) {
            "loopback is only for local tests"
        }
        if ((h.endsWith(".local") && h.length > ".local".length) || (h.endsWith(".ts.net") && h.length > ".ts.net".length) || h == "localhost") return
        val ipv4 = parseIpv4(h)
        if (ipv4 != null) {
            require(isAllowedIpv4(ipv4)) {
                "only RFC1918 LAN, link-local, or private Headscale/Tailscale mesh (100.64.0.0/10) addresses may be paired"
            }
            return
        }
        if (h.contains(':')) {
            require(isAllowedIpv6(h)) {
                "only Tailscale IPv6 ULA fd7a:115c:a1e0::/48, link-local, or loopback IPv6 addresses may be paired"
            }
            return
        }
        throw IllegalArgumentException("pair by LAN IP, private mesh IP, .local name, or Tailscale MagicDNS name only")
    }

    fun isLanHost(host: String): Boolean = try {
        requireLanHost(host)
        true
    } catch (_: Exception) {
        false
    }

    fun hostForUrl(host: String): String {
        val h = normalizeHost(host)
        return if (h.contains(':')) "[$h]" else h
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

    fun transportForHost(host: String): String {
        val h = normalizeHost(host)
        val ipv4 = parseIpv4(h)
        if (ipv4 != null && ipv4[0] == 100 && ipv4[1] in 64..127) return "headscale-mesh"
        if (h.endsWith(".ts.net") || isTailscaleUla(h)) return "headscale-mesh"
        return "lan"
    }

    fun nowContext(
        host: String,
        studioStack: String = NOW_STUDIO_STACK,
        orosoluCrmRef: String? = null,
        homeNode: String? = null,
        localStack: String? = null,
    ): Map<String, String> {
        val now = linkedMapOf(
            "source" to NOW_SOURCE,
            "transport" to transportForHost(host),
            "studioStack" to studioStack,
            "deferred" to "false",
        )
        if (!orosoluCrmRef.isNullOrBlank()) now["orosoluCrmRef"] = orosoluCrmRef
        if (!homeNode.isNullOrBlank()) now["homeNode"] = homeNode
        if (!localStack.isNullOrBlank()) now["localStack"] = localStack
        return now
    }

    fun nowContextJson(host: String): String {
        val now = nowContext(host)
        return now.entries.joinToString(",") { (key, value) ->
            if (key == "deferred") "\"$key\":false" else "\"$key\":\"${escape(value)}\""
        }
    }

    fun arsenalRunJson(macIds: List<String>, toolIds: List<String>, confirmed: Boolean, host: String = "127.0.0.1"): String {
        val gate = humanGate(confirmed)
        val macs = macIds.joinToString(",") { "\"${escape(it)}\"" }
        val tools = toolIds.joinToString(",") { "\"${escape(it)}\"" }
        return """{"macIds":[$macs],"toolIds":[$tools],"confirmed":true,"arsenalConfirm":"${gate.token}","humanIntake":"${gate.intake}","intakeSource":"${gate.source}",${nowContextJson(host)}}"""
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

    private fun isAllowedIpv4(ip: IntArray): Boolean {
        val a = ip[0]
        val b = ip[1]
        if (a == 10) return true
        if (a == 192 && b == 168) return true
        if (a == 172 && b in 16..31) return true
        if (a == 169 && b == 254) return true
        if (a == 127 && isLoopbackAllowed()) return true
        // 100.64.0.0/10 is the private Headscale / Tailscale CGNAT mesh.
        if (a == 100 && b in 64..127) return true
        return false
    }

    private fun isAllowedIpv6(host: String): Boolean {
        val bytes = try {
            val addr = java.net.InetAddress.getByName(host)
            if (addr.hostAddress?.contains(':') != true && addr.address.size != 16) return false
            addr.address
        } catch (_: Exception) {
            return false
        }
        if (bytes.size == 4) {
            val mapped = bytes.map { it.toInt() and 0xff }.toIntArray()
            return isAllowedIpv4(mapped)
        }
        if (bytes.size != 16) return false
        val loopback = bytes.dropLast(1).all { it.toInt() == 0 } && bytes.last().toInt() == 1
        if (loopback) return isLoopbackAllowed()
        val b0 = bytes[0].toInt() and 0xff
        val b1 = bytes[1].toInt() and 0xff
        if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return true
        val b2 = bytes[2].toInt() and 0xff
        val b3 = bytes[3].toInt() and 0xff
        val b4 = bytes[4].toInt() and 0xff
        val b5 = bytes[5].toInt() and 0xff
        return b0 == 0xfd && b1 == 0x7a && b2 == 0x11 && b3 == 0x5c && b4 == 0xa1 && b5 == 0xe0
    }

    private fun isTailscaleUla(host: String): Boolean = host.contains(':') && isAllowedIpv6(host) &&
        host.lowercase(Locale.US).startsWith("fd7a:115c:a1e0:")

    private fun isLoopbackAllowed(): Boolean =
        System.getProperty("scripture.companion.allowLoopback") == "1"

    private fun escape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"")

    fun resolveLanOrRefuse(host: String): InetAddress {
        requireLanHost(host)
        val addr = InetAddress.getByName(host)
        val ip = addr.hostAddress ?: throw IllegalArgumentException("unresolved host")
        val resolved = ip.substringBefore('%')
        if (resolved.contains(':')) {
            require(isAllowedIpv6(resolved) || (addr.isLoopbackAddress && isLoopbackAllowed())) {
                "resolved address is not on the local LAN or private Headscale/Tailscale mesh"
            }
        } else {
            requireLanHost(resolved)
        }
        return addr
    }

    private fun normalizeHost(host: String): String =
        host.trim().lowercase(Locale.US).removePrefix("[").removeSuffix("]").substringBefore('%')
}
