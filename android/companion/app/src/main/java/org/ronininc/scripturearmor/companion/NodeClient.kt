package org.ronininc.scripturearmor.companion

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

data class HttpResult(
    val status: Int,
    val body: String,
    val bytes: ByteArray = body.toByteArray(),
    val setCookie: List<String> = emptyList(),
    val latencyMs: Long = 0,
)

class NodeClient {
    private val jsonType = "application/json; charset=utf-8".toMediaType()

    fun fetchCa(host: String, setupPort: Int): String {
        CompanionProtocol.resolveLanOrRefuse(host)
        val http = plainHttp()
        val hostUrl = CompanionProtocol.hostForUrl(host)
        val pem = get(http, "http://$hostUrl:$setupPort/ronin-ca.pem")
        if (pem.status == 200 && pem.body.contains("BEGIN CERTIFICATE")) return pem.body
        val der = getBytes(http, "http://$hostUrl:$setupPort/ronin-ca.cer")
        if (der.status == 200 && der.bytes.isNotEmpty()) {
            val body = java.util.Base64.getEncoder().encodeToString(der.bytes).chunked(64).joinToString("\n")
            return "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n"
        }
        val profile = get(http, "http://$hostUrl:$setupPort/ronin-ca.mobileconfig")
        if (profile.status == 200) {
            CompanionProtocol.caPemFromMobileconfig(profile.body)?.let { return it }
        }
        throw IllegalStateException("could not download the Ronin Local CA from $host:$setupPort")
    }

    fun pairWithToken(node: MacNode, token: String): String {
        CompanionProtocol.resolveLanOrRefuse(node.host)
        val client = tlsClient(node.caPem)
        val result = get(client, "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/?pair=$token", followRedirects = false)
        val cookie = CompanionProtocol.cookieFromSetCookie(result.setCookie)
            ?: throw IllegalStateException("pairing link was refused (${result.status})")
        return cookie
    }

    fun pairWithCode(node: MacNode, code: String): String {
        CompanionProtocol.resolveLanOrRefuse(node.host)
        val client = tlsClient(node.caPem)
        val result = postJson(client, "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/pair-code", CompanionProtocol.pairCodeJson(code), cookie = null)
        if (result.status != 200) throw IllegalStateException("pairing code was refused (${result.status})")
        return CompanionProtocol.cookieFromSetCookie(result.setCookie)
            ?: throw IllegalStateException("Mac did not issue a session cookie")
    }

    fun ping(node: MacNode): HttpResult {
        val started = System.nanoTime()
        CompanionProtocol.resolveLanOrRefuse(node.host)
        val result = get(tlsClient(node.caPem), "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/ping")
        return result.copy(latencyMs = (System.nanoTime() - started) / 1_000_000)
    }

    fun family(node: MacNode): HttpResult =
        get(tlsClient(node.caPem), "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/family", cookie = node.cookie)

    fun pairMacs(node: MacNode, macIds: List<String>): HttpResult =
        postJson(
            tlsClient(node.caPem),
            "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/family/pair-macs",
            CompanionProtocol.pairMacsJson(macIds),
            node.cookie,
        )

    fun boxed(node: MacNode): HttpResult =
        get(tlsClient(node.caPem), "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/arsenal/boxed", cookie = node.cookie)

    /** The same tools the repository holds, served by a paired Mac. */
    fun mobileTools(node: MacNode): ToolPack {
        CompanionProtocol.resolveLanOrRefuse(node.host)
        val client = tlsClient(node.caPem)
        val base = "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/arsenal/mobile-tools"
        val list = get(client, "$base.json", cookie = node.cookie)
        check(list.status == 200) { if (list.status == 404) "Armor on ${node.label} is too old to share its tools" else "${node.label} answered ${list.status}" }
        val script = get(client, "$base.js", cookie = node.cookie)
        check(script.status == 200) { "${node.label} answered ${script.status}" }
        return ToolPack.verified(list.body, script.bytes, node.label)
    }

    fun runBoxed(node: MacNode, toolIds: List<String>, confirmed: Boolean): HttpResult {
        val macId = node.localMacId ?: "mac-local"
        val body = CompanionProtocol.arsenalRunJson(listOf(macId), toolIds, confirmed, node.host)
        return postJson(
            tlsClient(node.caPem),
            "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/arsenal/run",
            body,
            node.cookie,
        )
    }

    fun upload(node: MacNode, filename: String, mime: String, bytes: ByteArray): HttpResult {
        CompanionProtocol.resolveLanOrRefuse(node.host)
        val client = tlsClient(node.caPem)
        val now = CompanionProtocol.nowContext(node.host)
        val query = buildString {
            append("name=").append(java.net.URLEncoder.encode(filename, "UTF-8"))
            for ((key, value) in now) {
                append('&').append(java.net.URLEncoder.encode(key, "UTF-8"))
                    .append('=').append(java.net.URLEncoder.encode(value, "UTF-8"))
            }
        }
        val req = Request.Builder()
            .url("https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/field/upload?$query")
            .header("User-Agent", CompanionProtocol.USER_AGENT)
            .header("Cookie", cookieHeader(node.cookie))
            .header("X-Ronin-Source", now.getValue("source"))
            .header("X-Ronin-Transport", now.getValue("transport"))
            .header("X-Ronin-Studio-Stack", now.getValue("studioStack"))
            .header("X-Ronin-Deferred", "false")
            .post(bytes.toRequestBody(mime.toMediaType()))
            .build()
        return execute(client, req)
    }

    fun unpair(node: MacNode): HttpResult =
        postJson(tlsClient(node.caPem), "https://${CompanionProtocol.hostForUrl(node.host)}:${node.appPort}/unpair", "{}", node.cookie)

    private fun plainHttp(): OkHttpClient =
        OkHttpClient.Builder()
            .followRedirects(false)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .build()

    private fun tlsClient(caPem: String): OkHttpClient {
        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(caPem.toByteArray())) as X509Certificate
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null)
            setCertificateEntry("ronin-local-ca", cert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(ks)
        val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(tm), null)
        return OkHttpClient.Builder()
            .sslSocketFactory(ctx.socketFactory, tm)
            .followRedirects(false)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .build()
    }

    private fun get(client: OkHttpClient, url: String, cookie: String? = null, followRedirects: Boolean = false): HttpResult {
        val builder = Request.Builder().url(url).header("User-Agent", CompanionProtocol.USER_AGENT).get()
        if (!cookie.isNullOrBlank()) builder.header("Cookie", cookieHeader(cookie))
        val callClient = if (followRedirects) client else client
        return execute(callClient, builder.build())
    }

    private fun getBytes(client: OkHttpClient, url: String): HttpResult {
        val req = Request.Builder().url(url).header("User-Agent", CompanionProtocol.USER_AGENT).get().build()
        return execute(client, req)
    }

    private fun postJson(client: OkHttpClient, url: String, json: String, cookie: String?): HttpResult {
        val builder = Request.Builder()
            .url(url)
            .header("User-Agent", CompanionProtocol.USER_AGENT)
            .post(json.toRequestBody(jsonType))
        if (!cookie.isNullOrBlank()) builder.header("Cookie", cookieHeader(cookie))
        return execute(client, builder.build())
    }

    private fun execute(client: OkHttpClient, request: Request): HttpResult {
        client.newCall(request).execute().use { res ->
            val bytes = res.body?.bytes() ?: ByteArray(0)
            return HttpResult(
                status = res.code,
                body = bytes.toString(Charsets.UTF_8),
                bytes = bytes,
                setCookie = res.headers("Set-Cookie"),
            )
        }
    }

    private fun cookieHeader(cookie: String?): String =
        if (cookie.isNullOrBlank()) "" else "${CompanionProtocol.COOKIE_NAME}=$cookie"
}
