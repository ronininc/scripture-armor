package org.ronininc.scripturearmor.companion

import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** Where the reading tools come from. All three are interchangeable: same files, same check. */
enum class ToolSource(val title: String) { APP("The copy in this app"), REPO("The repo"), MAC("Your Mac") }

/** Armor's reading tools, held in memory only. Nothing is installed or written to the phone. */
class ToolPack(val script: String, val toolCount: Int, val sha256: String, val from: String) {
    companion object {
        const val SCHEMA = "scripture-armor.mobile-tools/1"
        const val MAX_BYTES = 4 * 1024 * 1024

        /** Refuses the pack unless it is exactly the file its list describes. */
        fun verified(manifest: String, script: ByteArray, from: String): ToolPack {
            val m = try { JSONObject(manifest) } catch (_: Exception) { throw IllegalStateException("the tool list could not be read") }
            check(m.optString("schema") == SCHEMA) { "the tool list is not one this app knows. Update the app" }
            check(script.size <= MAX_BYTES && script.size == m.optInt("bytes", -1)) { "the tools did not arrive complete" }
            val hash = MessageDigest.getInstance("SHA-256").digest(script).joinToString("") { "%02x".format(it) }
            check(hash == m.optString("sha256")) { "the tools do not match their list, so they were not run" }
            return ToolPack(script.toString(Charsets.UTF_8), m.getJSONArray("tools").length(), hash, from)
        }
    }
}

/**
 * Streams the tools straight from the public Scripture Armor repository. These two GitHub addresses
 * are the only public hosts the app contacts, and only to download: nothing about the phone, its
 * files or its Macs is sent.
 */
class RepoTools(
    private val http: OkHttpClient = OkHttpClient.Builder()
        .followRedirects(false).followSslRedirects(false)
        .connectTimeout(10, TimeUnit.SECONDS).readTimeout(30, TimeUnit.SECONDS).callTimeout(60, TimeUnit.SECONDS).build(),
    private val api: String = "https://api.github.com",
    private val raw: String = "https://raw.githubusercontent.com",
) {
    fun fetch(): ToolPack {
        // Pin one commit first, so the list and the tools always belong together.
        val commit = get("$api/repos/$REPO/commits/main", 200, "application/vnd.github.sha").toString(Charsets.UTF_8).trim()
        check(commit.matches(Regex("[0-9a-f]{40}"))) { "GitHub did not name a version" }
        val base = "$raw/$REPO/$commit/scripture-armor/mobile"
        val manifest = get("$base/mobile-tools.json", 256 * 1024).toString(Charsets.UTF_8)
        return ToolPack.verified(manifest, get("$base/mobile-tools.js", ToolPack.MAX_BYTES), "the repo, version ${commit.take(7)}")
    }

    private fun get(url: String, max: Int, accept: String? = null): ByteArray {
        val req = Request.Builder().url(url).header("User-Agent", "ScriptureArmorCompanion").apply { if (accept != null) header("Accept", accept) }.build()
        http.newCall(req).execute().use { res ->
            check(res.code == 200) { if (res.code == 403 || res.code == 429) "GitHub is busy. Try again later" else "GitHub answered ${res.code}" }
            return res.body!!.source().let { s ->
                check(!s.request(max + 1L)) { "the download was larger than expected" }
                s.readByteArray()
            }
        }
    }

    companion object { const val REPO = "ronininc/scripture-armor" }
}

/** Uses the chosen source. If it cannot be reached, uses the next one and says so. The app's own copy is always there. */
object ToolStream {
    class Result(val pack: ToolPack, val note: String?)

    fun open(preferred: ToolSource, sources: Map<ToolSource, () -> ToolPack>): Result {
        val order = listOf(preferred) + listOf(ToolSource.REPO, ToolSource.MAC, ToolSource.APP).filter { it != preferred }
        var problem = ""
        for (source in order) {
            val pack = try { sources.getValue(source)() } catch (e: Exception) {
                if (problem.isEmpty()) problem = "${preferred.title} could not be used (${e.message ?: "no answer"})"
                continue
            }
            return Result(pack, if (source == preferred) null else "$problem, so the tools came from ${pack.from}.")
        }
        throw IllegalStateException("$problem, and no other copy worked.")
    }
}
