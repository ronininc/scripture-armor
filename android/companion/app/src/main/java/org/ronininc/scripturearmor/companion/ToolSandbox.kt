package org.ronininc.scripturearmor.companion

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread

class PickedFile(val name: String, val bytes: ByteArray)
data class FileFinding(val severity: String, val file: String, val line: Int, val detail: String)
data class ReadResult(val findings: List<FileFinding>, val toolsRun: Int, val toolsFailed: Int, val notRead: List<String>)

/**
 * Runs the tools in Armor's own sealed box ([SandboxService]). Everything it needs ships in the app:
 * the engine is compiled in, and nothing depends on another app or a download.
 */
object ToolSandbox {
    /** Blocking; call it off the main thread. */
    fun read(context: Context, pack: ToolPack, files: List<PickedFile>, seconds: Int = 180): ReadResult =
        parse(run(context, pack.script.toByteArray(), files, seconds))

    internal fun run(context: Context, script: ByteArray, files: List<PickedFile>, seconds: Int): String {
        val app = context.applicationContext
        val bound = CompletableFuture<IBinder>()
        val link = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder) { bound.complete(binder) }
            override fun onServiceDisconnected(name: ComponentName?) {}
            override fun onNullBinding(name: ComponentName?) { bound.completeExceptionally(IOException("no engine")) }
        }
        val (jobIn, jobOut) = ParcelFileDescriptor.createPipe()
        val (answerIn, answerOut) = ParcelFileDescriptor.createPipe()
        try {
            check(app.bindService(Intent(app, SandboxService::class.java), link, Context.BIND_AUTO_CREATE)) { "The sealed engine could not start." }
            val box = try { bound.get(20, TimeUnit.SECONDS) } catch (_: Exception) { throw IllegalStateException("The sealed engine could not start.") }
            val call = Parcel.obtain()
            try {
                jobIn.writeToParcel(call, 0); answerOut.writeToParcel(call, 0); call.writeInt(seconds)
                box.transact(SandboxWire.RUN, call, null, IBinder.FLAG_ONEWAY)
            } finally { call.recycle() }
            // Only the box holds these ends now, so its end is seen here at once.
            jobIn.close(); answerOut.close()
            thread(name = "armor-send") { try { ParcelFileDescriptor.AutoCloseOutputStream(jobOut).use { SandboxWire.send(it, script, files) } } catch (_: IOException) {} }
            val reading = CompletableFuture.supplyAsync { ParcelFileDescriptor.AutoCloseInputStream(answerIn).use { it.readBytes() } }
            val answer = try { reading.get(seconds + 30L, TimeUnit.SECONDS) } catch (_: TimeoutException) {
                throw IllegalStateException("The tools took too long and were stopped. Try fewer files.")
            } catch (_: ExecutionException) { ByteArray(0) }
            check(answer.isNotEmpty()) { "The sealed engine stopped early. Try fewer files." }
            val text = answer.copyOfRange(1, answer.size).toString(Charsets.UTF_8)
            check(answer[0].toInt() == 1) { text }
            return text
        } finally {
            for (end in listOf(jobIn, jobOut, answerIn, answerOut)) try { end.close() } catch (_: IOException) {}
            try { app.unbindService(link) } catch (_: IllegalArgumentException) {}
        }
    }

    internal fun parse(json: String): ReadResult {
        val r = JSONObject(json); val order = listOf("critical", "high", "medium", "low")
        val seen = LinkedHashMap<String, FileFinding>()
        val all = r.getJSONArray("findings")
        for (i in 0 until all.length()) {
            val f = all.getJSONObject(i)
            var level = f.optString("severity", "low")
            // The Mac's rule: "somewhere in this file" is a hint, not a located flaw.
            if (f.optInt("line") == 0 && f.optString("tool") != "source-scan" && level in listOf("critical", "high")) level = "medium"
            val one = FileFinding(level, f.optString("file"), f.optInt("line"), f.optString("detail"))
            // Several tools can report one flaw: keep one line for each kind and place.
            seen.merge("${f.optString("cls")}|${one.file}|${one.line}", one) { a, b -> if (order.indexOf(b.severity) < order.indexOf(a.severity)) b else a }
        }
        val exact = seen.filterValues { it.line > 0 }.keys.map { it.substringBeforeLast('|') }.toSet()
        seen.keys.removeAll { it.endsWith("|0") && it.substringBeforeLast('|') in exact }
        val limits = r.optJSONArray("limits") ?: JSONArray()
        return ReadResult(
            findings = seen.values.sortedWith(compareBy({ order.indexOf(it.severity).let { n -> if (n < 0) 9 else n } }, { it.file }, { it.line })),
            toolsRun = r.getJSONArray("ran").length(), toolsFailed = r.getJSONArray("failed").length(),
            notRead = (0 until limits.length()).map { limits.getJSONObject(it).optString("file") }.distinct(),
        )
    }

    /** One independently shareable, observation-only report per finding. No exploit execution or submission. */
    fun individualReports(result: ReadResult): List<String> = result.findings.mapIndexed { index, finding ->
        buildString {
            appendLine("Scripture Armor — individual finding ${index + 1} of ${result.findings.size}")
            appendLine("Ronin Inc · Hoid Dismas")
            appendLine("Authorized, scan-only review; unconfirmed observation. No target mutation or exploit execution.")
            appendLine("Severity (scanner estimate): ${finding.severity}")
            appendLine("Location: ${finding.file}${if (finding.line > 0) ":${finding.line}" else " (line unknown)"}")
            appendLine("Observation: ${finding.detail}")
            appendLine("Review locally, confirm authorization and independently assess before reporting. No bounty or validation is guaranteed.")
        }
    }

    fun report(result: ReadResult, pack: ToolPack, files: List<String>): String = buildString {
        appendLine("Scripture Armor phone check")
        appendLine("${files.size} file(s), ${result.toolsRun} tools from ${pack.from}")
        appendLine("Tools SHA-256: ${pack.sha256}")
        appendLine(if (result.findings.isEmpty()) "No flaws found. That does not prove the files are safe." else "${result.findings.size} possible flaw(s). Check each one before you report it.")
        for (f in result.findings) { appendLine(); appendLine("${f.severity.uppercase()}  ${f.file}${if (f.line > 0) ":${f.line}" else ""}"); appendLine(f.detail) }
        if (result.notRead.isNotEmpty()) { appendLine(); appendLine("Not fully read: ${result.notRead.joinToString()}") }
        if (result.toolsFailed > 0) { appendLine(); appendLine("${result.toolsFailed} tool(s) did not finish.") }
    }
}
