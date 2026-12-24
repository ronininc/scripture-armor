package org.ronininc.scripturearmor.companion

import android.content.Context
import androidx.javascriptengine.IsolateStartupParameters
import androidx.javascriptengine.JavaScriptSandbox
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

class PickedFile(val name: String, val bytes: ByteArray)
data class FileFinding(val severity: String, val file: String, val line: Int, val detail: String)
data class ReadResult(val findings: List<FileFinding>, val toolsRun: Int, val toolsFailed: Int, val notRead: List<String>)

/**
 * The phone's sealed box: a bare JavaScript engine in Android's own isolated process. That process
 * has no internet, no files, no camera and no view of this app. It is given copies of the chosen
 * files and hands back text. It is closed and thrown away after every run.
 */
object ToolSandbox {
    private const val HEAP = 512L * 1024 * 1024
    private val NEEDED = listOf(
        JavaScriptSandbox.JS_FEATURE_PROMISE_RETURN,
        JavaScriptSandbox.JS_FEATURE_PROVIDE_CONSUME_ARRAY_BUFFER,
        JavaScriptSandbox.JS_FEATURE_EVALUATE_WITHOUT_TRANSACTION_LIMIT,
        JavaScriptSandbox.JS_FEATURE_ISOLATE_TERMINATION,
    )

    /** Blocking; call it off the main thread. */
    fun read(context: Context, pack: ToolPack, files: List<PickedFile>, minutes: Long = 3): ReadResult {
        val old = "Update \"Android System WebView\" in the Play Store, then try again."
        check(JavaScriptSandbox.isSupported()) { "This phone has no sealed engine. $old" }
        JavaScriptSandbox.createConnectedInstanceAsync(context.applicationContext).get(20, TimeUnit.SECONDS).use { box ->
            check(NEEDED.all { box.isFeatureSupported(it) }) { "This phone's sealed engine is too old. $old" }
            val limits = IsolateStartupParameters().apply { if (box.isFeatureSupported(JavaScriptSandbox.JS_FEATURE_ISOLATE_MAX_HEAP_SIZE)) maxHeapSizeBytes = HEAP }
            box.createIsolate(limits).use { isolate ->
                try {
                    isolate.evaluateJavaScriptAsync(pack.script + "\n;'ready'").get(30, TimeUnit.SECONDS)
                    files.forEachIndexed { i, f -> isolate.provideNamedData("f$i", f.bytes) }
                    return parse(isolate.evaluateJavaScriptAsync(runScript(files.map { it.name })).get(minutes, TimeUnit.MINUTES))
                } catch (_: TimeoutException) {
                    throw IllegalStateException("The tools took too long and were stopped. Try fewer files.")
                } catch (e: ExecutionException) {
                    throw IllegalStateException("The tools stopped early: ${e.cause?.message?.take(200) ?: "unknown reason"}")
                }
            }
        }
    }

    internal fun runScript(names: List<String>): String =
        "Promise.all(${JSONArray(names)}.map(async(name,i)=>({name,data:await android.consumeNamedDataAsArrayBuffer('f'+i)}))).then((f)=>armorRead(f)).then((r)=>JSON.stringify(r))"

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
