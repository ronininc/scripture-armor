package org.ronininc.scripturearmor.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ToolPackTest {
    private val dir = generateSequence(File("").absoluteFile) { it.parentFile }.map { File(it, "scripture-armor/mobile") }.first { it.isDirectory }
    private val list = File(dir, "mobile-tools.json").readText()
    private val tools = File(dir, "mobile-tools.js").readBytes()
    private fun pack(from: String) = ToolPack.verified(list, tools, from)

    @Test fun acceptsTheRealPack() { assertTrue(pack("test").toolCount > 250) }

    @Test fun refusesAChangedOrCutPack() {
        val changed = tools.clone().also { it[1000] = (it[1000].toInt() xor 1).toByte() }
        assertThrows(IllegalStateException::class.java) { ToolPack.verified(list, changed, "x") }
        assertThrows(IllegalStateException::class.java) { ToolPack.verified(list, tools.copyOf(5000), "x") }
        assertThrows(IllegalStateException::class.java) { ToolPack.verified("{}", tools, "x") }
        assertThrows(IllegalStateException::class.java) { ToolPack.verified("not json", tools, "x") }
    }

    @Test fun usesTheChosenSourceAndSaysWhenItSwaps() {
        val down = { throw IllegalStateException("offline") }
        fun open(want: ToolSource, repo: () -> ToolPack, mac: () -> ToolPack, app: () -> ToolPack = { pack("this app") }) =
            ToolStream.open(want, mapOf(ToolSource.REPO to repo, ToolSource.MAC to mac, ToolSource.APP to app))
        for ((want, from) in listOf(ToolSource.REPO to "repo", ToolSource.MAC to "mac", ToolSource.APP to "this app")) {
            val r = open(want, { pack("repo") }, { pack("mac") }); assertEquals(from, r.pack.from); assertNull(r.note)
        }
        assertEquals("Your Mac could not be used (offline), so the tools came from repo.", open(ToolSource.MAC, { pack("repo") }, down).note)
        assertEquals("this app", open(ToolSource.REPO, down, down).pack.from)
        assertThrows(IllegalStateException::class.java) { open(ToolSource.REPO, down, down, down) }
    }

    @Test fun onlyTheSealedProcessMayRunTools() {
        for (uid in listOf(99_000, 99_999, 90_123, 1_099_500)) assertTrue(SandboxService.sealed(uid))
        for (uid in listOf(0, 1000, 10_234, 1_010_234)) assertTrue(!SandboxService.sealed(uid))
    }

    @Test fun jobsCrossIntoTheBoxWhole() {
        val out = java.io.ByteArrayOutputStream(); SandboxWire.send(out, tools, listOf(PickedFile("ü \"x\".js", byteArrayOf(0, -1, 7)), PickedFile("empty", ByteArray(0))))
        val job = SandboxWire.receive(out.toByteArray().inputStream())
        assertTrue(job.script.contentEquals(tools)); assertEquals("ü \"x\".js", String(job.names[0])); assertTrue(job.data[0].contentEquals(byteArrayOf(0, -1, 7))); assertEquals(0, job.data[1].size)
    }

    @Test fun oneFlawFromSeveralToolsIsOneLineWorstFirst() {
        val r = ToolSandbox.parse("""{"ran":["a","b"],"failed":[],"limits":[],"findings":[
            {"cls":"x","severity":"low","file":"a.js","line":3,"detail":"small"},{"cls":"x","severity":"high","file":"a.js","line":3,"detail":"big"},
            {"cls":"y","severity":"critical","file":"b.js","line":1,"detail":"worst"}]}""")
        assertEquals(listOf("worst", "big"), r.findings.map { it.detail }); assertEquals(2, r.toolsRun)
    }

    @Test fun aWholeFileHintNeverOutranksAnExactLine() {
        val r = ToolSandbox.parse("""{"ran":[],"failed":[],"findings":[{"tool":"t","cls":"x","severity":"high","file":"a.js","line":0,"detail":"hint"},
            {"tool":"source-scan","cls":"x","severity":"high","file":"a.js","line":9,"detail":"exact"},{"tool":"t","cls":"z","severity":"high","file":"a.js","line":0,"detail":"only hint"}]}""")
        assertEquals(listOf("high exact", "medium only hint"), r.findings.map { "${it.severity} ${it.detail}" })
    }
}
