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
        assertEquals("repo", ToolStream.open(ToolSource.REPO, { pack("repo") }, { pack("mac") }).pack.from)
        assertEquals("mac", ToolStream.open(ToolSource.MAC, { pack("repo") }, { pack("mac") }).also { assertNull(it.note) }.pack.from)
        val swapped = ToolStream.open(ToolSource.MAC, { pack("the repo") }, down)
        assertEquals("the repo", swapped.pack.from); assertTrue(swapped.note!!.contains("Your Mac could not be used (offline)"))
        assertThrows(IllegalStateException::class.java) { ToolStream.open(ToolSource.REPO, down, down) }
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

    @Test fun fileNamesCannotBreakOutOfTheScript() {
        val s = ToolSandbox.runScript(listOf("a\"];evil();//.js"))
        assertTrue(s.contains("\\\"];evil")); assertEquals(1, Regex("armorRead").findAll(s).count())
    }
}
