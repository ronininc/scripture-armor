package org.ronininc.scripturearmor.companion

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** On a real Android system: the shipped engine, the shipped tools, the sealed process. */
@RunWith(AndroidJUnit4::class)
class SealedBoxTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext
    private fun asset(name: String) = app.assets.open(name).use { it.readBytes() }
    private val pack = ToolPack.verified(String(asset("mobile-tools.json")), asset("mobile-tools.js"), "this app")
    private fun raw(js: String, seconds: Int = 20) = ToolSandbox.run(app, js.toByteArray(), emptyList(), seconds)

    @Test fun findsAPlantedFlawWithNothingButTheApp() {
        val r = ToolSandbox.read(app, pack, listOf(PickedFile("orders.js", "db.query('SELECT * FROM t WHERE id=' + req.query.id)\n".toByteArray()), PickedFile("notes.txt", "hello\n".toByteArray())))
        assertEquals(271, r.toolsRun); assertEquals(0, r.toolsFailed)
        assertEquals(listOf("orders.js:1"), r.findings.map { "${it.file}:${it.line}" })
    }

    @Test fun everyRunStartsClean() {
        assertEquals("""{"was":"none"}""", raw("globalThis.armorRead=async()=>{const was=globalThis.left??'none';globalThis.left='x';return{was}}"))
        assertEquals("""{"was":"none"}""", raw("globalThis.armorRead=async()=>{const was=globalThis.left??'none';globalThis.left='x';return{was}}"))
    }

    @Test fun theBoxOffersNothingThatReachesOut() {
        val r = JSONObject(raw("globalThis.armorRead=async()=>Object.fromEntries(['fetch','XMLHttpRequest','WebSocket','require','process','std','os','android','Java','setTimeout'].map(k=>[k,typeof globalThis[k]]))"))
        for (k in r.keys()) assertEquals(k, "undefined", r.getString(k))
    }

    @Test fun aRunawayToolIsStopped() {
        val e = assertThrows(IllegalStateException::class.java) { raw("globalThis.armorRead=async()=>{for(;;);}", 2) }
        assertTrue(e.message, e.message!!.contains("too long"))
        assertThrows(IllegalStateException::class.java) { raw("globalThis.armorRead=async()=>{const a=[];for(;;)a.push(new Uint8Array(1e7).fill(1));}") }
        assertEquals("""{"ok":1}""", raw("globalThis.armorRead=async()=>({ok:1})"))
    }
}
