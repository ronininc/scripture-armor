package org.ronininc.scripturearmor.companion

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** The paired Macs and their sign-in cookies, kept in the vault. */
class NodeStore(context: Context, private val vault: PhoneVault = PhoneVault(context)) {
    private val old = File(context.filesDir, "paired-mac-nodes.json")   // unsealed, before 1.2

    fun load(): MutableList<MacNode> {
        vault.adopt(old, RECORD)
        val root = JSONObject((vault.read(RECORD) ?: return mutableListOf()).toString(Charsets.UTF_8))
        val arr = root.optJSONArray("nodes") ?: JSONArray()
        val out = mutableListOf<MacNode>()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            out += MacNode(
                id = o.getString("id"),
                label = o.optString("label", o.getString("host")),
                host = o.getString("host"),
                appPort = o.optInt("appPort", CompanionProtocol.DEFAULT_APP_PORT),
                setupPort = o.optInt("setupPort", CompanionProtocol.DEFAULT_SETUP_PORT),
                caPem = o.getString("caPem"),
                cookie = o.optString("cookie").ifBlank { null },
                localMacId = o.optString("localMacId").ifBlank { null },
                targeted = o.optBoolean("targeted", true),
            )
        }
        return out
    }

    fun save(nodes: List<MacNode>) {
        val arr = JSONArray()
        for (n in nodes) {
            arr.put(
                JSONObject()
                    .put("id", n.id)
                    .put("label", n.label)
                    .put("host", n.host)
                    .put("appPort", n.appPort)
                    .put("setupPort", n.setupPort)
                    .put("caPem", n.caPem)
                    .put("cookie", n.cookie ?: "")
                    .put("localMacId", n.localMacId ?: "")
                    .put("targeted", n.targeted),
            )
        }
        vault.write(RECORD, JSONObject().put("schema", 1).put("nodes", arr).toString().toByteArray())
    }

    /** Only after the owner chooses to: the saved pairings can no longer be opened. */
    fun erase() {
        old.delete()
        vault.delete(RECORD)
    }

    private companion object { const val RECORD = "paired-macs" }
}
