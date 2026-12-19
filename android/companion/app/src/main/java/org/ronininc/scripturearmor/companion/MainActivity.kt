package org.ronininc.scripturearmor.companion

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.os.Bundle
import android.view.LayoutInflater
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import org.ronininc.scripturearmor.companion.databinding.ActivityMainBinding
import org.ronininc.scripturearmor.companion.databinding.ItemMacNodeBinding
import java.io.File
import java.util.UUID

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var store: NodeStore
    private val client = NodeClient()
    private val nodes = mutableListOf<MacNode>()
    private val tools = mutableListOf<BoxedTool>()
    private var photoFile: File? = null
    private var healthJob: Job? = null

    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) toast("Camera permission is required to scan or capture.")
    }
    private val qrScan = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val payload = result.data?.getStringExtra(QrScanActivity.EXTRA_PAYLOAD) ?: return@registerForActivityResult
        pairFromPayload(payload)
    }
    private val capture = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val path = result.data?.getStringExtra(CaptureActivity.EXTRA_PATH) ?: return@registerForActivityResult
        photoFile = File(path)
        binding.preview.setImageBitmap(BitmapFactory.decodeFile(path))
        appendLog("Captured field photo ${photoFile?.name}")
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CompanionInsets.enableEdgeToEdge(this)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        CompanionInsets.applySystemBars(binding.mainScroll, includeIme = true)
        store = NodeStore(this)
        nodes += store.load()
        renderNodes()

        binding.scanQr.setOnClickListener { ensureCamera { qrScan.launch(Intent(this, QrScanActivity::class.java)) } }
        binding.pairCode.setOnClickListener { pairFromHostAndCode() }
        binding.capturePhoto.setOnClickListener { ensureCamera { capture.launch(Intent(this, CaptureActivity::class.java)) } }
        binding.uploadPhoto.setOnClickListener { uploadPhoto() }
        binding.loadAnalyzers.setOnClickListener { loadAnalyzers() }
        binding.humanGate.setOnCheckedChangeListener { _, checked -> binding.runAnalyzers.isEnabled = checked }
        binding.runAnalyzers.setOnClickListener { runAnalyzers() }
    }

    override fun onResume() {
        super.onResume()
        healthJob?.cancel()
        healthJob = lifecycleScope.launch {
            while (isActive) {
                refreshHealth()
                delay(4000)
            }
        }
    }

    override fun onPause() {
        healthJob?.cancel()
        super.onPause()
    }

    private fun pairFromHostAndCode() {
        val host = binding.hostField.text.toString()
        val code = binding.codeField.text.toString()
        try {
            val target = CompanionProtocol.targetFromHost(host, code)
            beginPair(target)
        } catch (e: Exception) {
            toast(e.message ?: "invalid host")
        }
    }

    private fun pairFromPayload(payload: String) {
        try {
            beginPair(CompanionProtocol.parseQrOrLink(payload))
        } catch (e: Exception) {
            toast(e.message ?: "invalid QR")
        }
    }

    private fun beginPair(target: CompanionProtocol.PairTarget) {
        lifecycleScope.launch {
            setStatus("Downloading Ronin Local CA from ${target.host}…")
            try {
                val pem = withContext(Dispatchers.IO) { client.fetchCa(target.host, target.setupPort) }
                val fingerprint = CompanionProtocol.fingerprintSha256(pem.toByteArray())
                AlertDialog.Builder(this@MainActivity)
                    .setTitle("Trust Ronin Local CA?")
                    .setMessage("Mac ${target.host}\nSHA-256\n$fingerprint\n\nTrust this CA only for this Mac node on the local LAN or private Headscale/Tailscale mesh.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Trust and pair") { _, _ -> finishPair(target, pem) }
                    .show()
            } catch (e: Exception) {
                setStatus("CA download failed: ${e.message}")
            }
        }
    }

    private fun finishPair(target: CompanionProtocol.PairTarget, pem: String) {
        lifecycleScope.launch {
            setStatus("Pairing with ${target.host}…")
            try {
                val node = MacNode(
                    id = UUID.randomUUID().toString(),
                    label = target.host,
                    host = target.host,
                    appPort = target.appPort,
                    setupPort = target.setupPort,
                    caPem = pem,
                )
                val cookie = withContext(Dispatchers.IO) {
                    when {
                        !target.pairToken.isNullOrBlank() -> client.pairWithToken(node, target.pairToken)
                        !target.pairCode.isNullOrBlank() -> client.pairWithCode(node, target.pairCode)
                        else -> throw IllegalStateException("scan the QR or enter the six-digit code")
                    }
                }
                node.cookie = cookie
                val family = withContext(Dispatchers.IO) { client.family(node) }
                if (family.status != 200) throw IllegalStateException("paired, but /family failed (${family.status})")
                node.localMacId = CompanionProtocol.localMacId(family.body) ?: "mac-local"
                node.label = CompanionProtocol.localMacName(family.body) ?: target.host
                val macIds = macIdsFromFamily(family.body)
                if (macIds.isNotEmpty()) {
                    withContext(Dispatchers.IO) { client.pairMacs(node, macIds) }
                }
                nodes.removeAll { it.host == node.host && it.appPort == node.appPort }
                nodes += node
                store.save(nodes)
                renderNodes()
                setStatus("Paired ${node.label}. ${nodes.size} live Mac session(s).")
            } catch (e: Exception) {
                setStatus("Pairing failed: ${e.message}")
            }
        }
    }

    private suspend fun refreshHealth() {
        val snapshot = nodes.toList()
        for (node in snapshot) {
            val health = withContext(Dispatchers.IO) {
                try {
                    CompanionProtocol.resolveLanOrRefuse(node.host)
                    val ping = client.ping(node)
                    val family = if (!node.cookie.isNullOrBlank()) client.family(node) else null
                    NodeHealth(
                        reachable = ping.status == 200,
                        paired = family?.status == 200,
                        latencyMs = ping.latencyMs,
                        detail = when {
                            ping.status != 200 -> "HTTPS ping failed (${ping.status})"
                            family == null -> "reachable, not paired"
                            family.status == 401 -> "session expired"
                            family.status != 200 -> "family ${family.status}"
                            else -> "live"
                        },
                        checkedAt = System.currentTimeMillis(),
                    )
                } catch (e: Exception) {
                    NodeHealth(detail = e.message ?: "unreachable", checkedAt = System.currentTimeMillis())
                }
            }
            node.health = health
        }
        renderNodes()
        val live = nodes.count { it.health.paired }
        setStatus("$live / ${nodes.size} Mac node(s) live")
    }

    private fun renderNodes() {
        binding.nodeRow.removeAllViews()
        binding.emptyNodes.visibility = if (nodes.isEmpty()) android.view.View.VISIBLE else android.view.View.GONE
        val inflater = LayoutInflater.from(this)
        for (node in nodes) {
            val item = ItemMacNodeBinding.inflate(inflater, binding.nodeRow, false)
            item.nodeLabel.text = node.label
            item.nodeHost.text = "${node.host}:${node.appPort}"
            val latency = node.health.latencyMs?.let { " · ${it} ms" } ?: ""
            item.nodeHealth.text = "${node.health.detail}$latency"
            item.nodeHealth.setTextColor(
                ContextCompat.getColor(this, if (node.health.paired) R.color.green else R.color.gold),
            )
            item.nodeTarget.setOnCheckedChangeListener(null)
            item.nodeTarget.isChecked = node.targeted
            item.nodeTarget.setOnCheckedChangeListener { _, checked ->
                node.targeted = checked
                store.save(nodes)
            }
            item.nodeUnpair.setOnClickListener { unpair(node) }
            binding.nodeRow.addView(item.root)
        }
    }

    private fun targeted(): List<MacNode> = nodes.filter { it.targeted && !it.cookie.isNullOrBlank() }

    private fun uploadPhoto() {
        val file = photoFile
        if (file == null || !file.exists()) {
            toast("Capture a field photo first.")
            return
        }
        val targets = targeted()
        if (targets.isEmpty()) {
            toast("Target at least one paired Mac.")
            return
        }
        lifecycleScope.launch {
            val bytes = withContext(Dispatchers.IO) { file.readBytes() }
            val results = targets.map { node ->
                node.label to withContext(Dispatchers.IO) {
                    try {
                        client.upload(node, file.name, "image/jpeg", bytes)
                    } catch (e: Exception) {
                        HttpResult(0, e.message ?: "upload failed")
                    }
                }
            }
            results.forEach { (label, res) ->
                appendLog("$label upload: ${if (res.status == 200) "saved" else "failed ${res.status} ${res.body}"}")
            }
            setStatus("Field photo sent to ${results.count { it.second.status == 200 }} Mac node(s).")
        }
    }

    private fun loadAnalyzers() {
        val node = targeted().firstOrNull() ?: nodes.firstOrNull { !it.cookie.isNullOrBlank() }
        if (node == null) {
            toast("Pair a Mac first.")
            return
        }
        lifecycleScope.launch {
            try {
                val res = withContext(Dispatchers.IO) { client.boxed(node) }
                if (res.status != 200) throw IllegalStateException("boxed list ${res.status}")
                tools.clear()
                val arr = JSONObject(res.body).optJSONArray("tools")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val t = arr.getJSONObject(i)
                        tools += BoxedTool(t.getString("id"), t.optString("name", t.getString("id")))
                    }
                }
                renderTools()
                setStatus("Loaded ${tools.size} boxed analyzers from ${node.label}.")
            } catch (e: Exception) {
                setStatus("Could not load analyzers: ${e.message}")
            }
        }
    }

    private fun renderTools() {
        binding.toolList.removeAllViews()
        for (tool in tools) {
            val box = CheckBox(this).apply {
                text = "${tool.name} (${tool.id})"
                isChecked = tool.selected
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.white))
                setOnCheckedChangeListener { _, checked -> tool.selected = checked }
            }
            binding.toolList.addView(box)
        }
    }

    private fun runAnalyzers() {
        if (!binding.humanGate.isChecked) {
            toast("Confirm manual intake before running boxed analyzers.")
            return
        }
        val selected = tools.filter { it.selected }.map { it.id }
        if (selected.isEmpty()) {
            toast("Select at least one boxed analyzer.")
            return
        }
        val targets = targeted()
        if (targets.isEmpty()) {
            toast("Target at least one paired Mac.")
            return
        }
        AlertDialog.Builder(this)
            .setTitle("Confirm manual intake")
            .setMessage("Run ${selected.size} boxed analyzer(s) on ${targets.joinToString { it.label }}? Each Mac runs locally. This node never opens external egress.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Run") { _, _ ->
                lifecycleScope.launch {
                    for (node in targets) {
                        val res = withContext(Dispatchers.IO) {
                            try {
                                client.runBoxed(node, selected, confirmed = true)
                            } catch (e: Exception) {
                                HttpResult(0, e.message ?: "run failed")
                            }
                        }
                        appendLog("${node.label} arsenal: ${res.status} ${res.body.take(240)}")
                    }
                    binding.humanGate.isChecked = false
                    setStatus("Boxed analyzer sequencing finished on targeted Mac node(s).")
                }
            }
            .show()
    }

    private fun unpair(node: MacNode) {
        lifecycleScope.launch {
            withContext(Dispatchers.IO) {
                try {
                    client.unpair(node)
                } catch (_: Exception) {
                }
            }
            nodes.removeAll { it.id == node.id }
            store.save(nodes)
            renderNodes()
            setStatus("Unpaired ${node.label}.")
        }
    }

    private fun macIdsFromFamily(body: String): List<String> {
        return try {
            val macs = JSONObject(body).optJSONObject("family")?.optJSONArray("macs") ?: return emptyList()
            (0 until macs.length()).map { macs.getJSONObject(it).getString("id") }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun ensureCamera(then: () -> Unit) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) then()
        else permission.launch(Manifest.permission.CAMERA)
    }

    private fun setStatus(text: String) {
        binding.statusLine.text = text
    }

    private fun appendLog(text: String) {
        binding.logView.append(text + "\n")
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()
}
