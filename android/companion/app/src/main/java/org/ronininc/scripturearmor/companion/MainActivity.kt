package org.ronininc.scripturearmor.companion

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.LayoutInflater
import android.widget.CheckBox
import android.widget.LinearLayout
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
import java.util.UUID

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var store: NodeStore
    private val client = NodeClient()
    private val nodes = mutableListOf<MacNode>()
    private val tools = mutableListOf<BoxedTool>()
    private lateinit var vault: PhoneVault
    private var photoName: String? = null
    private var healthJob: Job? = null
    private val repoTools = RepoTools()
    private var picked: List<PickedFile> = emptyList()
    private var report = ""
    private var individualReports = emptyList<String>()
    private var source = ToolSource.APP
    private var operationStatus = ""

    private val permission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) toast("Camera permission is required to scan or capture.")
    }
    private val qrScan = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val payload = result.data?.getStringExtra(QrScanActivity.EXTRA_PAYLOAD) ?: return@registerForActivityResult
        pairFromPayload(payload)
    }
    private val capture = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val name = result.data?.getStringExtra(CaptureActivity.EXTRA_PHOTO) ?: return@registerForActivityResult
        showPhoto(name)
        appendLog("Captured and sealed field photo $name")
    }

    private val pickFiles = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) loadPicked(uris)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CompanionInsets.enableEdgeToEdge(this)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        CompanionInsets.applySystemBars(binding.mainRoot, includeIme = true)
        vault = PhoneVault(this)
        store = NodeStore(this, vault)
        openVault()
        renderNodes()
        if (savedInstanceState == null) pairFromLauncher(intent)

        binding.scanQr.setOnClickListener { ensureCamera { qrScan.launch(Intent(this, QrScanActivity::class.java)) } }
        binding.pairCode.setOnClickListener { pairFromHostAndCode() }
        binding.manualPairToggle.setOnClickListener {
            val expand = binding.manualPairFields.visibility != android.view.View.VISIBLE
            binding.manualPairFields.visibility = if (expand) android.view.View.VISIBLE else android.view.View.GONE
            binding.manualPairToggle.setText(if (expand) R.string.hide_manual_pair else R.string.show_manual_pair)
        }
        binding.capturePhoto.setOnClickListener { ensureCamera { capture.launch(Intent(this, CaptureActivity::class.java)) } }
        binding.uploadPhoto.setOnClickListener { uploadPhoto() }
        binding.loadAnalyzers.setOnClickListener { loadAnalyzers() }
        binding.humanGate.setOnCheckedChangeListener { _, checked -> binding.runAnalyzers.isEnabled = checked }
        binding.runAnalyzers.setOnClickListener { runAnalyzers() }

        source = when (savedSource()) { "repo" -> ToolSource.REPO; "mac" -> ToolSource.MAC; else -> ToolSource.APP }
        renderSource()
        binding.sourceMenu.setOnClickListener { chooseToolSource() }
        binding.logToggle.setOnClickListener {
            val expand = binding.logView.visibility != android.view.View.VISIBLE
            binding.logView.visibility = if (expand) android.view.View.VISIBLE else android.view.View.GONE
            binding.logToggle.setText(if (expand) R.string.hide_activity else R.string.show_activity)
        }
        binding.chooseFiles.setOnClickListener { pickFiles.launch(arrayOf("*/*")) }
        binding.checkFiles.setOnClickListener { checkFiles() }
        binding.shareReport.setOnClickListener {
            fun share(text: String) = startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), null))
            if (individualReports.isEmpty()) share(report) else {
                val labels = listOf("All findings") + individualReports.indices.map { "Finding ${it + 1} of ${individualReports.size}" }
                AlertDialog.Builder(this).setTitle("Choose scan report").setItems(labels.toTypedArray()) { _, which ->
                    share(if (which == 0) report else individualReports[which - 1])
                }.setNegativeButton("Cancel", null).show()
            }
        }
        binding.sectionMenu.setOnClickListener { openSectionMenu() }
        showSection(savedInstanceState?.getInt("tab") ?: if (nodes.isEmpty()) 0 else 1, resetScroll = false)
    }

    /** Reads what the app keeps, first sealing anything an older version left in the clear. */
    private fun openVault() {
        try {
            nodes += store.load()
        } catch (_: Exception) {
            // Never overwrite pairings that will not open unless the owner says so.
            AlertDialog.Builder(this)
                .setTitle(R.string.vault_unreadable_title)
                .setMessage(R.string.vault_unreadable)
                .setNegativeButton(R.string.vault_leave, null)
                .setPositiveButton(R.string.vault_erase) { _, _ -> keep { store.erase(); vaultLocked = false } }
                .show()
            vaultLocked = true
        }
        try {
            cacheDir.listFiles { f -> f.name.matches(Regex("field-\\d+\\.jpg")) }.orEmpty().forEach { vault.adopt(it, it.name) }
            vault.names().lastOrNull { it.startsWith("field-") }?.let(::showPhoto)
        } catch (_: Exception) {
            toast(getString(R.string.photo_unreadable))
        }
    }

    private var vaultLocked = false

    private fun saveNodes() {
        if (vaultLocked) toast(getString(R.string.vault_not_saved)) else keep { store.save(nodes) }
    }

    /** Saves to the vault or says that it was not saved. It is never saved unsealed instead. */
    private fun keep(save: () -> Unit) {
        try { save() } catch (_: Exception) { toast(getString(R.string.vault_not_saved)) }
    }

    private fun savedSource(): String {
        val old = getPreferences(MODE_PRIVATE)
        old.getString("tools", null)?.let { value ->
            keep { vault.write(SOURCE, value.toByteArray()); old.edit().clear().commit() }
            return value
        }
        return try { vault.read(SOURCE)?.toString(Charsets.UTF_8) } catch (_: Exception) { null } ?: "app"
    }

    private fun showPhoto(name: String) {
        try {
            val bytes = vault.read(name) ?: return
            photoName = name
            binding.preview.setImageBitmap(PhotoTurn.upright(bytes))
            binding.preview.visibility = android.view.View.VISIBLE
            binding.photoEmpty.visibility = android.view.View.GONE
            binding.uploadPhoto.isEnabled = true
        } catch (_: Exception) {
            toast(getString(R.string.photo_unreadable))
        }
    }

    private var tabIndex = 0

    private val sections = intArrayOf(R.string.tab_check, R.string.tab_macs, R.string.tab_photo, R.string.tab_tools)

    private fun showSection(index: Int, resetScroll: Boolean = true) {
        val pages = listOf(binding.pageCheck, binding.pageMacs, binding.pagePhoto, binding.pageTools)
        val next = index.coerceIn(pages.indices)
        val changed = next != tabIndex
        tabIndex = next
        pages.forEachIndexed { i, page ->
            SectionMotion.reset(page)
            page.visibility = if (i == tabIndex) android.view.View.VISIBLE else android.view.View.GONE
        }
        binding.sectionTitle.setText(sections[tabIndex])
        binding.sectionMenu.contentDescription = getString(R.string.menu_label) + ", " + getString(sections[tabIndex])
        if (resetScroll) binding.mainScroll.scrollTo(0, 0)
        SectionMotion.enter(pages[tabIndex], changed, resetScroll)
    }

    private fun openSectionMenu() {
        val labels = sections.map(::getString) + listOf("Secure files", getString(R.string.check_help), getString(R.string.network_help))
        AlertDialog.Builder(this)
            .setTitle(R.string.section_menu_title)
            .setSingleChoiceItems(labels.toTypedArray(), tabIndex) { dialog, which ->
                dialog.dismiss()
                when (which) {
                    sections.size -> startActivity(Intent(this, SecureFilesActivity::class.java))
                    sections.size + 1 -> AlertDialog.Builder(this).setTitle(R.string.check_help)
                        .setMessage(R.string.check_help_text).setPositiveButton(R.string.done, null).show()
                    sections.size + 2 -> AlertDialog.Builder(this).setTitle(R.string.network_help)
                        .setMessage(R.string.lan_only).setPositiveButton(R.string.done, null).show()
                    else -> showSection(which)
                }
            }.setNegativeButton(R.string.cancel, null).show()
    }

    private fun renderSource() {
        val label = when (source) {
            ToolSource.APP -> R.string.source_app_short
            ToolSource.REPO -> R.string.source_repo_short
            ToolSource.MAC -> R.string.source_mac_short
        }
        binding.sourceMenu.text = getString(R.string.source_compact, getString(label))
    }

    private fun chooseToolSource() {
        val choices = listOf(ToolSource.APP, ToolSource.REPO, ToolSource.MAC)
        val labels = intArrayOf(R.string.source_app, R.string.source_repo, R.string.source_mac)
        var pending = choices.indexOf(source)
        AlertDialog.Builder(this).setTitle(R.string.source_title)
            .setSingleChoiceItems(labels.map(::getString).toTypedArray(), pending) { _, which -> pending = which }
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.source_apply) { _, _ ->
                source = choices[pending]
                keep { vault.write(SOURCE, when (source) {
                    ToolSource.APP -> "app"
                    ToolSource.REPO -> "repo"
                    ToolSource.MAC -> "mac"
                }.toByteArray()) }
                renderSource()
            }.show()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putInt("tab", tabIndex)
        super.onSaveInstanceState(outState)
    }

    private fun loadPicked(uris: List<android.net.Uri>) {
        lifecycleScope.launch {
            try {
                picked = withContext(Dispatchers.IO) {
                    require(uris.size <= MAX_FILES) { "Choose up to $MAX_FILES files." }
                    var total = 0L
                    val used = mutableSetOf<String>()
                    uris.map { uri ->
                        val shown = contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null }
                        val base = (shown ?: "file").replace('/', '_').ifBlank { "file" }
                        var name = base; var n = 2
                        while (!used.add(name)) name = "${n++}-$base"
                        val out = java.io.ByteArrayOutputStream()
                        contentResolver.openInputStream(uri)!!.use { input ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val got = input.read(buffer); if (got < 0) break
                                total += got; require(total <= MAX_TOTAL) { "Those files are over 8 MB together. Choose fewer." }
                                out.write(buffer, 0, got)
                            }
                        }
                        PickedFile(name, out.toByteArray())
                    }
                }
                binding.fileList.text = picked.joinToString("\n") { it.name }
                binding.checkFiles.isEnabled = true
            } catch (e: Exception) {
                toast(e.message ?: "Those files could not be read.")
            }
        }
    }

    private fun checkFiles() {
        val files = picked
        if (files.isEmpty()) return
        val preferred = source
        val mac = targeted().firstOrNull() ?: nodes.firstOrNull { !it.cookie.isNullOrBlank() }
        binding.checkFiles.isEnabled = false
        binding.shareReport.visibility = android.view.View.GONE
        individualReports = emptyList()
        binding.checkResult.visibility = android.view.View.VISIBLE
        binding.checkResult.text = getString(R.string.streaming)
        lifecycleScope.launch {
            try {
                val stream = withContext(Dispatchers.IO) {
                    ToolStream.open(preferred, mapOf(
                        ToolSource.APP to { ToolPack.verified(assets.open("mobile-tools.json").use { it.readBytes() }.toString(Charsets.UTF_8), assets.open("mobile-tools.js").use { it.readBytes() }, "this app") },
                        ToolSource.REPO to { repoTools.fetch() },
                        ToolSource.MAC to { client.mobileTools(mac ?: throw IllegalStateException("no Mac is paired")) },
                    ))
                }
                binding.checkResult.text = getString(R.string.reading, stream.pack.toolCount, stream.pack.from)
                val result = withContext(Dispatchers.IO) { ToolSandbox.read(this@MainActivity, stream.pack, files) }
                report = ToolSandbox.report(result, stream.pack, files.map { it.name })
                individualReports = ToolSandbox.individualReports(result)
                binding.checkResult.text = listOfNotNull(stream.note, report).joinToString("\n\n")
                binding.shareReport.visibility = android.view.View.VISIBLE
            } catch (e: Exception) {
                binding.checkResult.text = e.message ?: "The check did not finish."
            } finally {
                binding.checkFiles.isEnabled = true
            }
        }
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

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        pairFromLauncher(intent)
    }

    /** A link from Ronin Launcher goes through the same question as a scanned QR: nothing pairs until the owner agrees. */
    private fun pairFromLauncher(intent: Intent) {
        if (intent.action != "$packageName.PAIR") return
        val link = intent.getStringExtra("link") ?: return
        intent.removeExtra("link")
        pairFromPayload(link)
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
                saveNodes()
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
        binding.nodeStatus.text = if (nodes.isEmpty()) getString(R.string.no_nodes_compact) else getString(R.string.node_health, live, nodes.size)
    }

    private fun renderNodes() {
        val live = nodes.count { it.health.paired }
        binding.nodeStatus.text = if (nodes.isEmpty()) getString(R.string.no_nodes_compact) else getString(R.string.node_health, live, nodes.size)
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
                saveNodes()
            }
            item.nodeUnpair.setOnClickListener { unpair(node) }
            binding.nodeRow.addView(item.root)
        }
    }

    private fun targeted(): List<MacNode> = nodes.filter { it.targeted && !it.cookie.isNullOrBlank() }

    private fun uploadPhoto() {
        val name = photoName
        if (name == null) {
            toast("Capture a field photo first.")
            return
        }
        val targets = targeted()
        if (targets.isEmpty()) {
            toast("Target at least one paired Mac.")
            return
        }
        lifecycleScope.launch {
            val bytes = try { withContext(Dispatchers.IO) { vault.read(name) } } catch (_: Exception) { null }
            if (bytes == null) { toast(getString(R.string.photo_unreadable)); return@launch }
            val results = targets.map { node ->
                node.label to withContext(Dispatchers.IO) {
                    try {
                        client.upload(node, name, "image/jpeg", bytes)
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
        binding.humanGate.isChecked = false
        val visible = if (tools.isEmpty()) android.view.View.GONE else android.view.View.VISIBLE
        binding.humanGate.visibility = visible
        binding.runAnalyzers.visibility = visible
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
            saveNodes()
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
        operationStatus = text
        binding.statusLine.text = operationStatus
        binding.statusLine.visibility = if (operationStatus.isBlank()) android.view.View.GONE else android.view.View.VISIBLE
    }

    private fun appendLog(text: String) {
        binding.logView.append(text + "\n")
        binding.logToggle.visibility = android.view.View.VISIBLE
    }

    private companion object {
        const val SOURCE = "tool-source"
        const val MAX_FILES = 50
        const val MAX_TOTAL = 8L * 1024 * 1024
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()
}
