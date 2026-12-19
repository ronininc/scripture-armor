package org.ronininc.scripturearmor.companion

data class MacNode(
    val id: String,
    var label: String,
    val host: String,
    val appPort: Int,
    val setupPort: Int,
    var caPem: String,
    var cookie: String? = null,
    var localMacId: String? = null,
    var targeted: Boolean = true,
    var health: NodeHealth = NodeHealth(),
)

data class NodeHealth(
    val reachable: Boolean = false,
    val paired: Boolean = false,
    val latencyMs: Long? = null,
    val detail: String = "not checked",
    val checkedAt: Long = 0L,
)

data class BoxedTool(
    val id: String,
    val name: String,
    var selected: Boolean = true,
)
