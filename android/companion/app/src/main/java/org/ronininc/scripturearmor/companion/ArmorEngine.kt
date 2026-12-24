package org.ronininc.scripturearmor.companion

/** The engine inside the app (src/main/cpp). Loaded only in the sealed process. */
object ArmorEngine {
    init { System.loadLibrary("armorengine") }

    external fun run(script: ByteArray, names: Array<ByteArray>, data: Array<ByteArray>, memory: Long, seconds: Int): ByteArray
}
