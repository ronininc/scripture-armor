package org.ronininc.scripturearmor.companion

import org.ronininc.security.ArmorV4
import org.ronininc.security.PhoneIdentityStorage
import java.security.SecureRandom
import java.time.Instant
import java.util.UUID

/**
 * Holder of the owner-approved local peer and durable replay reservations.
 * Uses only the compatible Armor v4 implementation; no scan override or registry authority.
 * Every mutating operation is serialized in this app process. An interrupted open consumes its
 * reservation (fail closed). Capacity exhaustion is also fail closed, not automatic eviction.
 */
internal class SecureFiles(private val vault: PhoneVault) {
    enum class Status { INACTIVE, NO_PEER, READY, BROKEN }
    private val identity = PhoneIdentityStorage(vault)

    fun status(): Status = synchronized(lock) {
        val names = vault.names()
        if (PhoneIdentityStorage.RECORD !in names) {
            if (names.any { it.startsWith("pqc-") }) Status.BROKEN else Status.INACTIVE
        } else try {
            identity.load().use { }
            replay()
            if (PEER in names) { loadPeer(); Status.READY } else Status.NO_PEER
        } catch (_: Exception) { Status.BROKEN }
    }

    fun activate() = synchronized(lock) {
        check(status() == Status.INACTIVE)
        // Persist activation marker before private generation. A crash fails closed, never silently rotates.
        vault.write(MARKER, byteArrayOf(1))
        ArmorV4.Identity.generate(SecureRandom()).use { identity.saveNew(it) }
        vault.write(REPLAY, byteArrayOf())
    }

    fun exportPublic(): ByteArray = synchronized(lock) {
        identity.load().use { it.publicIdentity().publicBlock("Hoid Dismas · Ronin Inc").toByteArray(Charsets.UTF_8) }
    }

    fun parsePeer(bytes: ByteArray): ArmorV4.PublicIdentity {
        require(bytes.size <= 64 * 1024)
        val string = bytes.toString(Charsets.UTF_8).trim()
        return ArmorV4.PublicIdentity.parsePublicBlock(string)
    }

    fun fingerprints(peer: ArmorV4.PublicIdentity): String = listOf(
        "X25519: ${peer.sealingFingerprint()}", "Ed25519: ${peer.signingFingerprint()}",
        "ML-KEM-768: ${peer.kemFingerprint()}", "ML-DSA-65: ${peer.pqSigningFingerprint()}"
    ).joinToString("\n\n")

    /** Caller has explicitly confirmed all four independent fingerprints. */
    fun approvePeer(peer: ArmorV4.PublicIdentity) = synchronized(lock) {
        check(status() in listOf(Status.NO_PEER, Status.READY))
        vault.write(PEER, peer.publicBlock("Owner-approved peer").toByteArray(Charsets.UTF_8))
        check(fingerprints(loadPeer()) == fingerprints(peer))
    }

    fun trustedPeerFingerprints(): String = synchronized(lock) {
        check(status() == Status.READY)
        fingerprints(loadPeer())
    }

    fun sealToConfirmedPeer(bytes: ByteArray, confirmed: String): ByteArray = synchronized(lock) {
        check(trustedPeerFingerprints() == confirmed)
        seal(bytes)
    }

    fun seal(bytes: ByteArray): ByteArray = synchronized(lock) {
        check(status() == Status.READY)
        require(bytes.size <= MAX_FILE)
        identity.load().use { ArmorV4.seal(bytes, it, loadPeer(), Instant.now().plusSeconds(24 * 60 * 60), SecureRandom()).toByteArray(Charsets.UTF_8) }
    }

    /** Explicit owner approval occurs before entry, with only a previously pinned sender. */
    fun open(envelope: ByteArray): ByteArray = synchronized(lock) {
        check(status() == Status.READY)
        require(envelope.size <= MAX_ENVELOPE)
        val frame = envelope.toString(Charsets.UTF_8)
        require(frame.toByteArray(Charsets.UTF_8).contentEquals(envelope))
        identity.load().use { recipient ->
            ArmorV4.open(frame, recipient, loadPeer(), Instant.now()) { header ->
                val id = UUID.fromString(header.canary).toString()
                require(id == header.canary)
                val history = replay()
                if (id in history || history.size >= MAX_REPLAY) false
                else {
                    // The callback follows all signature/pin/expiry checks and precedes decryption.
                    // Save receipt first; if decryption fails, reservation remains consumed.
                    vault.write(REPLAY, (history + id).joinToString("\n").toByteArray(Charsets.UTF_8))
                    check(id in replay())
                    true
                }
            }
        }
    }
    private fun loadPeer(): ArmorV4.PublicIdentity {
        val bytes = vault.read(PEER) ?: error("No trusted peer")
        return try { parsePeer(bytes) } finally { bytes.fill(0) }
    }
    private fun replay(): Set<String> {
        check(vault.read(MARKER)?.contentEquals(byteArrayOf(1)) == true)
        val bytes = vault.read(REPLAY) ?: error("Replay history absent")
        return try {
            if (bytes.isEmpty()) emptySet()
            else bytes.toString(Charsets.UTF_8).split("\n").let { lines ->
                require(lines.size <= MAX_REPLAY && lines.all { UUID.fromString(it).toString() == it } && lines.toSet().size == lines.size)
                lines.toSet()
            }
        } finally { bytes.fill(0) }
    }
    companion object {
        const val MAX_FILE = ArmorV4.MAX_PLAINTEXT
        const val MAX_ENVELOPE = ArmorV4.MAX_PLAINTEXT * 3 + 32768
        private const val MARKER = "pqc-activated-v4"
        private const val REPLAY = "pqc-replay-v4"
        private const val PEER = "pqc-peer-v4"
        private const val MAX_REPLAY = 1024
        private val lock = Any()
    }
}
