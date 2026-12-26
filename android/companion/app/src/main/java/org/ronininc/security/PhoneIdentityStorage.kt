package org.ronininc.security

import org.ronininc.scripturearmor.companion.PhoneVault

/** Adapter to the existing AndroidKeyStore-backed PhoneVault. No private export operation. */
internal class PhoneIdentityStorage(private val vault: PhoneVault) {
    fun load(): ArmorV4.Identity {
        val bytes = vault.read(RECORD) ?: error("Identity inactive")
        return try { IdentityKeyCodec.decode(bytes) } finally { bytes.fill(0) }
    }
    fun saveNew(identity: ArmorV4.Identity) {
        check(RECORD !in vault.names())
        val bytes = IdentityKeyCodec.encode(identity)
        try { vault.write(RECORD, bytes) } finally { bytes.fill(0) }
        load().use { check(it.publicIdentity().publicBlock("armor") == identity.publicIdentity().publicBlock("armor")) }
    }
    companion object { const val RECORD = "pqc-identity-v4" }
}
