package org.ronininc.scripturearmor.companion

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** A record is there but cannot be opened: it was altered, or this phone no longer has its key. */
class VaultUnreadable(name: String, cause: Throwable? = null) : Exception("$name in the vault cannot be opened", cause)

/**
 * Everything the app keeps goes through here, always sealed. There is no switch and no plain
 * fallback: if the phone cannot seal, saving fails.
 *
 * Record: "SAV1", a 12-byte nonce, then AES-256-GCM ciphertext and tag. The record's name is
 * authenticated, so one record cannot be passed off as another.
 */
class PhoneVault internal constructor(private val dir: File, private val key: () -> SecretKey) {
    constructor(context: Context) : this(File(context.filesDir, "vault"), keySource)

    @Synchronized
    fun write(name: String, plain: ByteArray) {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, key())   // the keystore picks the nonce
        cipher.updateAAD(aad(name))
        val sealed = cipher.doFinal(plain)
        check(cipher.iv.size == NONCE) { "unexpected nonce size" }
        check(dir.isDirectory || dir.mkdirs()) { "the vault folder could not be made" }
        val target = AtomicFile(file(name))
        val out = target.startWrite()
        try {
            out.write(MAGIC); out.write(cipher.iv); out.write(sealed)
            target.finishWrite(out)
        } catch (e: Exception) {
            target.failWrite(out)
            throw e
        }
    }

    /** Null when there is no such record. Throws [VaultUnreadable] rather than pretend it is empty. */
    @Synchronized
    fun read(name: String): ByteArray? {
        if (!kept(name)) return null
        try {
            val blob = AtomicFile(file(name)).readFully()
            check(blob.size >= MAGIC.size + NONCE + TAG && blob.copyOf(MAGIC.size).contentEquals(MAGIC)) { "not a vault record" }
            val cipher = Cipher.getInstance(TRANSFORM)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG * 8, blob, MAGIC.size, NONCE))
            cipher.updateAAD(aad(name))
            return cipher.doFinal(blob, MAGIC.size + NONCE, blob.size - MAGIC.size - NONCE)
        } catch (e: Exception) {
            throw VaultUnreadable(name, e)
        }
    }

    @Synchronized
    fun delete(name: String) = AtomicFile(file(name)).delete()

    fun names(): List<String> = dir.list().orEmpty().map { it.removeSuffix(BACKUP) }.filter { it.endsWith(SUFFIX) }.map { it.removeSuffix(SUFFIX) }.distinct().sorted()

    /** Moves a file an older version saved in the clear. It is removed only after the sealed copy reads back the same. */
    @Synchronized
    fun adopt(plain: File, name: String) {
        if (!plain.isFile) return
        val bytes = plain.readBytes()
        if (!kept(name)) write(name, bytes)
        else if (!read(name).contentEquals(bytes)) { plain.delete(); return }   // the sealed copy is newer
        check(read(name).contentEquals(bytes)) { "$name did not read back" }
        check(plain.delete()) { "the old unsealed copy could not be removed" }
    }

    /** Android 9 and older can leave only the backup when a save is cut off. AtomicFile puts it back on the next read. */
    private fun kept(name: String) = file(name).let { it.exists() || File(it.path + BACKUP).exists() }

    private fun file(name: String): File {
        require(name.matches(Regex("[a-z0-9][a-z0-9.-]{0,80}")) && !name.contains("..")) { "bad record name" }
        return File(dir, name + SUFFIX)
    }

    private fun aad(name: String) = "scripture-armor/phone-vault/v1/$name".toByteArray()

    companion object {
        private const val TRANSFORM = "AES/GCM/NoPadding"
        private const val ALIAS = "scripture-armor-phone-vault"
        private const val SUFFIX = ".sealed"
        private const val BACKUP = ".bak"
        private const val NONCE = 12
        private const val TAG = 16
        private val MAGIC = "SAV1".toByteArray()

        /** Tests run on a computer, which has no phone key store. Nothing in the app changes this. */
        internal var keySource: () -> SecretKey = ::phoneKey

        /** Made on this phone, held by its key store, and not readable by the app itself. */
        @Synchronized
        private fun phoneKey(): SecretKey {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
        }
    }
}
