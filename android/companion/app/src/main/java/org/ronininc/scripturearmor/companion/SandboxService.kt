package org.ronininc.scripturearmor.companion

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream

/** One check, as it crosses into the sealed process: the tools and copies of the chosen files. */
object SandboxWire {
    const val RUN = IBinder.FIRST_CALL_TRANSACTION
    private const val MAX_PART = 16 * 1024 * 1024
    private const val MAX_FILES = 200

    class Job(val script: ByteArray, val names: List<ByteArray>, val data: List<ByteArray>)

    fun send(out: OutputStream, script: ByteArray, files: List<PickedFile>) = DataOutputStream(out.buffered()).run {
        part(script); writeInt(files.size)
        for (f in files) { part(f.name.toByteArray()); part(f.bytes) }
        flush()
    }

    fun receive(input: InputStream): Job = DataInputStream(input.buffered()).run {
        val script = part(); val n = readInt()
        require(n in 0..MAX_FILES)
        val names = ArrayList<ByteArray>(); val data = ArrayList<ByteArray>()
        repeat(n) { names += part(); data += part() }
        Job(script, names, data)
    }

    private fun DataOutputStream.part(b: ByteArray) { writeInt(b.size); write(b) }
    private fun DataInputStream.part(): ByteArray { val n = readInt(); require(n in 0..MAX_PART); return ByteArray(n).also { readFully(it) } }
}

/**
 * Armor's sealed box. The manifest gives it an isolated process: its own user ID with no
 * permissions, no internet and no access to the app's or the phone's files. It gets one pipe in and
 * one pipe out, runs one check, and ends itself.
 */
class SandboxService : Service() {
    override fun onBind(intent: Intent?): IBinder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code != SandboxWire.RUN) return super.onTransact(code, data, reply, flags)
            val input = ParcelFileDescriptor.CREATOR.createFromParcel(data)
            val output = ParcelFileDescriptor.CREATOR.createFromParcel(data)
            val seconds = data.readInt()
            Thread(null, { work(input, output, seconds) }, "armor-engine", 8L * 1024 * 1024).start()
            return true
        }
    }

    private fun work(input: ParcelFileDescriptor, output: ParcelFileDescriptor, seconds: Int) {
        try {
            ParcelFileDescriptor.AutoCloseOutputStream(output).use { out ->
                val answer = try {
                    // Never run a tool anywhere but in the sealed process.
                    check(sealed(Process.myUid())) { "This process is not sealed, so nothing was run." }
                    val job = ParcelFileDescriptor.AutoCloseInputStream(input).use { SandboxWire.receive(it) }
                    ArmorEngine.run(job.script, job.names.toTypedArray(), job.data.toTypedArray(), MEMORY, seconds)
                } catch (e: Throwable) {
                    byteArrayOf(0) + (e.message ?: "The sealed engine could not start.").toByteArray()
                }
                out.write(answer)
            }
        } finally {
            Process.killProcess(Process.myPid())
        }
    }

    companion object {
        private const val MEMORY = 512L * 1024 * 1024

        /** Android gives isolated processes user IDs from two reserved ranges. */
        fun sealed(uid: Int): Boolean = (uid % 100_000) in 90_000..99_999
    }
}
