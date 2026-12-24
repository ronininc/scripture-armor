package org.ronininc.scripturearmor.companion

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.ExifInterface

/** Which way up a photo is. All in memory: Android's own editor would need the photo unsealed in a file. */
object PhotoTurn {
    private val TURNS = mapOf(90 to ExifInterface.ORIENTATION_ROTATE_90, 180 to ExifInterface.ORIENTATION_ROTATE_180, 270 to ExifInterface.ORIENTATION_ROTATE_270)

    /** Degrees clockwise the picture must be turned to stand upright, as the JPEG says. */
    fun degrees(jpeg: ByteArray): Int {
        val said = ExifInterface(jpeg.inputStream()).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_UNDEFINED)
        return TURNS.entries.firstOrNull { it.value == said }?.key ?: 0
    }

    /** The same JPEG, saying it needs [turn] degrees. Some cameras leave that out and only tell the app. */
    fun marked(jpeg: ByteArray, turn: Int): ByteArray {
        val orientation = TURNS[turn] ?: return jpeg
        if (degrees(jpeg) == turn) return jpeg
        val exif = byteArrayOf(-1, 0xE1.toByte(), 0, 34) + "Exif\u0000\u0000MM\u0000*".toByteArray(Charsets.ISO_8859_1) +
            byteArrayOf(0, 0, 0, 8, 0, 1, 1, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation.toByte(), 0, 0, 0, 0, 0, 0)
        var rest = byteArrayOf()
        var at = 2
        // Keep every header but the old Exif one; the picture itself starts at FF DA.
        while (at + 4 <= jpeg.size && jpeg[at] == (-1).toByte() && jpeg[at + 1] != 0xDA.toByte()) {
            val end = at + 2 + ((jpeg[at + 2].toInt() and 255) shl 8) + (jpeg[at + 3].toInt() and 255)
            if (end > jpeg.size) return jpeg
            val header = jpeg.copyOfRange(at, end)
            if (header[1] != 0xE1.toByte() || !String(header, Charsets.ISO_8859_1).startsWith("Exif", 4)) rest += header
            at = end
        }
        return jpeg.copyOf(2) + exif + rest + jpeg.copyOfRange(at, jpeg.size)
    }

    fun upright(jpeg: ByteArray): Bitmap? {
        val seen = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size) ?: return null
        val turn = degrees(jpeg)
        return if (turn == 0) seen else Bitmap.createBitmap(seen, 0, 0, seen.width, seen.height, Matrix().apply { postRotate(turn.toFloat()) }, true)
    }
}
