package org.ronininc.scripturearmor.companion

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.View
import android.widget.TextView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/** Opens the real screens. The pictures land in app/build/screens for the README. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w411dp-h891dp-xhdpi")
class ScreensTest {
    @org.junit.Before fun key() = lendTestKey()

    @Test
    fun everyTabShowsItsOwnPageOnly() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val tabs = listOf(R.id.tabCheck to R.id.pageCheck, R.id.tabMacs to R.id.pageMacs, R.id.tabPhoto to R.id.pagePhoto, R.id.tabTools to R.id.pageTools)
        assertFalse(activity.findViewById<View>(R.id.checkFiles).isEnabled)
        for ((tab, page) in tabs) {
            activity.findViewById<TextView>(tab).performClick()
            for ((_, other) in tabs) assertEquals(if (other == page) View.VISIBLE else View.GONE, activity.findViewById<View>(other).visibility)
            val root = activity.findViewById<View>(android.R.id.content)
            val w = 822; val h = 1782
            root.measure(View.MeasureSpec.makeMeasureSpec(w, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(h, View.MeasureSpec.EXACTLY))
            root.layout(0, 0, w, h)
            val shot = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            root.draw(Canvas(shot))
            val out = File("build/screens/companion-${activity.resources.getResourceEntryName(page).removePrefix("page").lowercase()}.png")
            out.parentFile!!.mkdirs(); out.outputStream().use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
        }
    }
}
