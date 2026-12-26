package org.ronininc.scripturearmor.companion

import android.os.Looper
import org.robolectric.Shadows.shadowOf
import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.View
import android.widget.TextView
import android.widget.Button
import androidx.appcompat.app.AlertDialog
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import org.junit.Assert.assertTrue
import org.robolectric.shadows.ShadowDialog
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RuntimeEnvironment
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
        val pages = listOf(R.id.pageCheck, R.id.pageMacs, R.id.pagePhoto, R.id.pageTools)
        assertFalse(activity.findViewById<View>(R.id.checkFiles).isEnabled)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.checkResult).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.logToggle).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.manualPairFields).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.preview).visibility)
        assertFalse(activity.findViewById<View>(R.id.uploadPhoto).isEnabled)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.humanGate).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.runAnalyzers).visibility)
        for ((index, page) in pages.withIndex()) {
            activity.findViewById<View>(R.id.sectionMenu).performClick()
            val dialog = ShadowDialog.getLatestDialog() as AlertDialog
            dialog.listView.performItemClick(dialog.listView.adapter.getView(index, null, dialog.listView), index, dialog.listView.adapter.getItemId(index))
            for (other in pages) assertEquals(if (other == page) View.VISIBLE else View.GONE, activity.findViewById<View>(other).visibility)
            shadowOf(Looper.getMainLooper()).idleFor(java.time.Duration.ofMillis(250))
            assertEquals(1f, activity.findViewById<View>(page).alpha, .001f)
            assertEquals(0f, activity.findViewById<View>(page).translationY, .001f)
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

    @Test
    fun manualPairFieldsAreOnlyShownOnExplicitRequest() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        activity.findViewById<View>(R.id.sectionMenu).performClick()
        val dialog = ShadowDialog.getLatestDialog() as AlertDialog
        dialog.listView.performItemClick(dialog.listView.adapter.getView(1, null, dialog.listView), 1, dialog.listView.adapter.getItemId(1))
        val fields = activity.findViewById<View>(R.id.manualPairFields)
        assertEquals(View.GONE, fields.visibility)
        activity.findViewById<View>(R.id.manualPairToggle).performClick()
        assertEquals(View.VISIBLE, fields.visibility)
        activity.findViewById<View>(R.id.manualPairToggle).performClick()
        assertEquals(View.GONE, fields.visibility)
    }

    @Test
    fun sourceChooserRequiresApplyAndKeepsSingleScanView() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val source = activity.findViewById<Button>(R.id.sourceMenu)
        assertTrue(source.text.contains("Offline app"))
        source.performClick()
        var chooser = ShadowDialog.getLatestDialog() as AlertDialog
        chooser.listView.performItemClick(chooser.listView.adapter.getView(1, null, chooser.listView), 1, chooser.listView.adapter.getItemId(1))
        chooser.getButton(AlertDialog.BUTTON_NEGATIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(source.text.contains("Offline app"))
        source.performClick()
        chooser = ShadowDialog.getLatestDialog() as AlertDialog
        chooser.listView.performItemClick(chooser.listView.adapter.getView(1, null, chooser.listView), 1, chooser.listView.adapter.getItemId(1))
        chooser.getButton(AlertDialog.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(source.text.contains("GitHub"))
        assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.pageCheck).visibility)
        assertEquals(View.GONE, activity.findViewById<View>(R.id.pageMacs).visibility)
    }

    @Test
    @Config(sdk = [34], qualifiers = "w320dp-h640dp-xhdpi")
    fun narrowScreenKeepsMenuAndScanActionsInsideSystemBars() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val root = activity.findViewById<View>(R.id.mainRoot)
        val inset = WindowInsetsCompat.Builder()
            .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, 48, 0, 0))
            .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 0, 50))
            .setInsets(WindowInsetsCompat.Type.displayCutout(), Insets.of(12, 48, 12, 0)).build()
        ViewCompat.dispatchApplyWindowInsets(root, inset)
        root.measure(View.MeasureSpec.makeMeasureSpec(640, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(1280, View.MeasureSpec.EXACTLY))
        root.layout(0, 0, 640, 1280)
        assertTrue(root.paddingTop >= 48)
        assertTrue(root.paddingBottom >= 50)
        assertTrue(root.paddingLeft >= 12)
        assertTrue(root.paddingRight >= 12)
        val menu = activity.findViewById<View>(R.id.sectionMenu)
        val menuPos = IntArray(2).also(menu::getLocationInWindow)
        assertTrue(menuPos[0] >= 0 && menuPos[0] + menu.width <= 640 - root.paddingRight)
        assertTrue(menuPos[1] >= root.paddingTop)
        val check = activity.findViewById<View>(R.id.checkFiles)
        val checkPos = IntArray(2).also(check::getLocationInWindow)
        assertTrue(checkPos[1] + check.height <= 1280 - root.paddingBottom)
        assertTrue(menu.height >= 96)
    }

    @Test
    @Config(sdk = [34], qualifiers = "w640dp-h320dp-land-xhdpi")
    fun landscapeMenuRemainsAboveScrollableContent() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        val root = activity.findViewById<View>(R.id.mainRoot)
        ViewCompat.dispatchApplyWindowInsets(root, WindowInsetsCompat.Builder()
            .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, 48, 0, 0))
            .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 50, 0)).build())
        root.measure(View.MeasureSpec.makeMeasureSpec(1280, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(640, View.MeasureSpec.EXACTLY))
        root.layout(0, 0, 1280, 640)
        val bar = activity.findViewById<View>(R.id.topBar)
        val scroll = activity.findViewById<View>(R.id.mainScroll)
        assertTrue(bar.bottom <= scroll.top)
        assertTrue(scroll.height > 0)
        assertTrue(scroll.right <= 1280 - root.paddingRight)
    }
    @Test
    @Config(sdk = [34], qualifiers = "w320dp-h640dp-xhdpi")
    fun largerFontKeepsHeaderAndMenuWithinNarrowWidth() {
        RuntimeEnvironment.setFontScale(1.5f)
        try {
            val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
            val root = activity.findViewById<View>(R.id.mainRoot)
            ViewCompat.dispatchApplyWindowInsets(root, WindowInsetsCompat.Builder()
                .setInsets(WindowInsetsCompat.Type.statusBars(), Insets.of(0, 48, 0, 0))
                .setInsets(WindowInsetsCompat.Type.navigationBars(), Insets.of(0, 0, 0, 50)).build())
            root.measure(View.MeasureSpec.makeMeasureSpec(640, View.MeasureSpec.EXACTLY), View.MeasureSpec.makeMeasureSpec(1280, View.MeasureSpec.EXACTLY))
            root.layout(0, 0, 640, 1280)
            val menu = activity.findViewById<View>(R.id.sectionMenu)
            val title = activity.findViewById<TextView>(R.id.brandTitle)
            assertTrue(title.width > 0)
            assertTrue(title.right <= menu.left)
            assertTrue(menu.right <= 640 - root.paddingRight)
            assertTrue(menu.height >= 96)
            val scroll = activity.findViewById<View>(R.id.mainScroll)
            assertTrue(scroll.top >= activity.findViewById<View>(R.id.topBar).bottom)
            assertTrue(scroll.height > 0)
        } finally {
            RuntimeEnvironment.setFontScale(1.0f)
        }
    }

    @Test
    fun reducedMotionAndTouchExplorationSkipAnimation() {
        assertTrue(SectionMotion.permitted(true, true, true, false))
        assertFalse(SectionMotion.permitted(false, true, true, false))
        assertFalse(SectionMotion.permitted(true, false, true, false))
        assertFalse(SectionMotion.permitted(true, true, false, false))
        assertFalse(SectionMotion.permitted(true, true, true, true))
        assertTrue(SectionMotion.DURATION_MS in 150L..220L)
    }

    @Test
    fun interruptedMotionResetsVisiblePageWithoutLayoutChanges() {
        val activity = Robolectric.buildActivity(MainActivity::class.java).setup().get()
        fun go(index: Int) {
            activity.findViewById<View>(R.id.sectionMenu).performClick()
            val dialog = ShadowDialog.getLatestDialog() as AlertDialog
            dialog.listView.performItemClick(dialog.listView.adapter.getView(index, null, dialog.listView), index, dialog.listView.adapter.getItemId(index))
        }
        go(1)
        go(2)
        go(0)
        shadowOf(Looper.getMainLooper()).idleFor(java.time.Duration.ofMillis(250))
        val check = activity.findViewById<View>(R.id.pageCheck)
        assertEquals(View.VISIBLE, check.visibility)
        assertEquals(1f, check.alpha, .001f)
        assertEquals(0f, check.translationY, .001f)
        for (page in intArrayOf(R.id.pageMacs, R.id.pagePhoto, R.id.pageTools)) {
            val v = activity.findViewById<View>(page)
            assertEquals(View.GONE, v.visibility)
            assertEquals(1f, v.alpha, .001f)
            assertEquals(0f, v.translationY, .001f)
        }
    }

}
