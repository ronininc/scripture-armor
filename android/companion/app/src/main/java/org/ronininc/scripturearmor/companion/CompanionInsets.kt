package org.ronininc.scripturearmor.companion

import android.view.View
import androidx.activity.ComponentActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

object CompanionInsets {
    fun enableEdgeToEdge(activity: ComponentActivity) {
        WindowCompat.setDecorFitsSystemWindows(activity.window, false)
        activity.window.statusBarColor = android.graphics.Color.TRANSPARENT
        activity.window.navigationBarColor = android.graphics.Color.TRANSPARENT
    }

    fun applySystemBars(
        root: View,
        includeIme: Boolean = false,
        extraStart: Int = 0,
        extraTop: Int = 0,
        extraEnd: Int = 0,
        extraBottom: Int = 0,
    ) {
        val initialLeft = root.paddingLeft
        val initialTop = root.paddingTop
        val initialRight = root.paddingRight
        val initialBottom = root.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            var types = WindowInsetsCompat.Type.statusBars() or
                WindowInsetsCompat.Type.navigationBars() or
                WindowInsetsCompat.Type.displayCutout()
            if (includeIme) types = types or WindowInsetsCompat.Type.ime()
            val bars = insets.getInsets(types)
            view.setPadding(
                initialLeft + bars.left + extraStart,
                initialTop + bars.top + extraTop,
                initialRight + bars.right + extraEnd,
                initialBottom + bars.bottom + extraBottom,
            )
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    fun applyOverlayInsets(
        overlay: View,
        extraStart: Int = 0,
        extraTop: Int = 0,
        extraEnd: Int = 0,
        extraBottom: Int = 0,
        includeTop: Boolean = false,
    ) {
        val initialLeft = overlay.paddingLeft
        val initialTop = overlay.paddingTop
        val initialRight = overlay.paddingRight
        val initialBottom = overlay.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(overlay) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.statusBars() or
                    WindowInsetsCompat.Type.navigationBars() or
                    WindowInsetsCompat.Type.displayCutout(),
            )
            view.setPadding(
                initialLeft + bars.left + extraStart,
                initialTop + (if (includeTop) bars.top else 0) + extraTop,
                initialRight + bars.right + extraEnd,
                initialBottom + bars.bottom + extraBottom,
            )
            insets
        }
        ViewCompat.requestApplyInsets(overlay)
    }
}
