package org.ronininc.scripturearmor.companion

import android.animation.ValueAnimator
import android.view.View
import android.view.accessibility.AccessibilityManager
import android.view.animation.DecelerateInterpolator
import androidx.core.content.ContextCompat

/** Short, interruptible visual-only motion. No layout parameter, accessibility or touch target is changed. */
internal object SectionMotion {
    const val DURATION_MS = 180L
    const val TRAVEL_DP = 4f

    fun permitted(changed: Boolean, animate: Boolean, systemAnimatorsEnabled: Boolean, touchExploration: Boolean): Boolean =
        changed && animate && systemAnimatorsEnabled && !touchExploration

    fun reset(page: View) {
        page.animate().cancel()
        page.alpha = 1f
        page.translationY = 0f
    }

    fun enter(page: View, changed: Boolean, animate: Boolean) {
        val a11y = ContextCompat.getSystemService(page.context, AccessibilityManager::class.java)
        if (!permitted(changed, animate, ValueAnimator.areAnimatorsEnabled(), a11y?.isTouchExplorationEnabled == true)) {
            reset(page)
            return
        }
        // Keep text visible throughout, moving the surface only a few pixels; header/menu remain stationary.
        page.alpha = 0.92f
        page.translationY = TRAVEL_DP * page.resources.displayMetrics.density
        page.animate().alpha(1f).translationY(0f)
            .setDuration(DURATION_MS)
            .setInterpolator(DecelerateInterpolator())
            .start()
    }
}
