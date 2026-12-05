package com.coolappstore.everdialer.by.svhp.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Cipherline hardened clipboard manager (API 16+ compatible).
 *
 * - Marks copied items as sensitive (ClipDescription.EXTRA_IS_SENSITIVE) on Android 13+ (API 33+)
 *   so system clipboard overlays and keyboard histories conceal phone numbers, notes, and PII.
 * - Schedules automatic clipboard wiping after [autoClearDelayMs] (default 30 seconds),
 *   clearing ONLY if the clipboard still contains the exact text copied by Cipherline.
 */
object SecureClipboard {

    const val DEFAULT_AUTO_CLEAR_MS: Long = 30_000L

    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingClearRunnable: Runnable? = null

    fun copySensitive(
        context: Context,
        label: String,
        text: CharSequence,
        autoClearDelayMs: Long = DEFAULT_AUTO_CLEAR_MS
    ) {
        val appCtx = context.applicationContext
        val clipboard = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return

        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            clip.description.extras = extras
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            // Backward-compatible hint respected by AOSP/Gboard/FlorisBoard on Android 7–12
            val extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
            clip.description.extras = extras
        }

        clipboard.setPrimaryClip(clip)

        pendingClearRunnable?.let { mainHandler.removeCallbacks(it) }
        if (autoClearDelayMs > 0L) {
            val copiedSnapshot = text.toString()
            val runnable = Runnable {
                clearIfMatches(appCtx, copiedSnapshot)
            }
            pendingClearRunnable = runnable
            mainHandler.postDelayed(runnable, autoClearDelayMs)
        }
    }

    private fun clearIfMatches(context: Context, expectedText: String) {
        try {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            val currentClip = clipboard.primaryClip ?: return
            if (currentClip.itemCount > 0) {
                val currentText = currentClip.getItemAt(0)?.coerceToText(context)?.toString()
                if (currentText == expectedText) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        clipboard.clearPrimaryClip()
                    } else {
                        // API 16–27 fallback: overwrite primary clip with empty entry
                        clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            }
        } catch (_: Exception) {
            // Clipboard access may be restricted while app is backgrounded on Android 10+
        }
    }
}
