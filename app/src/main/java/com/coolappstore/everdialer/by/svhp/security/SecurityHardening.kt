package com.coolappstore.everdialer.by.svhp.security

import android.app.Activity
import android.os.Build
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import java.io.File
import java.io.IOException

/**
 * Cipherline core UI & input security hardening utilities.
 *
 * Compatible from Android API 16+ through API 36+:
 * - FLAG_SECURE (API 1+): blocks screenshots, screen recording, and recent-apps thumbnails.
 * - Tapjacking protection (API 9+ / API 29+ / API 31+): drops touches when obscured by overlays.
 * - Zip Slip canonical path guard (CWE-22).
 * - External Intent phone number & route sanitization.
 */
object SecurityHardening {

    private const val MAX_PHONE_LENGTH = 40
    private val ALLOWED_DIAL_CHARS = Regex("[^0-9+\\-() ]")

    private const val PREFS_NAME = "rivo_prefs"
    private const val KEY_BLOCK_SCREENSHOTS = "block_screenshots"

    /**
     * Reads the user's screenshot-blocking preference (enabled by default for security).
     */
    fun isScreenshotBlockingEnabled(context: android.content.Context): Boolean {
        return try {
            context.getSharedPreferences(PREFS_NAME, android.content.Context.MODE_PRIVATE)
                .getBoolean(KEY_BLOCK_SCREENSHOTS, true)
        } catch (_: Throwable) {
            true
        }
    }

    /**
     * Applies or clears FLAG_SECURE immediately on the given Activity window.
     */
    fun setScreenshotBlocking(activity: Activity, block: Boolean) {
        if (block) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    /**
     * Enforces screenshot/screen-recording blocking on the Activity window when enabled
     * in CipherLine preferences (default: ON). Call in onCreate() and on live preference updates.
     */
    fun applyWindowSecurity(activity: Activity) {
        setScreenshotBlocking(activity, isScreenshotBlockingEnabled(activity))
    }

    /**
     * Enables tapjacking (screen-jacking / overlay clickjacking) defenses on an Activity:
     * 1. Sets filterTouchesWhenObscured = true recursively on the window decor & content root (API 9+).
     * 2. On Android 12+ (API 31+), requests the OS to hide non-system overlay windows when permitted.
     */
    fun enableTapjackingProtection(activity: Activity) {
        val decorView = activity.window?.decorView
        if (decorView != null) {
            applyFilterTouchesRecursively(decorView)
        }
        val contentRoot = activity.findViewById<View>(android.R.id.content)
        if (contentRoot != null) {
            applyFilterTouchesRecursively(contentRoot)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                activity.window.setHideOverlayWindows(true)
            } catch (_: SecurityException) {
                // HIDE_OVERLAY_WINDOWS permission is optional; dispatchTouchEvent guard still enforces protection.
            }
        }
    }

    /**
     * Applies filterTouchesWhenObscured = true to a View and its descendants (API 9+).
     */
    fun applyFilterTouchesRecursively(view: View) {
        view.filterTouchesWhenObscured = true
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                applyFilterTouchesRecursively(view.getChildAt(i))
            }
        }
    }

    /**
     * Returns true if a MotionEvent was obscured by another window overlay directly covering
     * the touched point (tapjacking). When [blockPartial] is true (for high-stakes confirmation
     * prompts), partially obscured windows are also blocked; on the main UI we only block full
     * touch-point obscuration so legitimate system edge panels / bubbles don't eat clicks.
     */
    fun isObscuredTouch(ev: MotionEvent?, blockPartial: Boolean = false): Boolean {
        if (ev == null) return false
        val flags = ev.flags
        if ((flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) {
            return true
        }
        if (blockPartial && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            if ((flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) {
                return true
            }
        }
        return false
    }

    /**
     * Sanitizes a phone number arriving from an untrusted external Intent (ACTION_DIAL / ACTION_VIEW).
     * Rejects USSD/MMI sequences (* and #) from external callers to prevent silent MMI code injection.
     * Returns null if the input is invalid or potentially dangerous.
     */
    fun sanitizeExternalPhoneNumber(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        // Reject carrier USSD/MMI codes or DTMF pause/wait injection from untrusted external Intents
        if (trimmed.contains('*') || trimmed.contains('#') || trimmed.contains(',') || trimmed.contains(';')) {
            return null
        }
        val cleaned = ALLOWED_DIAL_CHARS.replace(trimmed, "").trim()
        if (cleaned.isEmpty() || cleaned.length > MAX_PHONE_LENGTH) return null
        // Must contain at least one digit
        if (!cleaned.any { it.isDigit() }) return null
        return cleaned
    }

    /**
     * Validates that a navigation / contact ID parameter from an external Intent contains
     * only safe characters (prevents navigation route injection).
     */
    fun sanitizeSafeId(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        if (trimmed.length > 64) return null
        return if (trimmed.all { it.isLetterOrDigit() || it == '_' || it == '-' }) trimmed else null
    }

    /**
     * Zip Slip (CWE-22) protection: resolves [entryName] under [destDir] and guarantees
     * the canonical destination path remains strictly inside [destDir].
     *
     * @throws IOException if the entry attempts directory traversal or contains NUL bytes.
     */
    @Throws(IOException::class)
    fun validateZipEntryTarget(destDir: File, entryName: String): File {
        if (entryName.isBlank() || entryName.contains('\u0000')) {
            throw IOException("Invalid archive entry name")
        }
        val canonicalDestDir = destDir.canonicalFile
        val targetFile = File(canonicalDestDir, entryName).canonicalFile
        val destPrefix = canonicalDestDir.path.let {
            if (it.endsWith(File.separator)) it else it + File.separator
        }
        if (!targetFile.path.startsWith(destPrefix)) {
            throw IOException("Blocked Zip Slip path traversal attempt: $entryName")
        }
        return targetFile
    }
}
