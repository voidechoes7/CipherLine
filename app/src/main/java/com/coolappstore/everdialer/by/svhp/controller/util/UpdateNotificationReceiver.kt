package com.coolappstore.everdialer.by.svhp.controller.util

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Cipherline Hardening: Boot/package-replaced update check receiver neutralized.
 */
class UpdateNotificationReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        // Intentionally no-op in Cipherline offline-only build.
    }
}
