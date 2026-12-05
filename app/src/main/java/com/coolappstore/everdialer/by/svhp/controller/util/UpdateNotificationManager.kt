package com.coolappstore.everdialer.by.svhp.controller.util

import android.content.Context

/**
 * Cipherline Hardening: Background update polling completely disabled (zero telemetry / zero network).
 */
object UpdateNotificationManager {
    const val ACTION_UPDATE_CHECK_TRIGGER = "com.voidechoes7.cipherline.UPDATE_CHECK_DISABLED"
    const val CHANNEL_UPDATES_ID = "app_updates_channel"

    fun scheduleUpdateCheck(context: Context) {}
    fun cancelUpdateCheck(context: Context) {}
    fun checkUpdatesAndNotify(context: Context) {}
}
