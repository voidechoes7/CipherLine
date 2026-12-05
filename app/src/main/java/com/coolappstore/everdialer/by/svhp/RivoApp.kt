/*
 * Cipherline - Local-first, zero-telemetry hardened Android dialer.
 * Derived from Ever Dialer (GPLv3) and RivoPhoneApp (GPLv3).
 */

package com.coolappstore.everdialer.by.svhp

import android.app.Application
import com.coolappstore.everdialer.by.svhp.controller.util.PreferenceManager
import com.coolappstore.everdialer.by.svhp.feature.AppFeatures
import org.koin.android.ext.koin.androidContext
import org.koin.core.context.startKoin

class RivoApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppFeatures.init(this)
        startKoin {
            androidContext(this@RivoApp)
            modules(appModule)
        }
        try {
            val appLang = PreferenceManager(this).getAppLanguage()
            com.coolappstore.everdialer.by.svhp.controller.util.AppLanguageManager.applyLocale(
                this,
                appLang,
                recreateActivity = false
            )
        } catch (_: Throwable) {}
        com.coolappstore.everdialer.by.svhp.controller.FakeCallConnectionService.ensureRegistered(this)
        // Cipherline Hardening:
        // - Disabled PcBluetoothSyncManager & PcSyncService (unauthenticated insecure RFCOMM removed)
        // - Disabled background GitHub/Play update checks
        initMissedCallBadgeObserver()
    }

    private fun initMissedCallBadgeObserver() {
        try {
            if (com.coolappstore.everdialer.by.svhp.controller.util.DefaultDialerManager.isCallLogAccessAllowed(this) &&
                androidx.core.content.ContextCompat.checkSelfPermission(
                    this,
                    android.Manifest.permission.READ_CALL_LOG
                ) == android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                contentResolver.registerContentObserver(
                    android.provider.CallLog.Calls.CONTENT_URI,
                    true,
                    object : android.database.ContentObserver(android.os.Handler(android.os.Looper.getMainLooper())) {
                        override fun onChange(selfChange: Boolean) {
                            com.coolappstore.everdialer.by.svhp.controller.util.MissedCallBadgeManager.updateBadge(this@RivoApp)
                        }
                    }
                )
                com.coolappstore.everdialer.by.svhp.controller.util.MissedCallBadgeManager.updateBadge(this)
            }
        } catch (_: Throwable) {}
    }
}
