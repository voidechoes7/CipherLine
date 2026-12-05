package com.coolappstore.everdialer.by.svhp.controller.util

import android.content.Context
import com.coolappstore.everdialer.by.svhp.modal.`interface`.ICallLogRepository
import com.coolappstore.everdialer.by.svhp.modal.`interface`.IContactsRepository
import com.coolappstore.everdialer.by.svhp.modal.`interface`.ISmsRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class PcSyncStatus {
    DISABLED,
    CONNECTING,
    CONNECTED,
    SYNCING,
    DISCONNECTED,
    ERROR
}

/**
 * Cipherline Hardening:
 * Unauthenticated / unencrypted Bluetooth RFCOMM PC Sync has been permanently removed.
 * Upstream Ever Dialer opened listenUsingInsecureRfcommWithServiceRecord() and accepted
 * unauthenticated remote commands (make_call, send_sms, request_sync dumping all contacts/SMS/logs).
 */
class PcBluetoothSyncManager(
    @Suppress("UNUSED_PARAMETER") private val context: Context,
    @Suppress("UNUSED_PARAMETER") private val prefs: PreferenceManager,
    @Suppress("UNUSED_PARAMETER") private val contactsRepository: IContactsRepository,
    @Suppress("UNUSED_PARAMETER") private val callLogRepository: ICallLogRepository,
    @Suppress("UNUSED_PARAMETER") private val smsRepository: ISmsRepository
) {
    private val _status = MutableStateFlow(PcSyncStatus.DISABLED)
    val status: StateFlow<PcSyncStatus> = _status.asStateFlow()

    private val _connectedDeviceName = MutableStateFlow<String?>(null)
    val connectedDeviceName: StateFlow<String?> = _connectedDeviceName.asStateFlow()

    private val _lastSyncTimestamp = MutableStateFlow<Long?>(null)
    val lastSyncTimestamp: StateFlow<Long?> = _lastSyncTimestamp.asStateFlow()

    fun hasBluetoothPermission(): Boolean = false
    fun onBluetoothSyncToggled(enabled: Boolean) { _status.value = PcSyncStatus.DISABLED }
    fun start() { _status.value = PcSyncStatus.DISABLED }
    fun stop() { _status.value = PcSyncStatus.DISABLED }
    fun triggerSyncNow() {}
    fun triggerImmediateSync() {}
}
