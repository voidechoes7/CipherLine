package com.coolappstore.evercallrecorder.by.svhp.ui.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect

/**
 * Telegram welcome prompt removed in CipherLine (100% offline-first).
 */
@Composable
fun WelcomeDialog(onDismiss: () -> Unit) {
    LaunchedEffect(Unit) {
        onDismiss()
    }
}
