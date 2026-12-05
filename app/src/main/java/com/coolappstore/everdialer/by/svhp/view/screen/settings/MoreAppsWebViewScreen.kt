package com.coolappstore.everdialer.by.svhp.view.screen.settings

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.coolappstore.everdialer.by.svhp.view.theme.SettingsTransitionStyle
import com.ramcosta.composedestinations.annotation.Destination
import com.ramcosta.composedestinations.annotation.RootGraph
import com.ramcosta.composedestinations.navigation.DestinationsNavigator

/**
 * Cipherline Hardening: WebView removed to guarantee zero network access and zero third-party JS execution.
 */
@Destination<RootGraph>(style = SettingsTransitionStyle::class)
@Composable
fun MoreAppsWebViewScreen(navigator: DestinationsNavigator) {
    Box(modifier = Modifier.fillMaxSize()) {
        com.coolappstore.everdialer.by.svhp.view.components.SettingsPillTopAppBar(
            title = "Cipherline Offline Mode",
            onBackClick = { navigator.navigateUp() },
            modifier = Modifier.align(Alignment.TopCenter)
        )
        Text(
            text = "External WebViews are permanently disabled in Cipherline.",
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.align(Alignment.Center).padding(24.dp)
        )
    }
}
