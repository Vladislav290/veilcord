package dev.veilcord.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.veilcord.android.BuildConfig
import dev.veilcord.android.core.AppLanguage
import dev.veilcord.android.core.TorRunState
import dev.veilcord.android.core.TorStatus
import dev.veilcord.android.core.UpdateCheckResult
import dev.veilcord.android.core.VeilSettings
import dev.veilcord.android.core.VeilTheme

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsSheet(
    strings: VeilStrings,
    settings: VeilSettings,
    torStatus: TorStatus,
    proxySupported: Boolean,
    checkingUpdates: Boolean,
    updateResult: UpdateCheckResult?,
    onDismiss: () -> Unit,
    onSettingsChange: (VeilSettings) -> Unit,
    onCheckUpdates: () -> Unit,
    onOpenUrl: (String) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val cs = MaterialTheme.colorScheme
    var advancedExpanded by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = cs.surfaceContainer,
        contentColor = cs.onSurface,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = strings.settingsTitle,
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = cs.onSurface,
            )

            // Tor Toggle
            SettingSwitchRow(
                title = strings.torTitle,
                subtitle = strings.torSubtitle,
                checked = settings.torEnabled,
                enabled = proxySupported,
                onCheckedChange = { onSettingsChange(settings.copy(torEnabled = it)) },
            )

            if (!proxySupported) {
                NoticeCard(text = strings.torProxyNotSupported)
            } else if (settings.torEnabled) {
                if (torStatus.state == TorRunState.BOOTSTRAPPING) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        LinearProgressIndicator(
                            progress = { (torStatus.percent / 100f).coerceIn(0.05f, 1f) },
                            modifier = Modifier.fillMaxWidth(),
                            color = cs.secondary,
                        )
                        Text(
                            text = "${torStatus.percent}% — ${torStatus.message}",
                            fontSize = 12.sp,
                            color = cs.onSurfaceVariant,
                        )
                    }
                } else if (torStatus.state == TorRunState.ERROR && torStatus.message.isNotBlank()) {
                    NoticeCard(text = torStatus.message)
                }
                NoticeCard(text = strings.torVoiceNotice)
            }

            // Privacy Guard Toggle
            SettingSwitchRow(
                title = strings.privacyGuardTitle,
                subtitle = strings.privacyGuardSubtitle,
                checked = settings.privacyGuard,
                onCheckedChange = { onSettingsChange(settings.copy(privacyGuard = it)) },
            )

            HorizontalDivider(color = cs.outline.copy(alpha = 0.4f))

            // Theme selector
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = strings.themeTitle,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = cs.onSurface,
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = settings.theme == VeilTheme.VIOLET,
                        onClick = { onSettingsChange(settings.copy(theme = VeilTheme.VIOLET)) },
                        label = { Text(strings.themeViolet) },
                    )
                    FilterChip(
                        selected = settings.theme == VeilTheme.PITCH_BLACK,
                        onClick = { onSettingsChange(settings.copy(theme = VeilTheme.PITCH_BLACK)) },
                        label = { Text(strings.themePitchBlack) },
                    )
                    FilterChip(
                        selected = settings.theme == VeilTheme.MIDNIGHT_SLATE,
                        onClick = { onSettingsChange(settings.copy(theme = VeilTheme.MIDNIGHT_SLATE)) },
                        label = { Text(strings.themeMidnightSlate) },
                    )
                }
            }

            SettingSwitchRow(
                title = strings.darkModeTitle,
                subtitle = null,
                checked = settings.darkMode,
                onCheckedChange = { onSettingsChange(settings.copy(darkMode = it)) },
            )

            // Language selector
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = strings.languageTitle,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                    color = cs.onSurface,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = settings.language == AppLanguage.RU,
                        onClick = { onSettingsChange(settings.copy(language = AppLanguage.RU)) },
                        label = { Text("Русский") },
                    )
                    FilterChip(
                        selected = settings.language == AppLanguage.EN,
                        onClick = { onSettingsChange(settings.copy(language = AppLanguage.EN)) },
                        label = { Text("English") },
                    )
                }
            }

            HorizontalDivider(color = cs.outline.copy(alpha = 0.4f))

            // Collapsed Advanced section
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { advancedExpanded = !advancedExpanded }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = strings.advancedTitle,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = cs.onSurfaceVariant,
                )
                Icon(
                    imageVector = if (advancedExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = cs.onSurfaceVariant,
                )
            }

            AnimatedVisibility(visible = advancedExpanded) {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SettingSwitchRow(
                        title = strings.fakeMuteTitle,
                        subtitle = if (settings.torEnabled) strings.fakeVoiceTorDisabled else strings.fakeMuteSubtitle,
                        checked = settings.fakeMute && !settings.torEnabled,
                        enabled = !settings.torEnabled,
                        onCheckedChange = { onSettingsChange(settings.copy(fakeMute = it)) },
                    )

                    SettingSwitchRow(
                        title = strings.fakeDeafenTitle,
                        subtitle = if (settings.torEnabled) strings.fakeVoiceTorDisabled else strings.fakeDeafenSubtitle,
                        checked = settings.fakeDeafen && !settings.torEnabled,
                        enabled = !settings.torEnabled,
                        onCheckedChange = { onSettingsChange(settings.copy(fakeDeafen = it)) },
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onCheckUpdates,
                            enabled = !checkingUpdates,
                        ) {
                            Text(if (checkingUpdates) strings.checkingUpdates else strings.checkUpdatesButton)
                        }
                        OutlinedButton(
                            onClick = {
                                onOpenUrl(updateResult?.releaseUrl ?: "https://github.com/Vladislav290/veilcord/releases")
                            },
                        ) {
                            Text(strings.openReleasesButton)
                        }
                    }

                    if (updateResult != null) {
                        val msg = when {
                            updateResult.error != null -> strings.updateError(updateResult.error)
                            updateResult.hasUpdate && updateResult.latestVersion != null ->
                                strings.updateAvailable(updateResult.latestVersion)
                            else -> strings.upToDate(updateResult.currentVersion)
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(text = msg, fontSize = 12.sp, color = cs.onSurfaceVariant)
                            if (updateResult.apkSha256FromSums != null) {
                                Text(
                                    text = strings.sha256Label(updateResult.apkSha256FromSums),
                                    fontSize = 11.sp,
                                    color = cs.onSurfaceVariant,
                                )
                            }
                        }
                    }

                    HorizontalDivider(color = cs.outline.copy(alpha = 0.3f))

                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = "${strings.aboutTitle} — v${BuildConfig.VERSION_NAME}",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = cs.onSurface,
                        )
                        Text(
                            text = strings.aboutBody,
                            fontSize = 12.sp,
                            color = cs.onSurfaceVariant,
                            lineHeight = 17.sp,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String?,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                fontSize = 15.sp,
                fontWeight = FontWeight.Medium,
                color = if (enabled) cs.onSurface else cs.onSurfaceVariant,
            )
            if (subtitle != null) {
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = subtitle,
                    fontSize = 12.sp,
                    color = cs.onSurfaceVariant,
                    lineHeight = 16.sp,
                )
            }
        }
        Spacer(modifier = Modifier.width(12.dp))
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange,
        )
    }
}

@Composable
private fun NoticeCard(text: String) {
    val cs = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = cs.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = text,
            fontSize = 12.sp,
            color = cs.onSurfaceVariant,
            lineHeight = 17.sp,
            modifier = Modifier.padding(12.dp),
        )
    }
}
