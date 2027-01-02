package dev.veilcord.manager.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.SystemUpdateAlt
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.veilcord.manager.AppLanguage
import dev.veilcord.manager.AppThemeMode
import dev.veilcord.manager.ManagerStrings
import dev.veilcord.manager.ManagerUiState
import dev.veilcord.manager.PatchStage
import dev.veilcord.manager.UiStrings

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ManagerScreen(
    state: ManagerUiState,
    onCycleLanguage: () -> Unit,
    onCycleTheme: () -> Unit,
    onRefresh: () -> Unit,
    onImportApk: () -> Unit,
    onCheckGithub: () -> Unit,
    onPatchAndInstall: () -> Unit,
    onOpenVeilcord: () -> Unit,
    onUninstallVeilcord: () -> Unit,
    onGrantInstallPermission: () -> Unit,
    onClearLogs: () -> Unit,
    logsTextProvider: () -> String,
) {
    val s = ManagerStrings.resolve(state.language)
    val context = LocalContext.current
    val isBusy = state.stage == PatchStage.CHECKING_DISCORD ||
        state.stage == PatchStage.VERIFYING_LOADER ||
        state.stage == PatchStage.PATCHING_AND_SIGNING ||
        state.stage == PatchStage.INSTALLING

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                ),
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VeilcordLogoBadge(modifier = Modifier.size(34.dp))
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                text = s.appTitle,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = s.appSubtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                },
                actions = {
                    TextButton(onClick = onCycleLanguage) {
                        Icon(Icons.Rounded.Language, contentDescription = s.languageLabel, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(
                            text = when (state.language) {
                                AppLanguage.AUTO -> "AUTO"
                                AppLanguage.RU -> "RU"
                                AppLanguage.EN -> "EN"
                            },
                            fontSize = 12.sp,
                        )
                    }
                    IconButton(onClick = onCycleTheme) {
                        Icon(
                            imageVector = if (state.themeMode == AppThemeMode.LIGHT) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = s.themeLabel,
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (!state.canInstallPackages) {
                PermissionCard(s = s, onGrant = onGrantInstallPermission)
            }

            // 1. Veilcord installed status card
            SectionCard(title = s.veilcordCardTitle) {
                val installed = state.veilcordInstalled
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = if (installed != null) {
                                "${s.installed} · ${installed.versionName ?: installed.versionCode}"
                            } else {
                                s.notInstalled
                            },
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.Medium,
                        )
                        Text(
                            text = "dev.veilcord.discord",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                    StatusDot(active = installed != null)
                }
                if (installed != null) {
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = onOpenVeilcord, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(s.openVeilcord)
                        }
                        OutlinedButton(onClick = onUninstallVeilcord, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(s.uninstall)
                        }
                    }
                }
            }

            // 2. Discord source & compatibility card
            SectionCard(title = s.discordCardTitle) {
                val src = state.discordSource
                val check = state.discordCheck
                if (src == null) {
                    Text(
                        text = s.discordNotFound,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    Text(
                        text = if (src.isFromInstalledApp) {
                            "${s.discordDetected} · ${src.versionName ?: src.versionCode ?: "?"}"
                        } else {
                            "${src.label} · ${src.versionName ?: "?"}"
                        },
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = s.splitsCount(src.apkPaths.size),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    if (state.checkingDiscord) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(8.dp))
                            Text(s.checkingCompat, style = MaterialTheme.typography.bodySmall)
                        }
                    } else if (check != null) {
                        val (icon, tint, label) = when {
                            !check.ok || !check.patcherReady -> Triple(Icons.Rounded.Error, VeilError, check.error ?: s.incompatible)
                            check.hasPage -> Triple(Icons.Rounded.CheckCircle, VeilSuccess, s.compatibleFull)
                            check.fits -> Triple(Icons.Rounded.Warning, VeilWarning, s.compatibleCoreOnly)
                            else -> Triple(Icons.Rounded.Warning, VeilWarning, s.incompatible)
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(label, style = MaterialTheme.typography.bodySmall, color = tint, fontWeight = FontWeight.Medium)
                        }
                        if (check.ok) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = if (check.certificateMatchesDiscord) s.officialSig else s.unverifiedSig,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(onClick = onImportApk, enabled = !isBusy, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(s.importApkButton)
                    }
                    OutlinedButton(onClick = onRefresh, enabled = !isBusy) {
                        Icon(Icons.Rounded.Refresh, contentDescription = s.refreshButton, modifier = Modifier.size(16.dp))
                    }
                }
            }

            // 3. Loader & Tor VPN card
            SectionCard(title = s.loaderCardTitle) {
                val loader = state.loaderInfo
                val info = state.patcherInfo
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = loader?.sourceLabel ?: "libpcl.so",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                        )
                        if (loader != null) {
                            Text(
                                text = "${s.loaderVerified} · ${loader.sha256.take(12)}...",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.Security,
                                contentDescription = null,
                                tint = if (info?.hasVpnDex == true) VeilAccent else VeilWarning,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(Modifier.width(5.dp))
                            Text(
                                text = if (info?.hasVpnDex == true) s.vpnDexReady else s.vpnDexMissing,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    OutlinedButton(onClick = onCheckGithub, enabled = !isBusy && !state.checkingGithub) {
                        if (state.checkingGithub) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(s.checkGithubButton, fontSize = 12.sp)
                        }
                    }
                }
            }

            // 4. Primary Install / Update action
            val canPatch = !isBusy && state.discordSource != null && state.loaderInfo != null
            Button(
                onClick = onPatchAndInstall,
                enabled = canPatch,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = VeilPrimary,
                    contentColor = Color.White,
                ),
            ) {
                Icon(Icons.Rounded.SystemUpdateAlt, contentDescription = null, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text(
                    text = when {
                        isBusy -> s.patchingInProgress
                        state.veilcordInstalled != null -> s.updateVeilcord
                        else -> s.installVeilcord
                    },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            if (state.stage != PatchStage.IDLE) {
                StageStatusBanner(s = s, stage = state.stage, detail = state.statusDetail)
            }

            // 5. Keystore & supported versions info
            SectionCard(title = s.keystoreInfoTitle) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Key, contentDescription = null, tint = VeilAccent, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = if (state.keystoreExists) s.keystorePresent else s.keystoreWillCreate,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )
                }
                Spacer(Modifier.height(4.dp))
                Text(
                    text = s.keystoreHint,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val tried = state.patcherInfo?.triedVersions.orEmpty()
                if (tried.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "${s.testedVersionsLabel} ${tried.joinToString(", ")}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            // 6. Live Logs card
            SectionCard(title = s.logsTitle) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("Veilcord Manager Logs", logsTextProvider()))
                        Toast.makeText(context, s.logsCopied, Toast.LENGTH_SHORT).show()
                    }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(s.copyLogs, fontSize = 12.sp)
                    }
                    TextButton(onClick = onClearLogs) {
                        Text(s.clearLogs, fontSize = 12.sp)
                    }
                }
                Surface(
                    color = MaterialTheme.colorScheme.background,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        if (state.logs.isEmpty()) {
                            Text("—", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                        } else {
                            for (line in state.logs.takeLast(40)) {
                                Text(
                                    text = "[${line.timestamp}] ${line.message}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 11.sp,
                                    color = if (line.isError) VeilError else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(16.dp))
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge,
                color = VeilAccent,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(8.dp))
            content()
        }
    }
}

@Composable
private fun PermissionCard(s: UiStrings, onGrant: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(s.permissionNeededTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(4.dp))
            Text(s.permissionNeededBody, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(10.dp))
            Button(onClick = onGrant) {
                Text(s.grantPermission)
            }
        }
    }
}

@Composable
private fun StageStatusBanner(s: UiStrings, stage: PatchStage, detail: String?) {
    val label = when (stage) {
        PatchStage.CHECKING_DISCORD -> s.stageChecking
        PatchStage.VERIFYING_LOADER -> s.stageVerifyingLoader
        PatchStage.PATCHING_AND_SIGNING -> s.stagePatching
        PatchStage.INSTALLING -> s.stageInstalling
        PatchStage.SUCCESS -> s.stageSuccess
        PatchStage.ERROR -> s.stageError
        PatchStage.IDLE -> ""
    }
    val inProgress = stage == PatchStage.CHECKING_DISCORD ||
        stage == PatchStage.VERIFYING_LOADER ||
        stage == PatchStage.PATCHING_AND_SIGNING ||
        stage == PatchStage.INSTALLING

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = when (stage) {
                    PatchStage.SUCCESS -> VeilSuccess
                    PatchStage.ERROR -> VeilError
                    else -> MaterialTheme.colorScheme.onSurface
                },
            )
            if (inProgress) {
                val progress = when (stage) {
                    PatchStage.CHECKING_DISCORD -> 0.25f
                    PatchStage.VERIFYING_LOADER -> 0.50f
                    PatchStage.PATCHING_AND_SIGNING -> 0.78f
                    PatchStage.INSTALLING -> 0.95f
                    else -> 0f
                }
                Spacer(Modifier.height(8.dp))
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth(),
                    color = VeilAccent,
                )
            }
            if (!detail.isNullOrBlank()) {
                Spacer(Modifier.height(4.dp))
                Text(
                    text = detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun StatusDot(active: Boolean) {
    Box(
        modifier = Modifier
            .size(10.dp)
            .clip(RoundedCornerShape(5.dp))
            .background(if (active) VeilSuccess else Color(0xFF6B6488))
    )
}

@Composable
private fun VeilcordLogoBadge(modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        drawRoundRect(
            brush = Brush.linearGradient(listOf(VeilAccent, VeilPrimary, Color(0xFF34209E))),
            cornerRadius = CornerRadius(w * 0.24f, h * 0.24f),
        )
        // Right arm of V (soft lavender)
        val right = Path().apply {
            moveTo(w * 0.76f, h * 0.26f)
            lineTo(w * 0.54f, h * 0.76f)
            lineTo(w * 0.44f, h * 0.76f)
            lineTo(w * 0.62f, h * 0.26f)
            close()
        }
        drawPath(right, color = Color(0xB8CFC6F5))
        // Left arm of V (bright white)
        val left = Path().apply {
            moveTo(w * 0.24f, h * 0.26f)
            lineTo(w * 0.38f, h * 0.26f)
            lineTo(w * 0.53f, h * 0.76f)
            lineTo(w * 0.45f, h * 0.76f)
            close()
        }
        drawPath(left, color = Color.White)
    }
}
