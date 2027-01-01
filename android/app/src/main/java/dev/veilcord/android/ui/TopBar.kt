package dev.veilcord.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.veilcord.android.core.TorRunState
import dev.veilcord.android.core.TorStatus

@Composable
fun VeilTopBar(
    strings: VeilStrings,
    torEnabled: Boolean,
    torStatus: TorStatus,
    onTorChipClick: () -> Unit,
    onReloadClick: () -> Unit,
    onSettingsClick: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(cs.surface)
            .statusBarsPadding(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(26.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(
                            Brush.linearGradient(
                                listOf(Color(0xFF8B6CFF), Color(0xFF5B3DF0), Color(0xFF34209E)),
                            ),
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "V",
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = strings.appName,
                    color = cs.onSurface,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 16.sp,
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                TorStatusChip(
                    strings = strings,
                    torEnabled = torEnabled,
                    torStatus = torStatus,
                    onClick = onTorChipClick,
                )
                Spacer(modifier = Modifier.width(4.dp))
                IconButton(
                    onClick = onReloadClick,
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = strings.reloadTooltip,
                        tint = cs.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }
                IconButton(
                    onClick = onSettingsClick,
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Settings,
                        contentDescription = strings.settingsTooltip,
                        tint = cs.onSurface,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
        }

        if (torEnabled && torStatus.state == TorRunState.BOOTSTRAPPING) {
            LinearProgressIndicator(
                progress = { (torStatus.percent / 100f).coerceIn(0.05f, 1f) },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(2.dp),
                color = cs.secondary,
                trackColor = cs.surfaceVariant,
            )
        }
    }
}

@Composable
private fun TorStatusChip(
    strings: VeilStrings,
    torEnabled: Boolean,
    torStatus: TorStatus,
    onClick: () -> Unit,
) {
    val cs = MaterialTheme.colorScheme
    val (dotColor, label) = when {
        !torEnabled || torStatus.state == TorRunState.STOPPED ->
            cs.onSurfaceVariant.copy(alpha = 0.5f) to strings.torOff
        torStatus.state == TorRunState.READY ->
            Color(0xFF4ADE80) to strings.torReady
        torStatus.state == TorRunState.BOOTSTRAPPING ->
            Color(0xFF8B6CFF) to strings.torBootstrapping(torStatus.percent)
        else ->
            Color(0xFFF87171) to strings.torError
    }

    Surface(
        shape = RoundedCornerShape(999.dp),
        color = cs.surfaceContainerHigh,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(dotColor),
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = label,
                color = cs.onSurface,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}
