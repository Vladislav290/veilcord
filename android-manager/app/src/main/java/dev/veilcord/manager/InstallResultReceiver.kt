package dev.veilcord.manager

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow

sealed class InstallEvent {
    data class PendingUserAction(val confirmIntent: Intent) : InstallEvent()
    data object Success : InstallEvent()
    data class Failure(val status: Int, val message: String) : InstallEvent()
}

object InstallEventBus {
    private val _events = MutableSharedFlow<InstallEvent>(extraBufferCapacity = 8)
    val events: SharedFlow<InstallEvent> = _events.asSharedFlow()

    fun emit(event: InstallEvent) {
        _events.tryEmit(event)
    }
}

class InstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != PackageInstallHelper.ACTION_INSTALL_RESULT) return
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val statusMsg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: ""
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                if (confirm != null) {
                    InstallEventBus.emit(InstallEvent.PendingUserAction(confirm))
                } else {
                    InstallEventBus.emit(InstallEvent.Failure(status, "Missing confirmation intent"))
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                InstallEventBus.emit(InstallEvent.Success)
            }
            else -> {
                val human = when (status) {
                    PackageInstaller.STATUS_FAILURE_ABORTED -> "Installation cancelled by user"
                    PackageInstaller.STATUS_FAILURE_CONFLICT -> "Conflicting package signature (uninstall old Veilcord first)"
                    PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> "Incompatible APK or device ABI"
                    PackageInstaller.STATUS_FAILURE_INVALID -> "Invalid APK package"
                    PackageInstaller.STATUS_FAILURE_STORAGE -> "Not enough free storage space"
                    else -> statusMsg.ifBlank { "PackageInstaller error code $status" }
                }
                InstallEventBus.emit(InstallEvent.Failure(status, human))
            }
        }
    }
}
