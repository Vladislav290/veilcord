package dev.veilcord.android

import android.app.Application
import dev.veilcord.android.core.NativeCore

class VeilcordApp : Application() {
    override fun onCreate() {
        super.onCreate()
        NativeCore.ensureLoaded()
    }
}
