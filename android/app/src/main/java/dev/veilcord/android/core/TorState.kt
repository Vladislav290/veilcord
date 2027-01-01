package dev.veilcord.android.core

import org.json.JSONObject

enum class TorRunState {
    STOPPED,
    BOOTSTRAPPING,
    READY,
    ERROR;

    companion object {
        fun fromRaw(raw: String): TorRunState = when (raw.lowercase()) {
            "bootstrapping" -> BOOTSTRAPPING
            "ready" -> READY
            "error" -> ERROR
            else -> STOPPED
        }
    }
}

data class TorStatus(
    val state: TorRunState = TorRunState.STOPPED,
    val percent: Int = 0,
    val message: String = "",
    val port: Int = 0,
    val backend: String = "arti",
) {
    companion object {
        fun fromJson(json: String): TorStatus {
            return try {
                val obj = JSONObject(json)
                TorStatus(
                    state = TorRunState.fromRaw(obj.optString("state", "stopped")),
                    percent = obj.optInt("percent", 0).coerceIn(0, 100),
                    message = obj.optString("message", ""),
                    port = obj.optInt("port", 0),
                    backend = obj.optString("backend", "arti"),
                )
            } catch (_: Exception) {
                TorStatus(state = TorRunState.ERROR, message = "Invalid status payload")
            }
        }
    }
}
