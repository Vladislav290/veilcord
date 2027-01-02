package dev.veilcord.manager

import org.json.JSONArray
import org.json.JSONObject

object PatcherJsonParser {
    fun parsePatcherInfo(json: String): PatcherInfo {
        val obj = JSONObject(json)
        val tried = mutableListOf<String>()
        val arr: JSONArray? = obj.optJSONArray("triedVersions")
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val item = arr.optString(i)
                if (item.isNotBlank()) tried.add(item)
            }
        }
        return PatcherInfo(
            patcherVersion = obj.optString("patcherVersion", "unknown"),
            targetPackage = obj.optString("targetPackage", NativePatcher.VEILCORD_PACKAGE),
            hasVpnDex = obj.optBoolean("hasVpnDex", false),
            vpnDexBytes = obj.optInt("vpnDexBytes", 0),
            triedVersions = tried,
        )
    }

    fun parseCheckDiscord(json: String): CheckDiscordResult {
        val obj = JSONObject(json)
        val parts = mutableListOf<CheckPart>()
        val arr = obj.optJSONArray("parts")
        if (arr != null) {
            for (i in 0 until arr.length()) {
                val p = arr.optJSONObject(i) ?: continue
                parts.add(
                    CheckPart(
                        name = p.optString("name", ""),
                        onlyPage = p.optBoolean("onlyPage", false),
                        wrong = optNullableString(p, "wrong"),
                    )
                )
            }
        }
        return CheckDiscordResult(
            ok = obj.optBoolean("ok", false),
            fits = obj.optBoolean("fits", false),
            hasPage = obj.optBoolean("hasPage", false),
            patcherReady = obj.optBoolean("patcherReady", false),
            versionName = optNullableString(obj, "versionName"),
            versionCode = if (obj.isNull("versionCode")) null else obj.optLong("versionCode"),
            certificateSha256 = optNullableString(obj, "certificateSha256"),
            certificateMatchesDiscord = obj.optBoolean("certificateMatchesDiscord", false),
            doubt = optNullableString(obj, "doubt"),
            hasVpnDex = obj.optBoolean("hasVpnDex", false),
            apkCount = obj.optInt("apkCount", 0),
            parts = parts,
            error = optNullableString(obj, "error"),
        )
    }

    fun parsePatchDiscord(json: String): PatchDiscordResult {
        val obj = JSONObject(json)
        return PatchDiscordResult(
            ok = obj.optBoolean("ok", false),
            targetPackage = obj.optString("targetPackage", NativePatcher.VEILCORD_PACKAGE),
            outApkPath = optNullableString(obj, "outApkPath"),
            outSizeBytes = obj.optLong("outSizeBytes", 0L),
            outSha256 = optNullableString(obj, "outSha256"),
            newKey = obj.optBoolean("newKey", false),
            hasVpnDex = obj.optBoolean("hasVpnDex", false),
            elapsedMs = obj.optLong("elapsedMs", 0L),
            error = optNullableString(obj, "error"),
        )
    }

    private fun optNullableString(obj: JSONObject, key: String): String? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val v = obj.optString(key, "")
        return v.ifEmpty { null }
    }
}
