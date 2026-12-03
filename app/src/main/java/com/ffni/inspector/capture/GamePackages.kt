package com.ffni.inspector.capture

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import com.ffni.inspector.core.GameApp

/**
 * Discovers installed Free Fire variants.
 *
 * Two mechanisms are combined:
 *  1. A short list of known package identifiers, each verified with
 *     PackageManager before it is shown (identifiers are never assumed).
 *  2. A launcher-activity scan filtered by package/label keywords, which
 *     catches regional or rebranded installations.
 */
class GamePackages(private val context: Context) {

    fun detect(): List<GameApp> {
        val packageManager = context.packageManager
        val result = LinkedHashMap<String, GameApp>()

        for ((packageName, fallbackLabel) in KNOWN_VARIANTS) {
            val info = runCatching {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0)
            }.getOrNull() ?: continue
            val label = runCatching {
                packageManager.getApplicationLabel(info.applicationInfo).toString()
            }.getOrDefault(fallbackLabel)
            result[packageName] = GameApp(
                packageName = packageName,
                label = label.ifBlank { fallbackLabel },
                versionName = info.versionName,
                knownVariant = true
            )
        }

        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = runCatching {
            if (Build.VERSION.SDK_INT >= 33) {
                packageManager.queryIntentActivities(
                    launcherIntent,
                    PackageManager.ResolveInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.queryIntentActivities(launcherIntent, 0)
            }
        }.getOrDefault(emptyList())

        for (resolveInfo in resolved) {
            val activityInfo = resolveInfo.activityInfo ?: continue
            val packageName = activityInfo.packageName ?: continue
            if (packageName == context.packageName) continue
            if (result.containsKey(packageName)) continue
            val label = runCatching {
                resolveInfo.loadLabel(packageManager).toString()
            }.getOrDefault(packageName)
            if (!looksLikeFreeFire(packageName, label)) continue
            val versionName = runCatching {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(packageName, 0).versionName
            }.getOrNull()
            result[packageName] = GameApp(
                packageName = packageName,
                label = label,
                versionName = versionName,
                knownVariant = false
            )
        }

        return result.values.sortedWith(
            compareByDescending<GameApp> { it.knownVariant }.thenBy { it.label.lowercase() }
        )
    }

    fun isInstalled(packageName: String): Boolean = runCatching {
        @Suppress("DEPRECATION")
        context.packageManager.getPackageInfo(packageName, 0)
        true
    }.getOrDefault(false)

    fun labelFor(packageName: String): String = runCatching {
        @Suppress("DEPRECATION")
        val info = context.packageManager.getPackageInfo(packageName, 0)
        context.packageManager.getApplicationLabel(info.applicationInfo).toString()
    }.getOrDefault(packageName)

    private fun looksLikeFreeFire(packageName: String, label: String): Boolean {
        val normalizedPackage = packageName.lowercase()
        val normalizedLabel = label.lowercase()
        if (normalizedLabel.contains("free fire") || normalizedLabel.contains("freefire")) {
            return true
        }
        if (normalizedPackage.contains("freefire") || normalizedPackage.contains("free.fire")) {
            return true
        }
        // Avoid matching unrelated Garena titles (e.g. Arena of Valor).
        return normalizedPackage.startsWith("com.dts.") && normalizedLabel.contains("fire")
    }

    companion object {
        val KNOWN_VARIANTS = listOf(
            "com.dts.freefireth" to "Garena Free Fire",
            "com.dts.freefiremax" to "Garena Free Fire MAX"
        )
    }
}
