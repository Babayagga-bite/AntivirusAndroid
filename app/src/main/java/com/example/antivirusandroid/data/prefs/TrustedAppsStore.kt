package com.example.antivirusandroid.data.prefs

import android.content.Context

/**
 * Lista blanca persistente de aplicaciones marcadas como seguras por el usuario.
 * Sirve para descartar falsos positivos (por ejemplo, la app del banco).
 */
class TrustedAppsStore(context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun isTrusted(packageName: String): Boolean =
        prefs.getStringSet(KEY_TRUSTED, emptySet()).orEmpty().contains(packageName)

    fun trust(packageName: String) {
        val current = prefs.getStringSet(KEY_TRUSTED, emptySet()).orEmpty().toMutableSet()
        current.add(packageName)
        prefs.edit().putStringSet(KEY_TRUSTED, current).apply()
    }

    fun untrust(packageName: String) {
        val current = prefs.getStringSet(KEY_TRUSTED, emptySet()).orEmpty().toMutableSet()
        current.remove(packageName)
        prefs.edit().putStringSet(KEY_TRUSTED, current).apply()
    }

    fun all(): Set<String> = prefs.getStringSet(KEY_TRUSTED, emptySet()).orEmpty()

    private companion object {
        const val PREFS_NAME = "trusted_apps"
        const val KEY_TRUSTED = "trusted_packages"
    }
}
