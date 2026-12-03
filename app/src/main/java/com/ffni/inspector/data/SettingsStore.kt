package com.ffni.inspector.data

import android.content.Context
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.ffni.inspector.core.CaptureSettings
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.settingsDataStore by preferencesDataStore(name = "ffni_settings")

class SettingsStore(private val context: Context) {

    private object Keys {
        val PACKAGES: Preferences.Key<Set<String>> = stringSetPreferencesKey("selected_packages")
        val MAX_EVENTS: Preferences.Key<Int> = intPreferencesKey("max_events_per_session")
        val RECORD_PACKETS: Preferences.Key<Boolean> = booleanPreferencesKey("record_packet_events")
    }

    val selectedPackages: Flow<Set<String>> =
        context.settingsDataStore.data.map { prefs -> prefs[Keys.PACKAGES] ?: emptySet() }

    val maxEventsPerSession: Flow<Int> =
        context.settingsDataStore.data.map { prefs -> prefs[Keys.MAX_EVENTS] ?: DEFAULT_MAX_EVENTS }

    val recordPacketEvents: Flow<Boolean> =
        context.settingsDataStore.data.map { prefs -> prefs[Keys.RECORD_PACKETS] ?: true }

    suspend fun setSelectedPackages(packages: Set<String>) {
        context.settingsDataStore.edit { prefs -> prefs[Keys.PACKAGES] = packages }
    }

    suspend fun setMaxEventsPerSession(value: Int) {
        context.settingsDataStore.edit { prefs ->
            prefs[Keys.MAX_EVENTS] = value.coerceIn(MIN_MAX_EVENTS, MAX_MAX_EVENTS)
        }
    }

    suspend fun setRecordPacketEvents(value: Boolean) {
        context.settingsDataStore.edit { prefs -> prefs[Keys.RECORD_PACKETS] = value }
    }

    suspend fun snapshot(): CaptureSettings {
        val prefs = context.settingsDataStore.data.first()
        return CaptureSettings(
            maxEventsPerSession = prefs[Keys.MAX_EVENTS] ?: DEFAULT_MAX_EVENTS,
            recordPacketEvents = prefs[Keys.RECORD_PACKETS] ?: true
        )
    }

    companion object {
        const val DEFAULT_MAX_EVENTS = 120_000
        const val MIN_MAX_EVENTS = 10_000
        const val MAX_MAX_EVENTS = 300_000
    }
}
