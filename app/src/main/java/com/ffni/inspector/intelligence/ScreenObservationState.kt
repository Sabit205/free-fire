package com.ffni.inspector.intelligence

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Process-local status for the optional screen-observation service. It is not
 * persisted: if the process dies, observation is off.
 */
object ScreenObservationState {
    private val _active = MutableStateFlow(false)
    val active: StateFlow<Boolean> = _active.asStateFlow()

    private val _status = MutableStateFlow("Screen observation is off")
    val status: StateFlow<String> = _status.asStateFlow()

    fun setActive(message: String) {
        _status.value = message
        _active.value = true
    }

    fun updateStatus(message: String) {
        _status.value = message
    }

    fun setInactive(message: String) {
        _status.value = message
        _active.value = false
    }
}
