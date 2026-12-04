package com.ffni.inspector.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.core.Dir
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.components.ChipRow
import com.ffni.inspector.ui.components.EmptyState
import com.ffni.inspector.ui.components.EventDetailDialog
import com.ffni.inspector.ui.components.EventRow
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import kotlinx.coroutines.delay

@Composable
fun PacketsScreen(
    viewModel: AppViewModel,
    onOpenDecoder: (EventEntity) -> Unit
) {
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    var protocol by rememberSaveable { mutableStateOf("ALL") }
    var direction by rememberSaveable { mutableStateOf("ALL") }
    var query by rememberSaveable { mutableStateOf("") }
    var debouncedQuery by remember { mutableStateOf("") }
    LaunchedEffect(query) {
        delay(250)
        debouncedQuery = query
    }
    var selectedEvent by remember { mutableStateOf<EventEntity?>(null) }

    val session = sessionId
    if (session == null) {
        EmptyState("No capture session selected. Start a capture from the dashboard.")
        return
    }

    val events by remember(session, protocol, direction, debouncedQuery) {
        viewModel.explore(
            sessionId = session,
            kind = "PACKET",
            protocol = protocol,
            direction = direction,
            query = debouncedQuery,
            sortKey = "time",
            fromTimestamp = 0L,
            limit = 800
        )
    }.collectAsStateWithLifecycle(initialValue = emptyList<EventEntity>())

    Column(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("SEARCH IP / HOST / DETAIL", style = MaterialTheme.typography.labelSmall) },
                textStyle = MaterialTheme.typography.bodySmall,
                singleLine = true
            )
            Spacer(modifier = Modifier.height(6.dp))
            ChipRow(
                options = listOf("ALL", "TCP", "UDP", "DNS", "TLS", "QUIC"),
                selected = protocol,
                onSelect = { protocol = it }
            )
            Spacer(modifier = Modifier.height(4.dp))
            ChipRow(
                options = listOf("ALL", Dir.OUT, Dir.IN),
                selected = direction,
                onSelect = { direction = it }
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "${events.size} stored packets · newest first · pure TCP ACKs are not stored",
                style = MaterialTheme.typography.labelSmall,
                color = FFNIMuted
            )
        }

        if (events.isEmpty()) {
            EmptyState("No packets match these filters yet.")
        } else {
            LazyColumn(modifier = Modifier.weight(1f)) {
                items(events, key = { it.id }) { event ->
                    EventRow(event = event, onClick = { selectedEvent = event })
                }
            }
        }
    }

    selectedEvent?.let { event ->
        EventDetailDialog(
            event = event,
            onDismiss = { selectedEvent = null },
            onDecode = {
                selectedEvent = null
                onOpenDecoder(event)
            }
        )
    }
}
