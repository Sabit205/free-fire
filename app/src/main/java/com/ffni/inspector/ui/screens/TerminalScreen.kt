package com.ffni.inspector.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.ffni.inspector.ui.AppViewModel
import com.ffni.inspector.ui.theme.FFNIError
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import com.ffni.inspector.ui.theme.FFNITertiary

@Composable
fun TerminalScreen(viewModel: AppViewModel) {
    val lines by viewModel.terminalLines.collectAsStateWithLifecycle()
    val busy by viewModel.terminalBusy.collectAsStateWithLifecycle()
    val sessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val listState = rememberLazyListState()
    var input by rememberSaveable { mutableStateOf("") }

    fun submit() {
        val command = input.trim()
        if (command.isEmpty() || busy) return
        viewModel.runTerminalCommand(command)
        input = ""
    }

    LaunchedEffect(lines.size, busy) {
        if (lines.isNotEmpty()) {
            listState.animateScrollToItem(lines.lastIndex)
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(FFNISurface)
                .padding(horizontal = 12.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "session=${sessionId ?: "-"}  ${if (busy) "running…" else "ready"}",
                style = MaterialTheme.typography.labelSmall,
                color = if (busy) FFNITertiary else FFNIMuted
            )
            TextButton(onClick = viewModel::clearTerminal) {
                Text("CLEAR", style = MaterialTheme.typography.labelSmall, color = FFNIMuted)
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 12.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "help", "status", "connections", "packets 20", "protocols",
                "dns", "traffic", "statistics", "sessions", "export json", "export csv", "export pcap"
            ).forEach { command ->
                OutlinedButton(
                    onClick = { viewModel.runTerminalCommand(command) },
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                ) {
                    Text(command, style = MaterialTheme.typography.labelSmall)
                }
            }
        }

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .background(Color(0xFF040704))
                .padding(horizontal = 10.dp),
            state = listState,
            verticalArrangement = Arrangement.spacedBy(1.dp)
        ) {
            items(lines) { line ->
                Text(
                    text = line,
                    style = MaterialTheme.typography.bodySmall,
                    color = lineColor(line)
                )
            }
        }

        Surface(color = FFNISurface) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(8.dp),
                verticalAlignment = androidx.compose.ui.Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it },
                    modifier = Modifier.weight(1f),
                    textStyle = MaterialTheme.typography.bodySmall,
                    singleLine = true,
                    placeholder = {
                        Text("ffni> command", style = MaterialTheme.typography.bodySmall)
                    },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { submit() }),
                    shape = RoundedCornerShape(4.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = { submit() },
                    enabled = !busy,
                    modifier = Modifier.padding(start = 8.dp)
                ) {
                    Text("RUN")
                }
            }
        }
    }
}

private fun lineColor(line: String): Color = when {
    line.startsWith("ffni>") -> FFNIPrimary
    line.startsWith("error:") || line.startsWith("unknown command") -> FFNIError
    line.startsWith("  ") || line.startsWith("type 'help'") -> FFNIMuted
    else -> Color(0xFFDCFCE7)
}
