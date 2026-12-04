package com.ffni.inspector.ui

import android.content.Intent
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Analytics
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.PictureInPictureAlt
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.ffni.inspector.core.CaptureState
import com.ffni.inspector.core.CaptureStatus
import com.ffni.inspector.data.EventEntity
import com.ffni.inspector.data.SessionEntity
import com.ffni.inspector.ui.components.shareExport
import com.ffni.inspector.ui.screens.AnalysisScreen
import com.ffni.inspector.ui.screens.ConnectionDetailScreen
import com.ffni.inspector.ui.screens.ConnectionsScreen
import com.ffni.inspector.ui.screens.DashboardScreen
import com.ffni.inspector.ui.screens.DecoderScreen
import com.ffni.inspector.ui.screens.ExplorerScreen
import com.ffni.inspector.ui.screens.PacketsScreen
import com.ffni.inspector.ui.screens.ProtocolTimelineScreen
import com.ffni.inspector.ui.screens.SessionsScreen
import com.ffni.inspector.ui.screens.SettingsScreen
import com.ffni.inspector.ui.screens.TerminalScreen
import com.ffni.inspector.ui.screens.TimelineScreen
import com.ffni.inspector.ui.theme.FFNIBackground
import com.ffni.inspector.ui.theme.FFNIMuted
import com.ffni.inspector.ui.theme.FFNIPrimary
import com.ffni.inspector.ui.theme.FFNISurface
import com.ffni.inspector.ui.theme.FFNIText
import com.ffni.inspector.ui.theme.FFNIWarning

private data class Destination(
    val route: String,
    val label: String,
    val icon: ImageVector
)

private val bottomDestinations = listOf(
    Destination("dashboard", "HOME", Icons.Default.Home),
    Destination("packets", "PACKETS", Icons.Default.List),
    Destination("explorer", "EXPLORE", Icons.Default.Search),
    Destination("terminal", "TERM", Icons.Default.Terminal),
    Destination("sessions", "SESSIONS", Icons.Default.Storage)
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FFNIApp(
    viewModel: AppViewModel,
    onRequestVpnConsent: (Intent) -> Unit,
    onToggleOverlay: () -> Unit,
    onToggleScreenObservation: () -> Unit
) {
    val navController = rememberNavController()
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current

    val status by viewModel.status.collectAsStateWithLifecycle()
    val sessions by viewModel.sessions.collectAsStateWithLifecycle()
    val selectedSessionId by viewModel.selectedSessionId.collectAsStateWithLifecycle()
    val overlayVisible by viewModel.overlayVisible.collectAsStateWithLifecycle()

    LaunchedEffect(Unit) {
        viewModel.message.collect { message ->
            if (!message.isNullOrBlank()) {
                snackbarHostState.showSnackbar(message)
                viewModel.clearMessage()
            }
        }
    }

    LaunchedEffect(Unit) {
        viewModel.shareRequest.collect { result -> shareExport(context, result) }
    }

    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: "dashboard"

    val openEventDecoder: (EventEntity) -> Unit = { event ->
        viewModel.openDecoder(
            "EVENT #${event.id} · ${event.protocol}",
            event.packetHex ?: event.headerHex
        )
        navController.navigate("decoder") { launchSingleTop = true }
    }

    Scaffold(
        containerColor = FFNIBackground,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            FFNITopBar(
                status = status,
                sessions = sessions,
                selectedSessionId = selectedSessionId,
                overlayVisible = overlayVisible,
                onSelectSession = viewModel::selectSession,
                onToggleOverlay = onToggleOverlay,
                onNavigate = { route ->
                    if (route == "decoder") {
                        viewModel.openDecoder("MANUAL HEX", null)
                    }
                    navController.navigate(route) { launchSingleTop = true }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = FFNISurface) {
                bottomDestinations.forEach { destination ->
                    NavigationBarItem(
                        selected = currentRoute == destination.route,
                        onClick = {
                            navController.navigate(destination.route) {
                                popUpTo(navController.graph.findStartDestination().id) {
                                    saveState = true
                                }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = {
                            Icon(
                                imageVector = destination.icon,
                                contentDescription = destination.label
                            )
                        },
                        label = {
                            Text(
                                destination.label,
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp)
                            )
                        },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = FFNIPrimary,
                            selectedTextColor = FFNIPrimary,
                            indicatorColor = FFNIPrimary.copy(alpha = 0.12f),
                            unselectedIconColor = FFNIMuted,
                            unselectedTextColor = FFNIMuted
                        )
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = "dashboard",
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            composable("dashboard") {
                DashboardScreen(
                    viewModel = viewModel,
                    onRequestVpnConsent = onRequestVpnConsent,
                    onToggleOverlay = onToggleOverlay,
                    onToggleScreenObservation = onToggleScreenObservation,
                    onOpenTimeline = { navController.navigate("timeline") { launchSingleTop = true } },
                    onOpenAnalysis = { navController.navigate("analysis") { launchSingleTop = true } }
                )
            }
            composable("packets") { PacketsScreen(viewModel, onOpenDecoder = openEventDecoder) }
            composable("explorer") { ExplorerScreen(viewModel, onOpenDecoder = openEventDecoder) }
            composable("terminal") { TerminalScreen(viewModel) }
            composable("sessions") {
                SessionsScreen(
                    viewModel = viewModel,
                    onOpenAnalysis = {
                        navController.navigate("analysis") { launchSingleTop = true }
                    }
                )
            }
            composable("analysis") {
                AnalysisScreen(
                    viewModel = viewModel,
                    onOpenConnections = {
                        navController.navigate("analysis/connections") { launchSingleTop = true }
                    },
                    onOpenTimeline = {
                        navController.navigate("analysis/timeline") { launchSingleTop = true }
                    },
                    onOpenConnectionDetail = {
                        navController.navigate("analysis/connection") { launchSingleTop = true }
                    }
                )
            }
            composable("analysis/connections") {
                ConnectionsScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() },
                    onOpenConnection = {
                        navController.navigate("analysis/connection") { launchSingleTop = true }
                    }
                )
            }
            composable("analysis/connection") {
                ConnectionDetailScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() }
                )
            }
            composable("analysis/timeline") {
                ProtocolTimelineScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() },
                    onOpenConnection = {
                        navController.navigate("analysis/connection") { launchSingleTop = true }
                    }
                )
            }
            composable("decoder") {
                DecoderScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() }
                )
            }
            composable("timeline") {
                TimelineScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() }
                )
            }
            composable("settings") {
                SettingsScreen(
                    viewModel = viewModel,
                    onBack = { navController.popBackStack() }
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun FFNITopBar(
    status: CaptureStatus,
    sessions: List<SessionEntity>,
    selectedSessionId: Long?,
    overlayVisible: Boolean,
    onSelectSession: (Long) -> Unit,
    onToggleOverlay: () -> Unit,
    onNavigate: (String) -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val selectedSession = sessions.firstOrNull { it.id == selectedSessionId }
    val title = status.sessionName.ifBlank {
        selectedSession?.name ?: "no session selected"
    }

    TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = FFNISurface,
            titleContentColor = FFNIText,
            actionIconContentColor = FFNIMuted
        ),
        title = {
            Box {
                Column(
                    modifier = Modifier.clickable { menuExpanded = true }
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = "FFNI",
                            style = MaterialTheme.typography.titleMedium,
                            color = FFNIPrimary
                        )
                        Text(
                            text = "://",
                            style = MaterialTheme.typography.titleMedium,
                            color = FFNIMuted
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        LiveIndicator(status.state)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.labelSmall,
                            color = FFNIMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Icon(
                            imageVector = Icons.Default.ArrowDropDown,
                            contentDescription = "Select session",
                            tint = FFNIMuted,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false }
                ) {
                    if (sessions.isEmpty()) {
                        DropdownMenuItem(
                            text = { Text("No sessions yet", style = MaterialTheme.typography.bodySmall) },
                            onClick = { menuExpanded = false }
                        )
                    }
                    sessions.take(15).forEach { session ->
                        DropdownMenuItem(
                            text = {
                                Text(
                                    text = (if (session.id == selectedSessionId) "● " else "   ") +
                                        session.name,
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            },
                            onClick = {
                                onSelectSession(session.id)
                                menuExpanded = false
                            }
                        )
                    }
                }
            }
        },
        actions = {
            IconButton(onClick = { onNavigate("analysis") }) {
                Icon(Icons.Default.Analytics, contentDescription = "Passive protocol analysis")
            }
            IconButton(onClick = { onNavigate("decoder") }) {
                Icon(Icons.Default.Code, contentDescription = "Packet decoder")
            }
            IconButton(onClick = onToggleOverlay) {
                Icon(
                    Icons.Default.PictureInPictureAlt,
                    contentDescription = if (overlayVisible) {
                        "Close live popup"
                    } else {
                        "Open resizable live popup"
                    },
                    tint = if (overlayVisible) FFNIPrimary else FFNIMuted
                )
            }
            IconButton(onClick = { onNavigate("timeline") }) {
                Icon(Icons.Default.Timeline, contentDescription = "Game timeline")
            }
            IconButton(onClick = { onNavigate("settings") }) {
                Icon(Icons.Default.Settings, contentDescription = "Settings")
            }
        }
    )
}

@Composable
private fun LiveIndicator(state: CaptureState) {
    val active = state == CaptureState.RUNNING
    val paused = state == CaptureState.PAUSED
    val color = when {
        active -> FFNIPrimary
        paused -> FFNIWarning
        state == CaptureState.STARTING || state == CaptureState.STOPPING -> FFNIWarning
        else -> Color(0xFF3F5F3F)
    }
    val transition = rememberInfiniteTransition(label = "live")
    val alpha by transition.animateFloat(
        initialValue = if (active) 0.35f else 1f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(900),
            repeatMode = RepeatMode.Reverse
        ),
        label = "alpha"
    )
    Row(verticalAlignment = Alignment.CenterVertically) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(color.copy(alpha = alpha))
        )
        Spacer(modifier = Modifier.width(5.dp))
        Text(
            text = when (state) {
                CaptureState.RUNNING -> "LIVE"
                CaptureState.PAUSED -> "PAUSED"
                CaptureState.STARTING -> "START"
                CaptureState.STOPPING -> "STOP"
                else -> "IDLE"
            },
            style = MaterialTheme.typography.labelSmall,
            color = color
        )
    }
}
