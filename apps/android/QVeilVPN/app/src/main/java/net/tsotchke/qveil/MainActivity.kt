package net.tsotchke.qveil

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private val ObsidianBg = Color(0xFF080C14)
private val CardBg = Color(0xFF101827)
private val QuantumCyan = Color(0xFF00E5FF)
private val ProtectedEmerald = Color(0xFF10B981)
private val ConnectingAmber = Color(0xFFF59E0B)
private val MutedSlate = Color(0xFF94A3B8)
private val SubtleBorder = Color(0xFF1E293B)

class MainActivity : ComponentActivity() {
    private var pendingConnectPreset: CircuitPreset? = null

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            pendingConnectPreset?.let { dispatchServiceAction(QVeilVpnService.ACTION_CONNECT, it.id) }
            pendingConnectPreset = null
        } else {
            QVeilStateBus.update { it.copy(connecting = false, lastError = "VPN permission required") }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = android.graphics.Color.parseColor("#080C14")
        window.navigationBarColor = android.graphics.Color.parseColor("#080C14")

        dispatchServiceAction(QVeilVpnService.ACTION_START)

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = QuantumCyan,
                    secondary = ProtectedEmerald,
                    background = ObsidianBg,
                    surface = CardBg,
                    onBackground = Color(0xFFF8FAFC),
                    onSurface = Color(0xFFF8FAFC)
                )
            ) {
                QVeilRootApp(
                    onConnect = { preset -> requestConnect(preset) },
                    onDisconnect = { dispatchServiceAction(QVeilVpnService.ACTION_DISCONNECT) },
                    onPauseCaptive = { dispatchServiceAction(QVeilVpnService.ACTION_PAUSE_CAPTIVE) },
                    onResumeCaptive = { dispatchServiceAction(QVeilVpnService.ACTION_RESUME_CAPTIVE) },
                    onSplitTunnelChanged = { dispatchServiceAction(QVeilVpnService.ACTION_REBUILD_TUN) }
                )
            }
        }
    }

    private fun requestConnect(preset: CircuitPreset) {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            pendingConnectPreset = preset
            vpnConsentLauncher.launch(prep)
        } else {
            dispatchServiceAction(QVeilVpnService.ACTION_CONNECT, preset.id)
        }
    }

    private fun dispatchServiceAction(action: String, presetId: String? = null) {
        val intent = Intent(this, QVeilVpnService::class.java).setAction(action)
        if (presetId != null) {
            intent.putExtra(QVeilVpnService.EXTRA_PRESET_ID, presetId)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }
}

@Composable
private fun QVeilRootApp(
    onConnect: (CircuitPreset) -> Unit,
    onDisconnect: () -> Unit,
    onPauseCaptive: () -> Unit,
    onResumeCaptive: () -> Unit,
    onSplitTunnelChanged: () -> Unit
) {
    val state by QVeilStateBus.state.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }

    Scaffold(
        containerColor = ObsidianBg,
        bottomBar = {
            NavigationBar(containerColor = CardBg) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Shield, contentDescription = "VPN") },
                    label = { Text("Shield") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Apps, contentDescription = "Split Tunnel") },
                    label = { Text("Apps (${state.excludedCount})") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Security, contentDescription = "Security") },
                    label = { Text("Security") }
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .background(ObsidianBg)
        ) {
            when (selectedTab) {
                0 -> ShieldHomeScreen(
                    state = state,
                    onConnect = onConnect,
                    onDisconnect = onDisconnect,
                    onPauseCaptive = onPauseCaptive,
                    onResumeCaptive = onResumeCaptive
                )
                1 -> SplitTunnelScreen(onSplitTunnelChanged = onSplitTunnelChanged)
                2 -> SecurityDiagnosticsScreen(state = state)
            }
        }
    }
}

@Composable
private fun ShieldHomeScreen(
    state: QVeilUiState,
    onConnect: (CircuitPreset) -> Unit,
    onDisconnect: () -> Unit,
    onPauseCaptive: () -> Unit,
    onResumeCaptive: () -> Unit
) {
    val ctx = LocalContext.current
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(state.captivePausedUntilMs) {
        while (state.captivePausedUntilMs > System.currentTimeMillis()) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
    }
    val pausedSec = ((state.captivePausedUntilMs - nowMs) / 1000L).coerceAtLeast(0L)

    val ringColor by animateColorAsState(
        targetValue = when {
            state.connected -> ProtectedEmerald
            state.connecting || state.reconnecting -> ConnectingAmber
            else -> QuantumCyan
        },
        label = "ringColor"
    )
    val pulse = rememberInfiniteTransition(label = "pulse")
    val scale by pulse.animateFloat(
        initialValue = 1f,
        targetValue = if (state.connecting) 1.07f else 1.02f,
        animationSpec = infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Reverse),
        label = "scale"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("Q-VEIL VPN", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.5.sp)
                Text("ML-KEM-1024 + HQC-256 Post-Quantum", color = MutedSlate, fontSize = 12.sp)
            }
            Surface(
                color = if (state.connected) ProtectedEmerald.copy(alpha = 0.16f) else SubtleBorder,
                shape = RoundedCornerShape(999.dp)
            ) {
                Text(
                    text = if (state.connected) "L3 ACTIVE" else "STANDBY",
                    color = if (state.connected) ProtectedEmerald else MutedSlate,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                )
            }
        }

        Spacer(Modifier.height(26.dp))

        // 1-Tap Animated Quantum Shield Ring
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(188.dp)
                .scale(if (state.connected || state.connecting) scale else 1f)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(ringColor.copy(alpha = 0.28f), CardBg)
                    )
                )
                .clickable {
                    if (state.connected || state.connecting) onDisconnect()
                    else onConnect(state.preset)
                }
        ) {
            Surface(
                shape = CircleShape,
                color = CardBg,
                border = BorderStroke(3.dp, ringColor),
                modifier = Modifier.size(152.dp)
            ) {
                Column(
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        imageVector = if (state.connected) Icons.Default.Lock else Icons.Default.PowerSettingsNew,
                        contentDescription = "Toggle VPN",
                        tint = ringColor,
                        modifier = Modifier.size(44.dp)
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = when {
                            pausedSec > 0 -> "PAUSED ${pausedSec / 60}:${"%02d".format(pausedSec % 60)}"
                            state.connected -> "PROTECTED"
                            state.connecting -> "CONNECTING"
                            else -> "CONNECT"
                        },
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        letterSpacing = 1.sp
                    )
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        if (state.connected && state.guardLabel.isNotBlank() && state.exitLabel.isNotBlank()) {
            Text(
                text = "2-Hop Circuit: ${state.guardLabel} -> ${state.exitLabel}",
                color = ProtectedEmerald,
                fontWeight = FontWeight.Medium,
                fontSize = 14.sp
            )
            Text(
                text = "${state.transport} • TX ${state.tunTxPkts} / RX ${state.tunRxPkts} pkts",
                color = MutedSlate,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace
            )
        } else if (!state.lastError.isNullOrBlank()) {
            Text(text = state.lastError, color = Color(0xFFF87171), fontSize = 13.sp)
        } else {
            Text(
                text = "Zero-log 2-hop onion • IPv6 fail-closed • VoIP-safe",
                color = MutedSlate,
                fontSize = 12.sp
            )
        }

        Spacer(Modifier.height(20.dp))

        // Captive Portal 5-Minute Pause for Hotel / Airport Wi-Fi
        if (state.connected) {
            OutlinedButton(
                onClick = onPauseCaptive,
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, SubtleBorder),
                shape = RoundedCornerShape(12.dp)
            ) {
                Icon(Icons.Default.Wifi, contentDescription = null, tint = ConnectingAmber, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Pause 5 min for Hotel / Airport Wi-Fi", color = Color.White, fontSize = 13.sp)
            }
            Spacer(Modifier.height(16.dp))
        } else if (pausedSec > 0) {
            Button(
                onClick = onResumeCaptive,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = ProtectedEmerald),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text("Resume Q-Veil Now (${pausedSec}s left)", color = ObsidianBg, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(16.dp))
        }

        // Circuit / Location Picker
        Text(
            text = "CIRCUIT ROUTE",
            color = MutedSlate,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.2.sp,
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))

        CircuitPreset.entries.forEach { preset ->
            val selected = preset == state.preset
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (selected) QuantumCyan.copy(alpha = 0.12f) else CardBg
                ),
                border = BorderStroke(1.dp, if (selected) QuantumCyan else SubtleBorder),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp)
                    .clickable {
                        SplitTunnelStore.setSelectedPreset(ctx, preset)
                        if (state.connected) onConnect(preset)
                    }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column {
                        Text(preset.label, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(preset.subtitle, color = MutedSlate, fontSize = 12.sp)
                    }
                    if (selected) {
                        Icon(Icons.Default.CheckCircle, contentDescription = "Selected", tint = QuantumCyan)
                    }
                }
            }
        }
    }
}

@Composable
private fun SplitTunnelScreen(onSplitTunnelChanged: () -> Unit) {
    val ctx = LocalContext.current
    var query by remember { mutableStateOf("") }
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) { SplitTunnelStore.loadLaunchableApps(ctx) }
    }

    val filtered = remember(apps, query) {
        if (query.isBlank()) apps
        else apps.filter {
            it.label.contains(query, ignoreCase = true) || it.packageName.contains(query, ignoreCase = true)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        Text("Per-App Split Tunneling", color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Bold)
        Text(
            "Toggle ON to bypass Q-Veil VPN for local banking, casting, or Android Auto.",
            color = MutedSlate,
            fontSize = 12.sp
        )
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search installed apps...") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        )
        Spacer(Modifier.height(10.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(filtered, key = { it.packageName }) { item ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = CardBg),
                    border = BorderStroke(1.dp, SubtleBorder),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(item.label, color = Color.White, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(item.packageName, color = MutedSlate, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        Switch(
                            checked = item.excluded,
                            onCheckedChange = { checked ->
                                SplitTunnelStore.setPackageExcluded(ctx, item.packageName, checked)
                                apps = apps.map {
                                    if (it.packageName == item.packageName) it.copy(excluded = checked) else it
                                }
                                onSplitTunnelChanged()
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SecurityDiagnosticsScreen(state: QVeilUiState) {
    var rekeyMsg by remember { mutableStateOf<String?>(null) }
    var captiveMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Post-Quantum Security", color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Bold)

        DiagRow("Protocol", state.protocol)
        DiagRow("Key Exchange", "ML-KEM-1024 + HQC-256 + X25519")
        DiagRow("L3 Data Plane", "ChaCha20-Poly1305 + Raw-UDP :8444")
        DiagRow("Anti-DPI Fallback", "QUIC :443 -> Chrome uTLS REALITY -> TCP")
        DiagRow("IPv6 Leak Protection", "Fail-Closed (Instant ENETUNREACH)")
        DiagRow("DNS Protection", "1.1.1.1 / 1.0.0.1 in-tunnel (Zero Leak)")
        DiagRow("SPQR Rekeys", state.spqrRekeys.toString())
        DiagRow("TUN Packets", "TX ${state.tunTxPkts} / RX ${state.tunRxPkts}")

        Spacer(Modifier.height(6.dp))

        Button(
            onClick = {
                Thread {
                    val ok = QVeilEngineClient.rekey()
                    rekeyMsg = if (ok) "SPQR post-quantum ratchet rotated!" else "Connect first to rotate SPQR keys"
                }.start()
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        ) {
            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Force SPQR Post-Quantum Rekey")
        }
        rekeyMsg?.let { Text(it, color = ProtectedEmerald, fontSize = 12.sp) }

        OutlinedButton(
            onClick = {
                Thread {
                    val cap = QVeilEngineClient.captiveCheck()
                    captiveMsg = if (cap) "Captive portal detected! Use 5-min Pause." else "Direct internet reachability OK."
                }.start()
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Run Captive Portal Check", color = Color.White)
        }
        captiveMsg?.let { Text(it, color = QuantumCyan, fontSize = 12.sp) }
    }
}

@Composable
private fun DiagRow(label: String, value: String) {
    Card(
        colors = CardDefaults.cardColors(containerColor = CardBg),
        border = BorderStroke(1.dp, SubtleBorder),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text(label, color = MutedSlate, fontSize = 11.sp)
            Text(value, color = Color.White, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
        }
    }
}
