package net.tsotchke.qveil

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebView
import androidx.core.content.ContextCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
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
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.AccountBalanceWallet
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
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
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.io.ByteArrayOutputStream
import java.lang.ref.WeakReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private val ObsidianBg = Color(0xFF070B12)
private val CardBg = Color(0xFF0F172A)
private val CardAltBg = Color(0xFF131F35)
private val QuantumCyan = Color(0xFF00E5FF)
private val ProtectedEmerald = Color(0xFF10B981)
private val ConnectingAmber = Color(0xFFF59E0B)
private val MutedSlate = Color(0xFF94A3B8)
private val SubtleBorder = Color(0xFF1E293B)

class MainActivity : ComponentActivity() {
    companion object {
        const val EXTRA_OPEN_TAB = "extra_open_tab"
        const val EXTRA_PEER_ID = "extra_peer_id"
        const val EXTRA_IS_CALL = "extra_is_call"
        const val TAB_WHISPER = "whisper"
        private const val MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
    }

    private var pendingConnectPreset: CircuitPreset? = null
    private var pendingFilePathCallback: ValueCallback<Array<Uri>>? = null
    private var pendingMediaPermissionRequest: Pair<PermissionRequest, Array<String>>? = null
    private var pendingMicPermissionAction: (() -> Unit)? = null
    private var activeWhisperWebView: WeakReference<WebView>? = null
    private var pendingQrScanMode: String = QrScanMode.ANY.wireName
    private val selectedTabState = mutableIntStateOf(if (BuildConfig.STANDALONE_WHISPER) 1 else 0)

    private val qrScannerLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode != RESULT_OK) return@registerForActivityResult
        val data = result.data ?: return@registerForActivityResult
        val payload = data.getStringExtra(QrScannerActivity.EXTRA_SCANNED_PAYLOAD) ?: return@registerForActivityResult
        val mode = data.getStringExtra(QrScannerActivity.EXTRA_SCAN_MODE) ?: pendingQrScanMode
        val kindName = data.getStringExtra(QrScannerActivity.EXTRA_SCANNED_KIND)
        val kind = kindName?.let {
            try { QrPayloadKind.valueOf(it) } catch (_: Exception) { null }
        }
        val normalized = data.getStringExtra(QrScannerActivity.EXTRA_SCANNED_NORMALIZED)
        val label = data.getStringExtra(QrScannerActivity.EXTRA_SCANNED_LABEL) ?: "QR Code"

        selectedTabState.intValue = 1
        val feedback = WhisperStateStore.onNativeQrScanned(
            payload = payload,
            kind = kind,
            normalized = normalized,
            mode = mode
        )
        WhisperDownloadManager.showToast(this, feedback.ifBlank { "Scanned $label" })

        val wv = activeWhisperWebView?.get()
        if (wv != null && QrPayloadParser.isAllowedQrBridgeOrigin(wv.url)) {
            val js = QrPayloadParser.buildScannedEventJs(
                mode = mode,
                payload = payload,
                kind = kind,
                normalized = normalized
            )
            runOnUiThread {
                if (QrPayloadParser.isAllowedQrBridgeOrigin(wv.url)) {
                    wv.evaluateJavascript(js, null)
                }
            }
        }
    }

    private val whisperAttachmentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        val cur = WhisperStateStore.state.value
        val tid = cur.activeThreadId ?: return@registerForActivityResult
        uploadUriToWhisperThread(tid, cur.activeThreadIsGroup, uri)
    }

    private val micPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        val action = pendingMicPermissionAction
        pendingMicPermissionAction = null
        if (granted) {
            action?.invoke()
        } else {
            WhisperDownloadManager.showToast(this, "Microphone permission is required for voice notes")
        }
    }

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            pendingConnectPreset?.let { dispatchServiceAction(QVeilVpnService.ACTION_CONNECT, it.id) }
            pendingConnectPreset = null
        } else {
            QVeilStateBus.update { it.copy(connecting = false, lastError = "OS VPN permission is required") }
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val openDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        val cb = pendingFilePathCallback
        pendingFilePathCallback = null
        cb?.onReceiveValue(if (uri != null) arrayOf(uri) else null)
    }

    private val openMultipleDocumentsLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        val cb = pendingFilePathCallback
        pendingFilePathCallback = null
        cb?.onReceiveValue(if (uris.isNotEmpty()) uris.toTypedArray() else null)
    }

    private val mediaPermsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val pending = pendingMediaPermissionRequest
        pendingMediaPermissionRequest = null
        if (pending != null) {
            val (req, resources) = pending
            val grantedResources = ArrayList<String>(resources.size)
            for (res in resources) {
                when (res) {
                    PermissionRequest.RESOURCE_AUDIO_CAPTURE -> {
                        val ok = grants[Manifest.permission.RECORD_AUDIO] == true ||
                            ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
                        if (ok) grantedResources.add(res)
                    }
                    PermissionRequest.RESOURCE_VIDEO_CAPTURE -> {
                        val ok = grants[Manifest.permission.CAMERA] == true ||
                            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                        if (ok) grantedResources.add(res)
                    }
                }
            }
            runOnUiThread {
                try {
                    if (grantedResources.isNotEmpty()) {
                        req.grant(grantedResources.toTypedArray())
                    } else {
                        req.deny()
                    }
                } catch (_: Exception) {}
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        applyLaunchIntent(intent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        dispatchServiceAction(QVeilVpnService.ACTION_START)
        Thread {
            try { Thread.sleep(800) } catch (_: InterruptedException) {}
            val rtts = QVeilEngineClient.fetchRelayRttMs()
            if (rtts.isNotEmpty()) {
                QVeilStateBus.update { it.copy(relayRttMs = rtts) }
            }
        }.start()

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
                if (BuildConfig.STANDALONE_WHISPER) {
                    StandaloneWhisperRootApp(
                        onConnect = { preset -> requestConnect(preset) },
                        onDisconnect = { dispatchServiceAction(QVeilVpnService.ACTION_DISCONNECT) },
                        onRebuildTun = { dispatchServiceAction(QVeilVpnService.ACTION_REBUILD_TUN) },
                        onEnsureWhisperRunning = { dispatchServiceAction(QVeilVpnService.ACTION_START) },
                        onRestartWhisper = { dispatchServiceAction(QVeilVpnService.ACTION_RESTART_WHISPER) },
                        onLaunchQrScanner = { mode -> launchQrScanner(mode) },
                        onPickAttachment = { whisperAttachmentLauncher.launch(arrayOf("*/*")) },
                        onRequestMicPermission = { onGranted -> requestMicPermission(onGranted) },
                        onSendSharedUriToThread = { tid, isGrp, uri -> uploadUriToWhisperThread(tid, isGrp, uri) },
                        onShowFileChooser = { cb, params -> handleWebFileChooser(cb, params) },
                        onRequestMediaPermission = { req, resources -> handleWebMediaPermissionRequest(req, resources) },
                        onCancelPermissionRequest = { req -> handleWebPermissionCanceled(req) },
                        onRegisterWhisperWebView = { wv ->
                            activeWhisperWebView = if (wv != null) WeakReference(wv) else null
                        },
                        onOpenSystemVpnSettings = {
                            try { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } catch (_: Exception) {}
                        }
                    )
                } else {
                    QVeilRootApp(
                        selectedTab = selectedTabState.intValue,
                        onSelectTab = { selectedTabState.intValue = it },
                        onConnect = { preset -> requestConnect(preset) },
                        onDisconnect = { dispatchServiceAction(QVeilVpnService.ACTION_DISCONNECT) },
                        onPauseCaptive = { dispatchServiceAction(QVeilVpnService.ACTION_PAUSE_CAPTIVE) },
                        onResumeCaptive = { dispatchServiceAction(QVeilVpnService.ACTION_RESUME_CAPTIVE) },
                        onRebuildTun = { dispatchServiceAction(QVeilVpnService.ACTION_REBUILD_TUN) },
                        onEnsureWhisperRunning = { dispatchServiceAction(QVeilVpnService.ACTION_START) },
                        onRestartWhisper = { dispatchServiceAction(QVeilVpnService.ACTION_RESTART_WHISPER) },
                        onPickAttachment = { whisperAttachmentLauncher.launch(arrayOf("*/*")) },
                        onRequestMicPermission = { onGranted -> requestMicPermission(onGranted) },
                        onSendSharedUriToThread = { tid, isGrp, uri -> uploadUriToWhisperThread(tid, isGrp, uri) },
                        onShowFileChooser = { cb, params -> handleWebFileChooser(cb, params) },
                        onRequestMediaPermission = { req, resources -> handleWebMediaPermissionRequest(req, resources) },
                        onCancelPermissionRequest = { req -> handleWebPermissionCanceled(req) },
                        onRegisterWhisperWebView = { wv ->
                            activeWhisperWebView = if (wv != null) WeakReference(wv) else null
                        },
                        onLaunchQrScanner = { mode -> launchQrScanner(mode) },
                        onOpenSystemVpnSettings = {
                            try {
                                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                            } catch (_: Exception) {}
                        }
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        applyLaunchIntent(intent)
    }

    private fun applyLaunchIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.action == Intent.ACTION_SEND) {
            selectedTabState.intValue = 1
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
            val sharedUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            if (sharedUri != null) {
                val label = queryUriDisplayName(sharedUri) ?: "Shared attachment"
                WhisperStateStore.setPendingShare(PendingSharePayload(text = sharedText, uri = sharedUri, displayLabel = label))
            } else if (!sharedText.isNullOrBlank()) {
                WhisperStateStore.setPendingShare(PendingSharePayload(text = sharedText, displayLabel = sharedText.take(60)))
            }
            return
        }
        if (intent.getStringExtra(EXTRA_OPEN_TAB) == TAB_WHISPER) {
            selectedTabState.intValue = 1
            val peerId = intent.getStringExtra(EXTRA_PEER_ID)
            val isCall = intent.getBooleanExtra(EXTRA_IS_CALL, false)
            if (!peerId.isNullOrBlank()) {
                WhisperStateStore.openThreadById(peerId, isCall = isCall)
            }
        }
    }

    private fun requestMicPermission(onGranted: () -> Unit) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            onGranted()
        } else {
            pendingMicPermissionAction = onGranted
            micPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
        }
    }

    private fun queryUriDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0)?.takeIf { it.isNotBlank() } else null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun uploadUriToWhisperThread(threadId: String, isGroup: Boolean, uri: Uri) {
        Thread({
            try {
                val name = WhisperWebSecurity.sanitizeDownloadFileName(
                    queryUriDisplayName(uri) ?: uri.lastPathSegment,
                    "attachment.bin"
                )
                val mime = contentResolver.getType(uri)?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
                val out = ByteArrayOutputStream()
                contentResolver.openInputStream(uri)?.use { input ->
                    val buf = ByteArray(32768)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_ATTACHMENT_BYTES) {
                            WhisperStateStore.showError("Attachment exceeds 25 MiB limit (use File Drop for multi-GB files)")
                            return@Thread
                        }
                        out.write(buf, 0, n)
                    }
                } ?: run {
                    WhisperStateStore.showError("Could not read selected file")
                    return@Thread
                }
                val bytes = out.toByteArray()
                if (bytes.isEmpty()) {
                    WhisperStateStore.showError("Selected file is empty")
                    return@Thread
                }
                WhisperStateStore.uploadAttachmentToThread(
                    threadId = threadId,
                    isGroup = isGroup,
                    fileName = name,
                    mimeType = mime,
                    bytes = bytes
                )
            } catch (e: Exception) {
                WhisperStateStore.showError("Attachment failed: ${e.message ?: "read error"}")
            }
        }, "qveil-uri-upload").apply {
            isDaemon = true
            start()
        }
    }

    override fun onDestroy() {
        activeWhisperWebView = null
        pendingFilePathCallback?.onReceiveValue(null)
        pendingFilePathCallback = null
        try {
            pendingMediaPermissionRequest?.first?.deny()
        } catch (_: Exception) {}
        pendingMediaPermissionRequest = null
        super.onDestroy()
    }

    private fun handleWebFileChooser(
        filePathCallback: ValueCallback<Array<Uri>>?,
        fileChooserParams: WebChromeClient.FileChooserParams?
    ): Boolean {
        // Always cancel any stale callback cleanly so <input type="file"> never locks up.
        pendingFilePathCallback?.onReceiveValue(null)
        pendingFilePathCallback = null
        if (filePathCallback == null) return false

        pendingFilePathCallback = filePathCallback
        val mimeTypes = WhisperWebSecurity.normalizeAcceptMimeTypes(fileChooserParams?.acceptTypes)
        val allowMultiple = fileChooserParams?.mode == WebChromeClient.FileChooserParams.MODE_OPEN_MULTIPLE
        return try {
            if (allowMultiple) {
                openMultipleDocumentsLauncher.launch(mimeTypes)
            } else {
                openDocumentLauncher.launch(mimeTypes)
            }
            true
        } catch (_: Exception) {
            pendingFilePathCallback?.onReceiveValue(null)
            pendingFilePathCallback = null
            false
        }
    }

    private fun handleWebMediaPermissionRequest(
        request: PermissionRequest,
        resources: Array<String>
    ) {
        runOnUiThread {
            val missingPerms = ArrayList<String>(2)
            if (resources.contains(PermissionRequest.RESOURCE_AUDIO_CAPTURE) &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED
            ) {
                missingPerms.add(Manifest.permission.RECORD_AUDIO)
            }
            if (resources.contains(PermissionRequest.RESOURCE_VIDEO_CAPTURE) &&
                ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED
            ) {
                missingPerms.add(Manifest.permission.CAMERA)
            }
            if (missingPerms.isEmpty()) {
                try {
                    request.grant(resources)
                } catch (_: Exception) {}
            } else {
                try {
                    pendingMediaPermissionRequest?.first?.deny()
                } catch (_: Exception) {}
                pendingMediaPermissionRequest = request to resources
                mediaPermsLauncher.launch(missingPerms.toTypedArray())
            }
        }
    }

    private fun handleWebPermissionCanceled(request: PermissionRequest?) {
        if (request != null && pendingMediaPermissionRequest?.first === request) {
            pendingMediaPermissionRequest = null
        }
    }

    private fun launchQrScanner(mode: String) {
        val safeMode = QrScanMode.fromWireName(mode).wireName
        pendingQrScanMode = safeMode
        val intent = Intent(this, QrScannerActivity::class.java).apply {
            putExtra(QrScannerActivity.EXTRA_SCAN_MODE, safeMode)
        }
        try {
            qrScannerLauncher.launch(intent)
        } catch (_: Exception) {
            WhisperDownloadManager.showToast(this, "Unable to open camera QR scanner")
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
        if (presetId != null) intent.putExtra(QVeilVpnService.EXTRA_PRESET_ID, presetId)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StandaloneWhisperRootApp(
    onConnect: (CircuitPreset) -> Unit,
    onDisconnect: () -> Unit,
    onRebuildTun: () -> Unit,
    onEnsureWhisperRunning: () -> Unit,
    onRestartWhisper: () -> Unit,
    onLaunchQrScanner: (String) -> Unit,
    onPickAttachment: () -> Unit,
    onRequestMicPermission: (onGranted: () -> Unit) -> Unit,
    onSendSharedUriToThread: (String, Boolean, Uri) -> Unit,
    onShowFileChooser: (ValueCallback<Array<Uri>>?, WebChromeClient.FileChooserParams?) -> Boolean,
    onRequestMediaPermission: (PermissionRequest, Array<String>) -> Unit,
    onCancelPermissionRequest: (PermissionRequest?) -> Unit,
    onRegisterWhisperWebView: (WebView?) -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val state by QVeilStateBus.state.collectAsState()
    var showShieldDrawer by remember { mutableStateOf(false) }

    Scaffold(containerColor = ObsidianBg) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .background(ObsidianBg)
        ) {
            WhisperNativeScreen(
                vpnState = state,
                isStandaloneWhisper = true,
                onShieldPillClick = { showShieldDrawer = true },
                onEnsureWhisperRunning = onEnsureWhisperRunning,
                onRestartWhisper = onRestartWhisper,
                onLaunchQrScanner = onLaunchQrScanner,
                onPickAttachment = onPickAttachment,
                onRequestMicPermission = onRequestMicPermission,
                onSendSharedUriToThread = onSendSharedUriToThread,
                onShowFileChooser = onShowFileChooser,
                onRequestMediaPermission = onRequestMediaPermission,
                onCancelPermissionRequest = onCancelPermissionRequest,
                onRegisterWhisperWebView = onRegisterWhisperWebView
            )
        }
    }

    if (showShieldDrawer) {
        val ctx = LocalContext.current
        ModalBottomSheet(
            onDismissRequest = { showShieldDrawer = false },
            containerColor = CardBg,
            contentColor = Color.White
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 18.dp, vertical = 8.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column {
                        Text("Built-In Q-Veil VPN Shield", color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        Text(
                            text = if (state.connected) "2-Hop Post-Quantum Tunnel Active" else "Protect Whisper traffic with 2-Hop PQ VPN",
                            color = if (state.connected) ProtectedEmerald else MutedSlate,
                            fontSize = 12.sp
                        )
                    }
                    Button(
                        onClick = { if (state.connected || state.connecting) onDisconnect() else onConnect(state.preset) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (state.connected) Color(0xFFEF4444) else ProtectedEmerald
                        ),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text(
                            text = if (state.connected) "Disconnect" else if (state.connecting) "Connecting..." else "Shield ON",
                            color = ObsidianBg,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
                if (state.connected && state.exitIp.isNotBlank()) {
                    Text(
                        text = "Exit IP ${state.exitIp} • ${state.guardLabel.ifBlank { state.preset.label }} -> ${state.exitLabel.ifBlank { state.preset.preferExit }}",
                        color = QuantumCyan,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
                Text("CIRCUIT ROUTE", color = MutedSlate, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                CircuitPreset.entries.forEach { preset ->
                    val selected = preset == state.preset
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = if (selected) QuantumCyan.copy(alpha = 0.12f) else CardAltBg
                        ),
                        border = BorderStroke(1.dp, if (selected) QuantumCyan else SubtleBorder),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                SplitTunnelStore.setSelectedPreset(ctx, preset)
                                if (state.connected || state.connecting) onConnect(preset)
                            }
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column {
                                Text(preset.label, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text(preset.subtitle, color = MutedSlate, fontSize = 11.sp)
                            }
                            if (selected) Icon(Icons.Default.CheckCircle, null, tint = QuantumCyan)
                        }
                    }
                }
                OutlinedButton(
                    onClick = {
                        onRebuildTun()
                        onOpenSystemVpnSettings()
                    },
                    border = BorderStroke(1.dp, QuantumCyan.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Android Always-On VPN Settings", color = QuantumCyan, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun QVeilRootApp(
    selectedTab: Int,
    onSelectTab: (Int) -> Unit,
    onConnect: (CircuitPreset) -> Unit,
    onDisconnect: () -> Unit,
    onPauseCaptive: () -> Unit,
    onResumeCaptive: () -> Unit,
    onRebuildTun: () -> Unit,
    onEnsureWhisperRunning: () -> Unit,
    onRestartWhisper: () -> Unit,
    onPickAttachment: () -> Unit,
    onRequestMicPermission: (onGranted: () -> Unit) -> Unit,
    onSendSharedUriToThread: (String, Boolean, Uri) -> Unit,
    onShowFileChooser: (ValueCallback<Array<Uri>>?, WebChromeClient.FileChooserParams?) -> Boolean,
    onRequestMediaPermission: (PermissionRequest, Array<String>) -> Unit,
    onCancelPermissionRequest: (PermissionRequest?) -> Unit,
    onRegisterWhisperWebView: (WebView?) -> Unit,
    onLaunchQrScanner: (String) -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val state by QVeilStateBus.state.collectAsState()
    val whisperState by WhisperStateStore.state.collectAsState()
    var updateVersion by remember { mutableStateOf("") }
    var updateReleaseUrl by remember { mutableStateOf("") }

    // Keep Whisper SSE + unread counter synchronized even while user is on the Shield tab.
    LaunchedEffect(state.whisperReady, state.whisperGeneration) {
        if (state.whisperReady) {
            WhisperStateStore.onWhisperReadyGeneration(state.whisperGeneration)
        }
    }

    LaunchedEffect(Unit) {
        delay(1200)
        val result = withContext(Dispatchers.IO) {
            try {
                val conn = java.net.URL("http://127.0.0.1:${QVeilEngineClient.ENGINE_PORT}/api/update/check").openConnection() as java.net.HttpURLConnection
                conn.requestMethod = "GET"
                conn.connectTimeout = 2500
                conn.readTimeout = 4000
                if (conn.responseCode == 200) {
                    val text = conn.inputStream.bufferedReader().use { it.readText() }
                    val obj = org.json.JSONObject(text)
                    val avail = obj.optBoolean("updateAvailable", false)
                    val latest = obj.optString("latestVersion", "")
                    val url = obj.optString("releaseUrl", "")
                    if (avail && latest.isNotBlank()) latest to url else null
                } else {
                    null
                }
            } catch (_: Exception) {
                null
            }
        }
        if (result != null) {
            updateVersion = result.first
            updateReleaseUrl = result.second
        }
    }

    Scaffold(
        containerColor = ObsidianBg,
        bottomBar = {
            NavigationBar(containerColor = CardBg) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { onSelectTab(0) },
                    icon = { Icon(Icons.Default.Shield, contentDescription = "Shield") },
                    label = { Text("Shield", fontSize = 11.sp) }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { onSelectTab(1) },
                    icon = {
                        BadgedBox(
                            badge = {
                                if (whisperState.totalUnread > 0) {
                                    Badge(containerColor = QuantumCyan, contentColor = ObsidianBg) {
                                        Text(
                                            text = if (whisperState.totalUnread > 99) "99+" else "${whisperState.totalUnread}",
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                            }
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Chat, contentDescription = "Whisper")
                        }
                    },
                    label = { Text("Whisper", fontSize = 11.sp) }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { onSelectTab(2) },
                    icon = { Icon(Icons.Default.Security, contentDescription = "Privacy") },
                    label = { Text("Privacy", fontSize = 11.sp) }
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { onSelectTab(3) },
                    icon = { Icon(Icons.Default.Apps, contentDescription = "Apps") },
                    label = { Text("Apps", fontSize = 11.sp) }
                )
                NavigationBarItem(
                    selected = selectedTab == 4,
                    onClick = { onSelectTab(4) },
                    icon = { Icon(Icons.Default.AccountBalanceWallet, contentDescription = "Passes") },
                    label = { Text("Passes", fontSize = 11.sp) }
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
                    whisperUnread = whisperState.totalUnread,
                    whisperContactCount = whisperState.contacts.size + whisperState.groups.size,
                    updateVersion = updateVersion,
                    updateReleaseUrl = updateReleaseUrl,
                    onOpenWhisper = { onSelectTab(1) },
                    onConnect = onConnect,
                    onDisconnect = onDisconnect,
                    onPauseCaptive = onPauseCaptive,
                    onResumeCaptive = onResumeCaptive
                )
                1 -> WhisperNativeScreen(
                    vpnState = state,
                    isStandaloneWhisper = false,
                    onShieldPillClick = { onSelectTab(0) },
                    onEnsureWhisperRunning = onEnsureWhisperRunning,
                    onRestartWhisper = onRestartWhisper,
                    onLaunchQrScanner = onLaunchQrScanner,
                    onPickAttachment = onPickAttachment,
                    onRequestMicPermission = onRequestMicPermission,
                    onSendSharedUriToThread = onSendSharedUriToThread,
                    onShowFileChooser = onShowFileChooser,
                    onRequestMediaPermission = onRequestMediaPermission,
                    onCancelPermissionRequest = onCancelPermissionRequest,
                    onRegisterWhisperWebView = onRegisterWhisperWebView
                )
                2 -> PrivacyAndDnsScreen(
                    state = state,
                    onRebuildTun = onRebuildTun,
                    onReconnect = { onConnect(state.preset) },
                    onOpenSystemVpnSettings = onOpenSystemVpnSettings
                )
                3 -> SplitTunnelScreen(onSplitTunnelChanged = onRebuildTun)
                4 -> AnonymousPassWalletScreen(state = state)
            }
        }
    }
}

@Composable
private fun ShieldHomeScreen(
    state: QVeilUiState,
    whisperUnread: Int,
    whisperContactCount: Int,
    updateVersion: String,
    updateReleaseUrl: String,
    onOpenWhisper: () -> Unit,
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

    val accent by animateColorAsState(
        targetValue = when {
            state.connected -> ProtectedEmerald
            state.connecting || state.reconnecting -> ConnectingAmber
            else -> QuantumCyan
        },
        label = "accent"
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("Q-VEIL VPN", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold, letterSpacing = 1.6.sp)
                Text("ML-KEM-1024 + HQC-256 • Zero-Account", color = MutedSlate, fontSize = 11.sp)
            }
            Surface(
                color = accent.copy(alpha = 0.16f),
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, accent.copy(alpha = 0.4f))
            ) {
                Text(
                    text = when {
                        state.connecting && state.connected -> "SWITCHING"
                        state.connected && state.udpFastPathActive -> "RAW-UDP L3"
                        state.connected -> "QUIC-PQ L3"
                        state.connecting -> "HANDSHAKE"
                        else -> "STANDBY"
                    },
                    color = accent,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                )
            }
        }

        // Subtle clickable update pill when a newer release is available
        if (updateVersion.isNotBlank()) {
            val targetUrl = updateReleaseUrl.ifBlank {
                "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/latest"
            }
            Surface(
                color = QuantumCyan.copy(alpha = 0.14f),
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, QuantumCyan.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        if (targetUrl.startsWith("https://")) {
                            try {
                                val intent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(targetUrl)).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                ctx.startActivity(intent)
                            } catch (_: Exception) {}
                        }
                    }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Update $updateVersion available ->",
                        color = QuantumCyan,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace
                    )
                    Text(
                        text = "Download",
                        color = Color.White,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }

        // Animated 2-Hop World Topology Map
        QuantumTopologyMap(
            connected = state.connected,
            connecting = state.connecting,
            guardCoord = state.preset.guardCoord,
            exitCoord = state.preset.exitCoord,
            guardLabel = state.guardLabel,
            exitLabel = state.exitLabel,
            guardAsn = state.guardAsn,
            exitAsn = state.exitAsn
        )

        // Hero Connect Control Card
        Card(
            colors = CardDefaults.cardColors(containerColor = CardBg),
            border = BorderStroke(1.dp, if (state.connected) ProtectedEmerald.copy(alpha = 0.5f) else SubtleBorder),
            shape = RoundedCornerShape(18.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = when {
                            pausedSec > 0 -> "Paused (${pausedSec / 60}:${"%02d".format(pausedSec % 60)})"
                            state.connecting && state.connected -> "Switching..."
                            state.connected -> "Protected"
                            state.connecting -> "Connecting..."
                            else -> "Unprotected"
                        },
                        color = Color.White,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = when {
                            state.connected && state.exitIp.isNotBlank() -> "Exit IP ${state.exitIp} • IPv6 Zero-Leak"
                            state.connected -> "2-Hop Post-Quantum L3 Active"
                            !state.lastError.isNullOrBlank() -> state.lastError
                            else -> "Tap power to shield all apps"
                        },
                        color = if (!state.lastError.isNullOrBlank() && !state.connected) Color(0xFFF87171) else MutedSlate,
                        fontSize = 12.sp
                    )
                }
                Spacer(Modifier.width(12.dp))
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(64.dp)
                        .clip(CircleShape)
                        .background(Brush.radialGradient(listOf(accent.copy(alpha = 0.35f), CardAltBg)))
                        .clickable {
                            if (state.connected || state.connecting) onDisconnect()
                            else onConnect(state.preset)
                        }
                ) {
                    Surface(
                        shape = CircleShape,
                        color = accent,
                        modifier = Modifier.size(52.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = if (state.connected) Icons.Default.Lock else Icons.Default.PowerSettingsNew,
                                contentDescription = "Toggle VPN",
                                tint = ObsidianBg,
                                modifier = Modifier.size(28.dp)
                            )
                        }
                    }
                }
            }
        }

        // Live Throughput Sparkline & Session Telemetry Card
        if (state.connected) {
            Card(
                colors = CardDefaults.cardColors(containerColor = CardBg),
                border = BorderStroke(1.dp, SubtleBorder),
                shape = RoundedCornerShape(16.dp)
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.Speed, contentDescription = null, tint = ProtectedEmerald, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "DOWN ${"%.1f".format(state.downMbps)} Mbps  •  UP ${"%.1f".format(state.upMbps)} Mbps",
                                color = Color.White,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        val totalMb = (state.tunRxBytes + state.tunTxBytes) / (1024f * 1024f)
                        Text(
                            text = "${"%.1f".format(totalMb)} MB",
                            color = MutedSlate,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    ThroughputSparkline(samples = state.speedHistory, accent = ProtectedEmerald)
                }
            }

            OutlinedButton(
                onClick = onPauseCaptive,
                modifier = Modifier.fillMaxWidth(),
                border = BorderStroke(1.dp, SubtleBorder),
                shape = RoundedCornerShape(12.dp)
            ) {
                Icon(Icons.Default.Wifi, contentDescription = null, tint = ConnectingAmber, modifier = Modifier.size(17.dp))
                Spacer(Modifier.width(8.dp))
                Text("Pause 5 min for Hotel / Airport Wi-Fi", color = Color.White, fontSize = 13.sp)
            }
        } else if (pausedSec > 0) {
            Button(
                onClick = onResumeCaptive,
                modifier = Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = ProtectedEmerald),
                shape = RoundedCornerShape(12.dp)
            ) {
                Text("Resume Q-Veil Now (${pausedSec}s left)", color = ObsidianBg, fontWeight = FontWeight.Bold)
            }
        }

        // Integrated Whisper Encrypted Messenger Quick-Access Card
        Card(
            colors = CardDefaults.cardColors(containerColor = CardBg),
            border = BorderStroke(
                1.dp,
                if (whisperUnread > 0) QuantumCyan.copy(alpha = 0.65f) else SubtleBorder
            ),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onOpenWhisper)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        shape = CircleShape,
                        color = QuantumCyan.copy(alpha = 0.14f),
                        modifier = Modifier.size(40.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(Icons.AutoMirrored.Filled.Chat, contentDescription = null, tint = QuantumCyan, modifier = Modifier.size(20.dp))
                        }
                    }
                    Column {
                        Text(
                            text = "Whisper Encrypted Messenger",
                            color = Color.White,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = when {
                                whisperUnread > 0 -> "$whisperUnread unread encrypted message${if (whisperUnread == 1) "" else "s"}"
                                state.connected -> "PQ E2EE • Shielded via Q-Veil 2-Hop VPN"
                                whisperContactCount > 0 -> "$whisperContactCount encrypted chat${if (whisperContactCount == 1) "" else "s"} ready"
                                else -> "Zero-account PQ chats, voice notes & File Drop"
                            },
                            color = if (whisperUnread > 0) QuantumCyan else if (state.connected) ProtectedEmerald else MutedSlate,
                            fontSize = 12.sp
                        )
                    }
                }
                Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = "Open Whisper", tint = QuantumCyan, modifier = Modifier.size(18.dp))
            }
        }

        // Circuit Route Picker
        Text(
            text = "2-HOP CIRCUIT ROUTE",
            color = MutedSlate,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.2.sp
        )
        CircuitPreset.entries.forEach { preset ->
            val selected = preset == state.preset
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (selected) QuantumCyan.copy(alpha = 0.11f) else CardBg
                ),
                border = BorderStroke(1.dp, if (selected) QuantumCyan else SubtleBorder),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        SplitTunnelStore.setSelectedPreset(ctx, preset)
                        if (state.connected || state.connecting) onConnect(preset)
                    }
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(preset.label, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                        Text(preset.subtitle, color = MutedSlate, fontSize = 12.sp)
                    }
                    val exitMs = if (preset.preferExit.isNotBlank()) state.relayRttMs[preset.preferExit] else state.relayRttMs.values.minOrNull()
                    if (exitMs != null && exitMs > 0L) {
                        val msColor = if (exitMs <= 70L) ProtectedEmerald else ConnectingAmber
                        Surface(
                            color = msColor.copy(alpha = 0.14f),
                            shape = RoundedCornerShape(999.dp),
                            modifier = Modifier.padding(end = 8.dp)
                        ) {
                            Text(
                                text = "${exitMs} ms",
                                color = msColor,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                            )
                        }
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
private fun PrivacyAndDnsScreen(
    state: QVeilUiState,
    onRebuildTun: () -> Unit,
    onReconnect: () -> Unit,
    onOpenSystemVpnSettings: () -> Unit
) {
    val ctx = LocalContext.current
    var customDnsText by remember(state.customDns) { mutableStateOf(state.customDns) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Privacy, DNS & Stealth", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)

        // Live Privacy Audit Card
        Card(
            colors = CardDefaults.cardColors(containerColor = CardBg),
            border = BorderStroke(1.dp, ProtectedEmerald.copy(alpha = 0.45f)),
            shape = RoundedCornerShape(16.dp)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Default.VerifiedUser, contentDescription = null, tint = ProtectedEmerald)
                    Spacer(Modifier.width(8.dp))
                    Text("Live Tunnel & Leak Audit", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
                Text(state.audit.summary, color = MutedSlate, fontSize = 12.sp)
                Button(
                    onClick = {
                        QVeilStateBus.update { it.copy(audit = it.audit.copy(running = true, summary = "Probing Exit IP, IPv6 block & Signal...")) }
                        Thread {
                            val res = QVeilEngineClient.runLivePrivacyAudit()
                            QVeilStateBus.update { it.copy(audit = res, exitIp = res.exitIp ?: it.exitIp) }
                        }.start()
                    },
                    enabled = !state.audit.running,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text(if (state.audit.running) "Auditing..." else "Run Live Privacy & Leak Test")
                }
            }
        }

        // DNS Blocker Profiles
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Default.Dns, contentDescription = null, tint = QuantumCyan, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
            Text("IN-TUNNEL DNS & AD BLOCKER", color = MutedSlate, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.2.sp)
        }
        DnsProfile.entries.forEach { profile ->
            val selected = state.dnsProfile == profile
            Card(
                colors = CardDefaults.cardColors(containerColor = if (selected) QuantumCyan.copy(alpha = 0.11f) else CardBg),
                border = BorderStroke(1.dp, if (selected) QuantumCyan else SubtleBorder),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        SplitTunnelStore.setDnsProfile(ctx, profile)
                        onRebuildTun()
                    }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(profile.label, color = Color.White, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(profile.subtitle, color = MutedSlate, fontSize = 12.sp)
                    }
                    if (selected) Icon(Icons.Default.CheckCircle, contentDescription = null, tint = QuantumCyan)
                }
            }
        }

        if (state.dnsProfile == DnsProfile.CUSTOM) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = customDnsText,
                    onValueChange = { customDnsText = it },
                    placeholder = { Text("e.g. 9.9.9.9") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp)
                )
                Button(
                    onClick = {
                        SplitTunnelStore.setCustomDns(ctx, customDnsText)
                        onRebuildTun()
                    },
                    shape = RoundedCornerShape(12.dp)
                ) { Text("Apply") }
            }
        }

        // Stealth & System Hardening Toggles
        ToggleSettingCard(
            title = "Anti-DPI Stealth Padding (DAITA)",
            subtitle = "Adds constant-rate traffic-analysis defense (VoIP-safe).",
            checked = state.daitaStealth,
            onCheckedChange = {
                SplitTunnelStore.setDaitaStealth(ctx, it)
                if (state.connected) onReconnect()
            }
        )
        ToggleSettingCard(
            title = "Auto-Connect on Device Boot",
            subtitle = "Automatically shields your phone as soon as it restarts.",
            checked = state.autoConnectOnBoot,
            onCheckedChange = { SplitTunnelStore.setAutoConnectOnBoot(ctx, it) }
        )

        OutlinedButton(
            onClick = onOpenSystemVpnSettings,
            modifier = Modifier.fillMaxWidth(),
            border = BorderStroke(1.dp, QuantumCyan.copy(alpha = 0.5f)),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Enable Android Hardware Always-On Kill-Switch", color = QuantumCyan, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun ToggleSettingCard(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = CardBg),
        border = BorderStroke(1.dp, SubtleBorder),
        shape = RoundedCornerShape(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                Text(title, color = Color.White, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text(subtitle, color = MutedSlate, fontSize = 12.sp)
            }
            Switch(checked = checked, onCheckedChange = onCheckedChange)
        }
    }
}

@Composable
private fun SplitTunnelScreen(onSplitTunnelChanged: () -> Unit) {
    val ctx = LocalContext.current
    var query by remember { mutableStateOf("") }
    var bypassedOnly by remember { mutableStateOf(false) }
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) { SplitTunnelStore.loadLaunchableApps(ctx) }
    }

    val filtered = remember(apps, query, bypassedOnly) {
        apps.filter { item ->
            val matchFilter = !bypassedOnly || item.excluded
            val matchQuery = query.isBlank() ||
                item.label.contains(query, ignoreCase = true) ||
                item.packageName.contains(query, ignoreCase = true)
            matchFilter && matchQuery
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp)
    ) {
        Text("Per-App Split Tunneling", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text("Bypass Q-Veil for banking, casting, or Android Auto.", color = MutedSlate, fontSize = 12.sp)
        Spacer(Modifier.height(10.dp))
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search installed apps...") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = !bypassedOnly, onClick = { bypassedOnly = false }, label = { Text("All (${apps.size})") })
            FilterChip(
                selected = bypassedOnly,
                onClick = { bypassedOnly = true },
                label = { Text("Bypassed (${apps.count { it.excluded }})") }
            )
        }
        Spacer(Modifier.height(8.dp))
        LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(filtered, key = { it.packageName }) { item ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = CardBg),
                    border = BorderStroke(1.dp, SubtleBorder),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        if (item.icon != null) {
                            Image(
                                bitmap = item.icon.asImageBitmap(),
                                contentDescription = item.label,
                                modifier = Modifier.size(36.dp).clip(RoundedCornerShape(8.dp))
                            )
                            Spacer(Modifier.width(12.dp))
                        }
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
private fun AnonymousPassWalletScreen(state: QVeilUiState) {
    var voucherInput by remember { mutableStateOf("") }
    var statusMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Anonymous Pass Wallet", color = Color.White, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(
            "Zero email. Zero account. RFC 9474 blind-signed passes mathematically unlink billing from your VPN traffic.",
            color = MutedSlate,
            fontSize = 12.sp
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = CardBg),
            border = BorderStroke(1.dp, QuantumCyan.copy(alpha = 0.4f)),
            shape = RoundedCornerShape(16.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(16.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text("UNUSED PASSES", color = MutedSlate, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                    Text("${state.wallet.unusedVouchers}", color = QuantumCyan, fontSize = 28.sp, fontWeight = FontWeight.ExtraBold)
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text("BLIND CREDITS", color = MutedSlate, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
                    Text("${state.wallet.creditsBalance}", color = ProtectedEmerald, fontSize = 28.sp, fontWeight = FontWeight.ExtraBold)
                }
            }
        }

        val ctx = LocalContext.current
        var checkingOut by remember { mutableStateOf(false) }
        val scope = rememberCoroutineScope()
        Button(
            enabled = !checkingOut,
            onClick = {
                checkingOut = true
                statusMsg = "Opening Stripe Checkout..."
                scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                    try {
                        val (sessionId, checkoutUrl) = QVeilEngineClient.startStripeCheckout("vpn_monthly")
                        if (sessionId == null || checkoutUrl == null || !checkoutUrl.startsWith("https://checkout.stripe.com/")) {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                statusMsg = "Could not start Stripe Checkout (check internet connection)"
                            }
                            return@launch
                        }
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                            try {
                                val intent = Intent(Intent.ACTION_VIEW, android.net.Uri.parse(checkoutUrl)).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                ctx.startActivity(intent)
                            } catch (_: Exception) {}
                            statusMsg = "Complete checkout in browser — auto-minting 60 blind passes..."
                        }
                        for (attempt in 1..100) {
                            kotlinx.coroutines.delay(3000)
                            val (paid, minted) = QVeilEngineClient.mintStripeSession(sessionId)
                            if (paid) {
                                val w = QVeilEngineClient.fetchWalletStatus()
                                QVeilStateBus.update { it.copy(wallet = w) }
                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                    statusMsg = "Minted $minted anonymous RFC 9474 passes into encrypted wallet!"
                                }
                                return@launch
                            }
                        }
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                            statusMsg = "Checkout timed out — if you paid, import your pass JSON below."
                        }
                    } finally {
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                            checkingOut = false
                        }
                    }
                }
            },
            colors = ButtonDefaults.buttonColors(containerColor = ProtectedEmerald),
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Buy 60 Passes ($5) • Auto-Mint", color = Color(0xFF070B12), fontWeight = FontWeight.Bold)
        }

        OutlinedTextField(
            value = voucherInput,
            onValueChange = { voucherInput = it },
            label = { Text("Import Anonymous Pass JSON") },
            minLines = 3,
            maxLines = 5,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        )
        Button(
            onClick = {
                if (voucherInput.isBlank()) return@Button
                Thread {
                    val (_, msg) = QVeilEngineClient.importVoucherJson(voucherInput)
                    val w = QVeilEngineClient.fetchWalletStatus()
                    QVeilStateBus.update { it.copy(wallet = w) }
                    statusMsg = msg
                }.start()
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        ) {
            Text("Import Pass into Encrypted Wallet")
        }

        // 1-Tap Encrypted Pass Vault Backup & Multi-Device Transfer
        var vaultPassphrase by remember { mutableStateOf("") }
        var vaultBlobInput by remember { mutableStateOf("") }
        Card(
            colors = CardDefaults.cardColors(containerColor = CardBg),
            border = BorderStroke(1.dp, SubtleBorder),
            shape = RoundedCornerShape(14.dp)
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Encrypted Pass Vault (Multi-Device Sync)", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text(
                    "Back up or move your anonymous passes between phone and laptop using Argon2id + ChaCha20-Poly1305.",
                    color = MutedSlate,
                    fontSize = 11.sp
                )
                OutlinedTextField(
                    value = vaultPassphrase,
                    onValueChange = { vaultPassphrase = it },
                    label = { Text("Vault Passphrase (min 8 chars)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                )
                OutlinedTextField(
                    value = vaultBlobInput,
                    onValueChange = { vaultBlobInput = it },
                    label = { Text("Paste QVEIL-VAULT-V1:... backup to restore") },
                    minLines = 2,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            scope.launch(Dispatchers.IO) {
                                val (blob, msg) = QVeilEngineClient.exportEncryptedVault(vaultPassphrase)
                                withContext(Dispatchers.Main) {
                                    if (blob != null) {
                                        val cm = ctx.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                                        cm?.setPrimaryClip(android.content.ClipData.newPlainText("Q-Veil Encrypted Vault", blob))
                                        vaultBlobInput = blob
                                    }
                                    statusMsg = msg
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Export & Copy", fontSize = 12.sp)
                    }
                    Button(
                        onClick = {
                            scope.launch(Dispatchers.IO) {
                                val (_, msg) = QVeilEngineClient.importEncryptedVault(vaultBlobInput, vaultPassphrase)
                                val w = QVeilEngineClient.fetchWalletStatus()
                                QVeilStateBus.update { it.copy(wallet = w) }
                                withContext(Dispatchers.Main) {
                                    statusMsg = msg
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Restore Vault", fontSize = 12.sp)
                    }
                }
            }
        }

        Button(
            onClick = {
                Thread {
                    val ok = QVeilEngineClient.rekey()
                    statusMsg = if (ok) "SPQR ML-KEM-1024 + HQC-256 epoch rotated!" else "Connect first to rotate SPQR keys"
                }.start()
            },
            colors = ButtonDefaults.buttonColors(containerColor = CardAltBg),
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        ) {
            Icon(Icons.Default.Refresh, contentDescription = null, tint = QuantumCyan, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Force SPQR Post-Quantum Ratchet (${state.spqrRekeys})", color = Color.White)
        }

        statusMsg?.let { Text(it, color = ProtectedEmerald, fontSize = 12.sp) }
    }
}
