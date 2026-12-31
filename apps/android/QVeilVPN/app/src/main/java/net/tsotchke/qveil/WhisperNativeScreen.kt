package net.tsotchke.qveil

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.util.LruCache
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.URLUtil
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.automirrored.filled.Reply
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Done
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Group
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.util.Locale

private val WBg = Color(0xFF070B12)
private val WSurface = Color(0xFF0F172A)
private val WSurfaceAlt = Color(0xFF152238)
private val WCyan = Color(0xFF00E5FF)
private val WEmerald = Color(0xFF10B981)
private val WAmber = Color(0xFFF59E0B)
private val WRed = Color(0xFFF87171)
private val WMuted = Color(0xFF94A3B8)
private val WBorder = Color(0xFF1E293B)
private val WOutBubble = Color(0xFF0E3A4A)
private val WOutBorder = Color(0xFF14B8A6)
private val WInBubble = Color(0xFF111C31)

private val QuickEmojis = listOf("👍", "❤️", "😂", "😮", "😢", "🔥")
private val TtlOptions = listOf(
    0L to "Off",
    30L to "30 seconds",
    300L to "5 minutes",
    3600L to "1 hour",
    86400L to "24 hours",
    604800L to "7 days"
)

private object WhisperImageCache {
    private val cache = object : LruCache<String, Bitmap>(24) {}
    fun get(id: String): Bitmap? = cache.get(id)
    fun put(id: String, bmp: Bitmap) { cache.put(id, bmp) }
}

private data class ThreadListItem(
    val id: String,
    val title: String,
    val isGroup: Boolean,
    val preview: String,
    val lastUnix: Long,
    val unreadCount: Int,
    val verified: Boolean,
    val memberCount: Int,
    val p2pStatus: String,
    val typing: Boolean
)

private fun avatarGradientFor(seed: String): List<Color> {
    val palettes = listOf(
        listOf(Color(0xFF0891B2), Color(0xFF10B981)),
        listOf(Color(0xFF2563EB), Color(0xFF06B6D4)),
        listOf(Color(0xFF7C3AED), Color(0xFFEC4899)),
        listOf(Color(0xFF059669), Color(0xFF14B8A6)),
        listOf(Color(0xFFD97706), Color(0xFFEF4444)),
        listOf(Color(0xFF4F46E5), Color(0xFF0EA5E9))
    )
    val idx = (seed.hashCode().ushr(1)) % palettes.size
    return palettes[idx]
}

private fun initialsFor(name: String): String {
    val parts = name.trim().split(Regex("\\s+")).filter { it.isNotBlank() }
    return when {
        parts.isEmpty() -> "?"
        parts.size == 1 -> parts[0].take(2).uppercase(Locale.US)
        else -> "${parts[0].first()}${parts[1].first()}".uppercase(Locale.US)
    }
}

private fun copyTextToClipboard(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    cm?.setPrimaryClip(ClipData.newPlainText(label, text))
    WhisperDownloadManager.showToast(context, "$label copied")
}

private fun readClipboardText(context: Context): String {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return ""
    val clip = cm.primaryClip ?: return ""
    if (clip.itemCount <= 0) return ""
    return clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
}

private fun sharePlainText(context: Context, subject: String, text: String) {
    try {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, text)
        }
        context.startActivity(Intent.createChooser(intent, subject))
    } catch (_: Exception) {
        copyTextToClipboard(context, subject, text)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WhisperNativeScreen(
    vpnState: QVeilUiState,
    isStandaloneWhisper: Boolean,
    onShieldPillClick: () -> Unit,
    onEnsureWhisperRunning: () -> Unit,
    onRestartWhisper: () -> Unit,
    onLaunchQrScanner: (String) -> Unit,
    onPickAttachment: () -> Unit,
    onRequestMicPermission: (onGranted: () -> Unit) -> Unit,
    onSendSharedUriToThread: (threadId: String, isGroup: Boolean, uri: Uri) -> Unit,
    onShowFileChooser: (ValueCallback<Array<Uri>>?, WebChromeClient.FileChooserParams?) -> Boolean,
    onRequestMediaPermission: (PermissionRequest, Array<String>) -> Unit,
    onCancelPermissionRequest: (PermissionRequest?) -> Unit,
    onRegisterWhisperWebView: (WebView?) -> Unit
) {
    val wState by WhisperStateStore.state.collectAsState()
    val context = LocalContext.current
    var ready by remember { mutableStateOf(vpnState.whisperReady) }
    var probeAttempt by remember { mutableIntStateOf(0) }
    var showComposeActions by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        WhisperStateStore.setWhisperTabVisible(true)
        onDispose { WhisperStateStore.setWhisperTabVisible(false) }
    }

    LaunchedEffect(vpnState.whisperReady, probeAttempt) {
        if (vpnState.whisperReady) {
            ready = true
            return@LaunchedEffect
        }
        ready = false
        if (probeAttempt == 0) onEnsureWhisperRunning() else onRestartWhisper()
        for (i in 0 until 45) {
            val ok = withContext(Dispatchers.IO) { QVeilEngineClient.isWhisperReady() }
            if (ok) {
                QVeilStateBus.update { it.copy(whisperReady = true) }
                ready = true
                return@LaunchedEffect
            }
            delay(250)
        }
    }

    LaunchedEffect(ready, vpnState.whisperGeneration) {
        if (ready) {
            WhisperStateStore.onWhisperReadyGeneration(vpnState.whisperGeneration)
        }
    }

    // Periodic encrypted mailbox poll while Whisper screen is active.
    LaunchedEffect(ready) {
        if (!ready) return@LaunchedEffect
        while (true) {
            delay(15_000)
            WhisperStateStore.refreshAll(pollNetwork = true)
        }
    }

    // Auto-refresh background drop jobs while the File Drop sheet is open and any job is running.
    LaunchedEffect(wState.activeSheet, wState.dropJobs) {
        if (wState.activeSheet == WhisperActiveSheet.FILE_DROP &&
            wState.dropJobs.any { it.status == "running" }
        ) {
            delay(1800)
            WhisperStateStore.refreshDropJobs()
        }
    }

    // Auto-clear transient status banners after 4 seconds.
    LaunchedEffect(wState.statusBanner) {
        if (!wState.statusBanner.isNullOrBlank()) {
            delay(4000)
            WhisperStateStore.clearBanners()
        }
    }

    if (!ready) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(WBg)
                .padding(28.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = WCyan.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, WCyan.copy(alpha = 0.4f)),
                    modifier = Modifier.size(64.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = WCyan, strokeWidth = 2.5.dp, modifier = Modifier.size(32.dp))
                    }
                }
                Text(
                    text = "Starting Q-Veil Whisper...",
                    color = Color.White,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Unlocking post-quantum Argon2id + XChaCha20-Poly1305 message vault",
                    color = WMuted,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center
                )
                OutlinedButton(
                    onClick = { probeAttempt++ },
                    border = BorderStroke(1.dp, WCyan.copy(alpha = 0.5f)),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Retry", color = WCyan)
                }
            }
        }
        return
    }

    val activeThreadId = wState.activeThreadId

    BackHandler(enabled = activeThreadId != null) {
        WhisperStateStore.closeActiveThread()
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(WBg)
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Live incoming call banner
            val incomingCall = wState.incomingCall
            if (incomingCall != null) {
                val callerName = wState.contacts
                    .firstOrNull { it.idHex.equals(incomingCall.peerIdHex, ignoreCase = true) }
                    ?.displayName ?: "peer-${incomingCall.peerIdHex.take(8)}"
                Surface(
                    color = WEmerald.copy(alpha = 0.18f),
                    border = BorderStroke(1.dp, WEmerald.copy(alpha = 0.6f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Incoming Encrypted ${if (incomingCall.mediaMode == "video") "Video" else "Voice"} Call",
                                color = WEmerald,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(text = callerName, color = Color.White, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { WhisperStateStore.declineIncomingCall() },
                                border = BorderStroke(1.dp, WRed.copy(alpha = 0.7f)),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                modifier = Modifier.height(34.dp)
                            ) {
                                Text("Decline", color = WRed, fontSize = 12.sp)
                            }
                            Button(
                                onClick = { WhisperStateStore.openEncryptedCall(incomingCall.peerIdHex) },
                                colors = ButtonDefaults.buttonColors(containerColor = WEmerald),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                                modifier = Modifier.height(34.dp)
                            ) {
                                Text("Answer", color = WBg, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }
            }

            // Android Share Sheet target-picker banner
            val pendingShare = wState.pendingShare
            if (pendingShare != null) {
                Surface(
                    color = WCyan.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, WCyan.copy(alpha = 0.5f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Share via Whisper E2EE", color = WCyan, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            Text(
                                text = "Tap a chat to send: ${pendingShare.displayLabel.ifBlank { pendingShare.text?.take(48).orEmpty() }}",
                                color = Color.White,
                                fontSize = 12.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        IconButton(onClick = { WhisperStateStore.setPendingShare(null) }, modifier = Modifier.size(30.dp)) {
                            Icon(Icons.Default.Close, contentDescription = "Cancel share", tint = WMuted, modifier = Modifier.size(18.dp))
                        }
                    }
                }
            }

            // Status / Error toast strip
            val bannerError = wState.errorBanner
            val bannerInfo = wState.statusBanner
            if (!bannerError.isNullOrBlank() || !bannerInfo.isNullOrBlank()) {
                val isErr = !bannerError.isNullOrBlank()
                Surface(
                    color = (if (isErr) WRed else WEmerald).copy(alpha = 0.15f),
                    border = BorderStroke(1.dp, (if (isErr) WRed else WEmerald).copy(alpha = 0.45f)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 4.dp)
                        .clickable { WhisperStateStore.clearBanners() }
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = bannerError ?: bannerInfo.orEmpty(),
                            color = if (isErr) WRed else WEmerald,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(Icons.Default.Close, contentDescription = "Dismiss", tint = WMuted, modifier = Modifier.size(15.dp))
                    }
                }
            }

            if (activeThreadId == null) {
                WhisperChatsListView(
                    vpnState = vpnState,
                    wState = wState,
                    isStandaloneWhisper = isStandaloneWhisper,
                    onShieldPillClick = onShieldPillClick,
                    onLaunchQrScanner = onLaunchQrScanner,
                    onOpenThread = { id, isGrp ->
                        val share = wState.pendingShare
                        if (share != null) {
                            if (share.uri != null) {
                                WhisperStateStore.openThread(id, isGrp)
                                onSendSharedUriToThread(id, isGrp, share.uri)
                            } else if (!share.text.isNullOrBlank()) {
                                WhisperStateStore.sendTextToThread(id, isGrp, share.text)
                            } else {
                                WhisperStateStore.openThread(id, isGrp)
                            }
                        } else {
                            WhisperStateStore.openThread(id, isGrp)
                        }
                    },
                    onOpenComposeActions = { showComposeActions = true }
                )
            } else {
                WhisperConversationView(
                    vpnState = vpnState,
                    wState = wState,
                    threadId = activeThreadId,
                    isGroup = wState.activeThreadIsGroup,
                    onBack = { WhisperStateStore.closeActiveThread() },
                    onPickAttachment = onPickAttachment,
                    onRequestMicPermission = onRequestMicPermission,
                    onLaunchQrScanner = onLaunchQrScanner
                )
            }
        }

        // Compose / Quick Actions Bottom Sheet
        if (showComposeActions) {
            ModalBottomSheet(
                onDismissRequest = { showComposeActions = false },
                containerColor = WSurface,
                contentColor = Color.White
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 18.dp, vertical = 8.dp)
                        .padding(bottom = 24.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("Whisper Post-Quantum Actions", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                    Spacer(Modifier.height(4.dp))
                    ActionSheetRow(Icons.Default.PersonAdd, WCyan, "Add Contact", "Paste a PQ Invite Card or scan QR") {
                        showComposeActions = false
                        WhisperStateStore.openSheet(WhisperActiveSheet.ADD_CONTACT)
                    }
                    ActionSheetRow(Icons.Default.GroupAdd, WEmerald, "New Encrypted Group", "Create a multi-party PQ group chat") {
                        showComposeActions = false
                        WhisperStateStore.openSheet(WhisperActiveSheet.NEW_GROUP)
                    }
                    ActionSheetRow(Icons.Default.QrCodeScanner, WCyan, "Scan Q-Veil QR Code", "Contact, Device Link, Safety Number, or Drop") {
                        showComposeActions = false
                        onLaunchQrScanner(QrScanMode.ANY.wireName)
                    }
                    ActionSheetRow(Icons.Default.QrCode2, WEmerald, "My Identity & Contact QR", "Share your signed ML-KEM-1024 + HQC-256 invite") {
                        showComposeActions = false
                        WhisperStateStore.openSheet(WhisperActiveSheet.MY_IDENTITY)
                    }
                    ActionSheetRow(Icons.Default.Devices, WAmber, "Linked Devices & Sync", "Pair laptop/desktop or import history via QR") {
                        showComposeActions = false
                        WhisperStateStore.openSheet(WhisperActiveSheet.LINKED_DEVICES)
                    }
                    ActionSheetRow(Icons.Default.CloudDownload, WCyan, "Background File Drop", "Download encrypted #async=... links in background") {
                        showComposeActions = false
                        WhisperStateStore.openSheet(WhisperActiveSheet.FILE_DROP)
                    }
                }
            }
        }

        // Active Native Modals
        when (wState.activeSheet) {
            WhisperActiveSheet.MY_IDENTITY -> MyIdentityDialog(
                profile = wState.profile,
                vpnProtected = vpnState.connected || vpnState.whisperViaVpn,
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.ADD_CONTACT -> AddContactDialog(
                initialName = wState.prefillAddContactName,
                initialPayload = wState.prefillAddContactPayload,
                onScanQr = { onLaunchQrScanner(QrScanMode.CONTACT.wireName) },
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.NEW_GROUP -> NewGroupDialog(
                contacts = wState.contacts,
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.SAFETY_NUMBER -> {
                val peerId = wState.activeThreadId
                val contact = wState.contacts.firstOrNull { it.idHex.equals(peerId, ignoreCase = true) }
                if (contact != null) {
                    SafetyNumberDialog(
                        contact = contact,
                        verifyNotice = wState.safetyVerifyNotice,
                        verifyError = wState.safetyVerifyError,
                        onScanSafetyQr = { onLaunchQrScanner(QrScanMode.SAFETY_NUMBER.wireName) },
                        onDismiss = { WhisperStateStore.closeSheet() }
                    )
                } else {
                    WhisperStateStore.closeSheet()
                }
            }
            WhisperActiveSheet.LINKED_DEVICES -> LinkedDevicesDialog(
                devicesState = wState.devicesState,
                initialLinkBundle = wState.prefillLinkBundle,
                onScanLinkQr = { onLaunchQrScanner(QrScanMode.LINK.wireName) },
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.FILE_DROP -> BackgroundFileDropDialog(
                jobs = wState.dropJobs,
                initialUrl = wState.prefillDropUrl,
                onScanDropQr = { onLaunchQrScanner(QrScanMode.FILE_DROP.wireName) },
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.ENCRYPTED_CALL -> EncryptedCallOverlayDialog(
                peerLabel = wState.contacts
                    .firstOrNull { it.idHex.equals(wState.activeCallPeerId, ignoreCase = true) }
                    ?.displayName ?: "Encrypted Call",
                onShowFileChooser = onShowFileChooser,
                onRequestMediaPermission = onRequestMediaPermission,
                onCancelPermissionRequest = onCancelPermissionRequest,
                onRegisterWhisperWebView = onRegisterWhisperWebView,
                onDismiss = { WhisperStateStore.closeSheet() }
            )
            WhisperActiveSheet.NONE -> Unit
        }
    }
}

@Composable
private fun ActionSheetRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    Surface(
        color = WSurfaceAlt,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, WBorder),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                shape = CircleShape,
                color = tint.copy(alpha = 0.15f),
                modifier = Modifier.size(38.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(20.dp))
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, color = Color.White, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text(subtitle, color = WMuted, fontSize = 12.sp)
            }
        }
    }
}

@Composable
private fun WhisperChatsListView(
    vpnState: QVeilUiState,
    wState: WhisperUiState,
    isStandaloneWhisper: Boolean,
    onShieldPillClick: () -> Unit,
    onLaunchQrScanner: (String) -> Unit,
    onOpenThread: (String, Boolean) -> Unit,
    onOpenComposeActions: () -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val nowMs = System.currentTimeMillis()
    val nowSec = nowMs / 1000L

    val allThreads = remember(
        wState.contacts,
        wState.groups,
        wState.messagesByThread,
        wState.unreadByThread,
        wState.p2pStatus,
        wState.typingUntilMsByThread,
        wState.threadFilter,
        wState.searchQuery
    ) {
        val list = ArrayList<ThreadListItem>(wState.contacts.size + wState.groups.size)
        for (c in wState.contacts) {
            val tid = c.idHex.lowercase(Locale.US)
            val msgs = wState.messagesByThread[tid].orEmpty()
            val last = msgs.lastOrNull()
            val preview = when {
                (wState.typingUntilMsByThread[tid] ?: 0L) > nowMs -> "typing..."
                last == null -> if (c.verified) "Verified PQ E2EE • Say hello" else "Tap to start PQ encrypted chat"
                last.deleted -> "Message deleted"
                last.attachment != null -> when {
                    last.attachment.isAudio -> "🎤 Voice note"
                    last.attachment.isImage -> "🖼 ${last.body.ifBlank { last.attachment.name }}"
                    else -> "📎 ${last.attachment.name}"
                }
                else -> (if (last.isOutgoing) "You: " else "") + last.body
            }
            list.add(
                ThreadListItem(
                    id = tid,
                    title = c.displayName,
                    isGroup = false,
                    preview = preview,
                    lastUnix = last?.timestampUnix ?: c.addedAtUnix,
                    unreadCount = wState.unreadByThread[tid] ?: 0,
                    verified = c.verified,
                    memberCount = 2,
                    p2pStatus = wState.p2pStatus[tid] ?: c.p2pStatus,
                    typing = (wState.typingUntilMsByThread[tid] ?: 0L) > nowMs
                )
            )
        }
        for (g in wState.groups) {
            val tid = g.groupId.lowercase(Locale.US)
            val msgs = wState.messagesByThread[tid].orEmpty()
            val last = msgs.lastOrNull()
            val preview = when {
                (wState.typingUntilMsByThread[tid] ?: 0L) > nowMs -> "someone is typing..."
                last == null -> "PQ Group • ${g.members.size} members"
                last.deleted -> "Message deleted"
                last.attachment != null -> "📎 ${last.attachment.name}"
                else -> last.body
            }
            list.add(
                ThreadListItem(
                    id = tid,
                    title = g.name,
                    isGroup = true,
                    preview = preview,
                    lastUnix = last?.timestampUnix ?: g.createdAt,
                    unreadCount = wState.unreadByThread[tid] ?: 0,
                    verified = true,
                    memberCount = g.members.size,
                    p2pStatus = "group",
                    typing = (wState.typingUntilMsByThread[tid] ?: 0L) > nowMs
                )
            )
        }

        val q = wState.searchQuery.trim()
        list.filter { item ->
            val filterOk = when (wState.threadFilter) {
                WhisperThreadFilter.ALL -> true
                WhisperThreadFilter.DIRECT -> !item.isGroup
                WhisperThreadFilter.GROUPS -> item.isGroup
                WhisperThreadFilter.UNREAD -> item.unreadCount > 0
            }
            val queryOk = q.isEmpty() ||
                item.title.contains(q, ignoreCase = true) ||
                item.preview.contains(q, ignoreCase = true)
            filterOk && queryOk
        }.sortedWith(compareByDescending<ThreadListItem> { it.lastUnix }.thenBy { it.title.lowercase(Locale.US) })
    }

    val shielded = vpnState.connected || vpnState.whisperViaVpn

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Sleek single mobile header (zero double-header / zero port jargon)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(WSurface)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = if (isStandaloneWhisper) "Q-Veil Whisper" else "Whisper",
                        color = Color.White,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.ExtraBold,
                        letterSpacing = 0.4.sp
                    )
                    Surface(
                        color = (if (shielded) WEmerald else WAmber).copy(alpha = 0.15f),
                        shape = RoundedCornerShape(999.dp),
                        border = BorderStroke(1.dp, (if (shielded) WEmerald else WAmber).copy(alpha = 0.5f)),
                        modifier = Modifier.clickable(onClick = onShieldPillClick)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Shield,
                                contentDescription = "VPN Shield",
                                tint = if (shielded) WEmerald else WAmber,
                                modifier = Modifier.size(12.dp)
                            )
                            Text(
                                text = if (shielded) "Shielded" else "Direct",
                                color = if (shielded) WEmerald else WAmber,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = { WhisperStateStore.setSearchOpen(!wState.searchOpen) },
                        modifier = Modifier.size(38.dp)
                    ) {
                        Icon(
                            imageVector = if (wState.searchOpen) Icons.Default.Close else Icons.Default.Search,
                            contentDescription = "Search chats",
                            tint = Color.White,
                            modifier = Modifier.size(21.dp)
                        )
                    }
                    IconButton(
                        onClick = { onLaunchQrScanner(QrScanMode.ANY.wireName) },
                        modifier = Modifier.size(38.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.QrCodeScanner,
                            contentDescription = "Scan QR",
                            tint = WCyan,
                            modifier = Modifier.size(21.dp)
                        )
                    }
                    Box {
                        IconButton(
                            onClick = { menuExpanded = true },
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.MoreVert,
                                contentDescription = "Whisper menu",
                                tint = Color.White,
                                modifier = Modifier.size(21.dp)
                            )
                        }
                        DropdownMenu(
                            expanded = menuExpanded,
                            onDismissRequest = { menuExpanded = false },
                            containerColor = WSurfaceAlt
                        ) {
                            DropdownMenuItem(
                                text = { Text("My Identity & Invite QR", color = Color.White) },
                                leadingIcon = { Icon(Icons.Default.QrCode2, null, tint = WCyan) },
                                onClick = {
                                    menuExpanded = false
                                    WhisperStateStore.openSheet(WhisperActiveSheet.MY_IDENTITY)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Linked Devices", color = Color.White) },
                                leadingIcon = { Icon(Icons.Default.Devices, null, tint = WAmber) },
                                onClick = {
                                    menuExpanded = false
                                    WhisperStateStore.openSheet(WhisperActiveSheet.LINKED_DEVICES)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Background File Drop", color = Color.White) },
                                leadingIcon = { Icon(Icons.Default.CloudDownload, null, tint = WEmerald) },
                                onClick = {
                                    menuExpanded = false
                                    WhisperStateStore.openSheet(WhisperActiveSheet.FILE_DROP)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Poll Encrypted Mailbox", color = Color.White) },
                                leadingIcon = { Icon(Icons.Default.Refresh, null, tint = WCyan) },
                                onClick = {
                                    menuExpanded = false
                                    WhisperStateStore.refreshAll(pollNetwork = true)
                                }
                            )
                        }
                    }
                }
            }

            // Expandable Search bar (searches contacts, groups & all decrypted messages)
            if (wState.searchOpen) {
                OutlinedTextField(
                    value = wState.searchQuery,
                    onValueChange = { WhisperStateStore.updateSearchQuery(it) },
                    placeholder = { Text("Search contacts & encrypted messages...", fontSize = 13.sp) },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 8.dp)
                )
            }

            // Compact filter chips (only when user has at least 1 thread)
            if (wState.contacts.isNotEmpty() || wState.groups.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 14.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FilterChip(
                        selected = wState.threadFilter == WhisperThreadFilter.ALL,
                        onClick = { WhisperStateStore.setThreadFilter(WhisperThreadFilter.ALL) },
                        label = { Text("All", fontSize = 12.sp) }
                    )
                    FilterChip(
                        selected = wState.threadFilter == WhisperThreadFilter.DIRECT,
                        onClick = { WhisperStateStore.setThreadFilter(WhisperThreadFilter.DIRECT) },
                        label = { Text("Direct", fontSize = 12.sp) }
                    )
                    FilterChip(
                        selected = wState.threadFilter == WhisperThreadFilter.GROUPS,
                        onClick = { WhisperStateStore.setThreadFilter(WhisperThreadFilter.GROUPS) },
                        label = { Text("Groups", fontSize = 12.sp) }
                    )
                    if (wState.totalUnread > 0) {
                        FilterChip(
                            selected = wState.threadFilter == WhisperThreadFilter.UNREAD,
                            onClick = { WhisperStateStore.setThreadFilter(WhisperThreadFilter.UNREAD) },
                            label = { Text("Unread (${wState.totalUnread})", fontSize = 12.sp) }
                        )
                    }
                }
            }

            if (wState.refreshing && !wState.loaded) {
                LinearProgressIndicator(
                    color = WCyan,
                    trackColor = WSurface,
                    modifier = Modifier.fillMaxWidth().height(2.dp)
                )
            }

            // Empty onboarding view when user has no contacts or groups yet
            if (wState.contacts.isEmpty() && wState.groups.isEmpty() && wState.loaded) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 22.dp, vertical = 20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = CircleShape,
                        color = WCyan.copy(alpha = 0.12f),
                        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.4f)),
                        modifier = Modifier.size(72.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(Icons.Default.Lock, contentDescription = null, tint = WCyan, modifier = Modifier.size(34.dp))
                        }
                    }
                    Text(
                        text = "Post-Quantum Private Messaging",
                        color = Color.White,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.Bold,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "Zero phone numbers. Zero accounts. End-to-end encrypted with X25519 + ML-KEM-1024 + HQC-256 + SLH-DSA and routed through your Q-Veil VPN Shield.",
                        color = WMuted,
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center
                    )
                    Spacer(Modifier.height(6.dp))
                    Button(
                        onClick = { WhisperStateStore.openSheet(WhisperActiveSheet.MY_IDENTITY) },
                        colors = ButtonDefaults.buttonColors(containerColor = WCyan),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp)
                    ) {
                        Icon(Icons.Default.QrCode2, contentDescription = null, tint = WBg, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Share My PQ Contact Invite", color = WBg, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    }
                    OutlinedButton(
                        onClick = { WhisperStateStore.openSheet(WhisperActiveSheet.ADD_CONTACT) },
                        border = BorderStroke(1.dp, WEmerald.copy(alpha = 0.65f)),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp)
                    ) {
                        Icon(Icons.Default.PersonAdd, contentDescription = null, tint = WEmerald, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Add Contact (Paste or Scan QR)", color = WEmerald, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                    }
                    OutlinedButton(
                        onClick = { WhisperStateStore.openSheet(WhisperActiveSheet.LINKED_DEVICES) },
                        border = BorderStroke(1.dp, WBorder),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp)
                    ) {
                        Icon(Icons.Default.Devices, contentDescription = null, tint = Color.White, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Link Existing Desktop Whisper Account", color = Color.White, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                    }
                    OutlinedButton(
                        onClick = { WhisperStateStore.openSheet(WhisperActiveSheet.FILE_DROP) },
                        border = BorderStroke(1.dp, WBorder),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth().height(46.dp)
                    ) {
                        Icon(Icons.Default.CloudDownload, contentDescription = null, tint = WCyan, modifier = Modifier.size(19.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Receive Background File Drop", color = WCyan, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(top = 4.dp, bottom = 88.dp)
                ) {
                    if (wState.searchOpen && wState.searchResults.isNotEmpty()) {
                        item(key = "search-hdr") {
                            Text(
                                text = "MATCHING MESSAGES (${wState.searchResults.size})",
                                color = WCyan,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 1.sp,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)
                            )
                        }
                        items(wState.searchResults.take(15), key = { "sr-${it.id}" }) { m ->
                            val isGrp = wState.groups.any { it.groupId.equals(m.peerIdHex, ignoreCase = true) }
                            val title = if (isGrp) {
                                wState.groups.firstOrNull { it.groupId.equals(m.peerIdHex, ignoreCase = true) }?.name ?: m.peerIdHex
                            } else {
                                wState.contacts.firstOrNull { it.idHex.equals(m.peerIdHex, ignoreCase = true) }?.displayName
                                    ?: "peer-${m.peerIdHex.take(8)}"
                            }
                            Surface(
                                color = WSurface,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        WhisperStateStore.setSearchOpen(false)
                                        onOpenThread(m.peerIdHex, isGrp)
                                    }
                            ) {
                                Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Text(title, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                        Text(WhisperInviteCodec.formatRelativeTime(m.timestampUnix, nowSec), color = WMuted, fontSize = 11.sp)
                                    }
                                    Text(m.body, color = WMuted, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            HorizontalDivider(color = WBorder, thickness = 0.5.dp)
                        }
                    }

                    items(allThreads, key = { it.id }) { thread ->
                        WhisperThreadRow(
                            item = thread,
                            nowSec = nowSec,
                            onClick = { onOpenThread(thread.id, thread.isGroup) }
                        )
                        HorizontalDivider(
                            color = WBorder.copy(alpha = 0.6f),
                            thickness = 0.5.dp,
                            modifier = Modifier.padding(start = 76.dp)
                        )
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = onOpenComposeActions,
            containerColor = WCyan,
            contentColor = WBg,
            shape = CircleShape,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(18.dp)
        ) {
            Icon(Icons.Default.Add, contentDescription = "New chat or action", modifier = Modifier.size(26.dp))
        }
    }
}

@Composable
private fun WhisperThreadRow(
    item: ThreadListItem,
    nowSec: Long,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(50.dp)
                .clip(CircleShape)
                .background(Brush.linearGradient(avatarGradientFor(item.id)))
        ) {
            if (item.isGroup) {
                Icon(Icons.Default.Group, contentDescription = null, tint = Color.White, modifier = Modifier.size(24.dp))
            } else {
                Text(initialsFor(item.title), color = Color.White, fontWeight = FontWeight.Bold, fontSize = 17.sp)
            }
        }
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = item.title,
                        color = Color.White,
                        fontSize = 15.sp,
                        fontWeight = if (item.unreadCount > 0) FontWeight.Bold else FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (!item.isGroup && item.verified) {
                        Icon(
                            imageVector = Icons.Default.VerifiedUser,
                            contentDescription = "Verified safety number",
                            tint = WEmerald,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                }
                Text(
                    text = WhisperInviteCodec.formatRelativeTime(item.lastUnix, nowSec),
                    color = if (item.unreadCount > 0) WCyan else WMuted,
                    fontSize = 11.sp,
                    fontWeight = if (item.unreadCount > 0) FontWeight.Bold else FontWeight.Normal
                )
            }
            Spacer(Modifier.height(3.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = item.preview,
                    color = if (item.typing) WEmerald else if (item.unreadCount > 0) Color(0xFFE2E8F0) else WMuted,
                    fontSize = 13.sp,
                    fontStyle = if (item.typing) FontStyle.Italic else FontStyle.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (item.unreadCount > 0) {
                    Spacer(Modifier.width(8.dp))
                    Surface(
                        color = WCyan,
                        shape = CircleShape,
                        modifier = Modifier.heightIn(min = 20.dp).widthIn(min = 20.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)) {
                            Text(
                                text = if (item.unreadCount > 99) "99+" else "${item.unreadCount}",
                                color = WBg,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.ExtraBold
                            )
                        }
                    }
                } else if (item.p2pStatus == "p2p_direct" || item.p2pStatus == "p2p_onion") {
                    Spacer(Modifier.width(6.dp))
                    Surface(
                        color = WEmerald.copy(alpha = 0.14f),
                        shape = RoundedCornerShape(6.dp)
                    ) {
                        Text(
                            text = "P2P",
                            color = WEmerald,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp)
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WhisperConversationView(
    vpnState: QVeilUiState,
    wState: WhisperUiState,
    threadId: String,
    isGroup: Boolean,
    onBack: () -> Unit,
    onPickAttachment: () -> Unit,
    onRequestMicPermission: (onGranted: () -> Unit) -> Unit,
    onLaunchQrScanner: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val contact = remember(wState.contacts, threadId) {
        if (isGroup) null else wState.contacts.firstOrNull { it.idHex.equals(threadId, ignoreCase = true) }
    }
    val group = remember(wState.groups, threadId) {
        if (!isGroup) null else wState.groups.firstOrNull { it.groupId.equals(threadId, ignoreCase = true) }
    }
    val messages = wState.messagesByThread[threadId].orEmpty()
    val reversedMessages = remember(messages) { messages.asReversed() }
    val draft = wState.draftsByThread[threadId].orEmpty()
    val activeTtl = wState.ttlSecByThread[threadId] ?: 0L
    val listState = rememberLazyListState()

    var selectedMessageForActions by remember { mutableStateOf<WhisperMessage?>(null) }
    var showTtlMenu by remember { mutableStateOf(false) }
    var lastTypingSentMs by remember { mutableLongStateOf(0L) }

    // Voice note recording state
    var isRecording by remember { mutableStateOf(false) }
    var recordingElapsedSec by remember { mutableIntStateOf(0) }
    var recorderRef by remember { mutableStateOf<MediaRecorder?>(null) }
    var recordingFileRef by remember { mutableStateOf<File?>(null) }

    // Inline audio playback state
    var playingFileId by remember { mutableStateOf<String?>(null) }
    var mediaPlayerRef by remember { mutableStateOf<MediaPlayer?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            try { recorderRef?.stop() } catch (_: Exception) {}
            try { recorderRef?.release() } catch (_: Exception) {}
            recordingFileRef?.delete()
            try { mediaPlayerRef?.release() } catch (_: Exception) {}
        }
    }

    LaunchedEffect(isRecording) {
        recordingElapsedSec = 0
        while (isRecording) {
            delay(1000)
            recordingElapsedSec++
            if (recordingElapsedSec >= 180) {
                isRecording = false
            }
        }
    }

    fun stopAndCleanupRecording(send: Boolean) {
        val rec = recorderRef
        val file = recordingFileRef
        recorderRef = null
        recordingFileRef = null
        isRecording = false
        try { rec?.stop() } catch (_: Exception) {}
        try { rec?.release() } catch (_: Exception) {}
        if (send && file != null && file.exists() && file.length() > 256) {
            scope.launch(Dispatchers.IO) {
                val bytes = try { file.readBytes() } catch (_: Exception) { null }
                file.delete()
                if (bytes != null && bytes.isNotEmpty()) {
                    val name = "voice-note-${System.currentTimeMillis() / 1000L}.m4a"
                    WhisperStateStore.uploadAttachmentToActiveThread(
                        fileName = name,
                        mimeType = "audio/mp4",
                        bytes = bytes,
                        caption = "Voice note (${recordingElapsedSec}s)"
                    )
                }
            }
        } else {
            file?.delete()
        }
    }

    fun startVoiceRecording() {
        try {
            val outFile = File.createTempFile("qveil_voice_", ".m4a", context.cacheDir)
            val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(context)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            mr.setAudioSource(MediaRecorder.AudioSource.MIC)
            mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            mr.setAudioSamplingRate(44100)
            mr.setAudioEncodingBitRate(64000)
            mr.setOutputFile(outFile.absolutePath)
            mr.prepare()
            mr.start()
            recorderRef = mr
            recordingFileRef = outFile
            isRecording = true
        } catch (e: Exception) {
            WhisperStateStore.showError("Microphone error: ${e.message ?: "unavailable"}")
        }
    }

    fun toggleAudioPlayback(att: WhisperAttachment) {
        if (playingFileId == att.fileId) {
            try { mediaPlayerRef?.stop() } catch (_: Exception) {}
            try { mediaPlayerRef?.release() } catch (_: Exception) {}
            mediaPlayerRef = null
            playingFileId = null
            return
        }
        try { mediaPlayerRef?.release() } catch (_: Exception) {}
        mediaPlayerRef = null
        playingFileId = att.fileId
        scope.launch(Dispatchers.IO) {
            val bytes = WhisperApiClient.fetchMediaBytes(att.fileId, maxBytes = 12 * 1024 * 1024)
            if (bytes == null) {
                withContext(Dispatchers.Main) {
                    playingFileId = null
                    WhisperStateStore.showError("Could not load voice note")
                }
                return@launch
            }
            val tmp = File(context.cacheDir, "qveil_play_${att.fileId}.audio")
            FileOutputStream(tmp).use { it.write(bytes) }
            withContext(Dispatchers.Main) {
                try {
                    val mp = MediaPlayer().apply {
                        setDataSource(tmp.absolutePath)
                        setOnCompletionListener {
                            playingFileId = null
                            try { release() } catch (_: Exception) {}
                            tmp.delete()
                        }
                        prepare()
                        start()
                    }
                    mediaPlayerRef = mp
                } catch (_: Exception) {
                    playingFileId = null
                    tmp.delete()
                    WhisperStateStore.showError("Unsupported audio format")
                }
            }
        }
    }

    val title = group?.name ?: contact?.displayName ?: "peer-${threadId.take(8)}"
    val typing = (wState.typingUntilMsByThread[threadId] ?: 0L) > System.currentTimeMillis()
    val p2pSt = wState.p2pStatus[threadId] ?: contact?.p2pStatus ?: "relay"
    val subtitle = when {
        typing -> "typing..."
        isGroup -> "PQ Group • ${group?.members?.size ?: 0} members"
        p2pSt == "p2p_direct" || p2pSt == "p2p_onion" -> "Direct PQ P2P • ${if (contact?.verified == true) "Verified" else "Unverified"}"
        vpnState.connected || vpnState.whisperViaVpn -> "Via Q-Veil VPN • ${if (contact?.verified == true) "Verified PQ" else "PQ E2EE"}"
        else -> if (contact?.verified == true) "Verified PQ E2EE" else "PQ E2EE (Tap shield to verify)"
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(WBg)
            .imePadding()
    ) {
        // Conversation Top Bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(WSurface)
                .padding(horizontal = 6.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack, modifier = Modifier.size(40.dp)) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to chats", tint = Color.White)
            }
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(38.dp)
                    .clip(CircleShape)
                    .background(Brush.linearGradient(avatarGradientFor(threadId)))
            ) {
                if (isGroup) {
                    Icon(Icons.Default.Group, contentDescription = null, tint = Color.White, modifier = Modifier.size(19.dp))
                } else {
                    Text(initialsFor(title), color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                }
            }
            Spacer(Modifier.width(10.dp))
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clickable(enabled = !isGroup) {
                        WhisperStateStore.openSheet(WhisperActiveSheet.SAFETY_NUMBER)
                    }
            ) {
                Text(title, color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    text = subtitle,
                    color = if (typing) WEmerald else if (contact?.verified == true) WEmerald else WMuted,
                    fontSize = 11.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (!isGroup) {
                IconButton(
                    onClick = { WhisperStateStore.openEncryptedCall(threadId) },
                    modifier = Modifier.size(38.dp)
                ) {
                    Icon(Icons.Default.Call, contentDescription = "Encrypted call", tint = WCyan, modifier = Modifier.size(20.dp))
                }
                IconButton(
                    onClick = { WhisperStateStore.openSheet(WhisperActiveSheet.SAFETY_NUMBER) },
                    modifier = Modifier.size(38.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.VerifiedUser,
                        contentDescription = "Verify safety number",
                        tint = if (contact?.verified == true) WEmerald else WAmber,
                        modifier = Modifier.size(20.dp)
                    )
                }
                Box {
                    IconButton(onClick = { showTtlMenu = true }, modifier = Modifier.size(38.dp)) {
                        Icon(
                            imageVector = Icons.Default.Timer,
                            contentDescription = "Disappearing timer",
                            tint = if (activeTtl > 0L) WCyan else WMuted,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    DropdownMenu(
                        expanded = showTtlMenu,
                        onDismissRequest = { showTtlMenu = false },
                        containerColor = WSurfaceAlt
                    ) {
                        TtlOptions.forEach { (sec, label) ->
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        text = if (activeTtl == sec) "✓ $label" else label,
                                        color = if (activeTtl == sec) WCyan else Color.White
                                    )
                                },
                                onClick = {
                                    showTtlMenu = false
                                    WhisperStateStore.setDisappearingTtl(threadId, sec)
                                }
                            )
                        }
                    }
                }
            }
        }

        // Messages list (`reverseLayout = true` keeps latest messages anchored above keyboard)
        LazyColumn(
            state = listState,
            reverseLayout = true,
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 10.dp),
            contentPadding = PaddingValues(vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            if (reversedMessages.isEmpty()) {
                item(key = "empty-chat") {
                    Box(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 48.dp, horizontal = 20.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Surface(
                            color = WSurface,
                            border = BorderStroke(1.dp, WBorder),
                            shape = RoundedCornerShape(16.dp)
                        ) {
                            Column(
                                modifier = Modifier.padding(18.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(Icons.Default.Lock, null, tint = WCyan, modifier = Modifier.size(24.dp))
                                Text("End-to-End Post-Quantum Encrypted", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                                Text(
                                    text = "Messages in this thread are sealed with X25519 + ML-KEM-1024 + HQC-256 Triple-Family SPQR ratcheting. Even the relay cannot read them.",
                                    color = WMuted,
                                    fontSize = 12.sp,
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                    }
                }
            } else {
                items(reversedMessages, key = { it.id }) { msg ->
                    val replyTarget = remember(msg.replyToId, messages) {
                        if (msg.replyToId.isBlank()) null else messages.firstOrNull { it.id == msg.replyToId }
                    }
                    val senderName = remember(msg.senderIdHex, wState.contacts, isGroup) {
                        if (!isGroup || msg.isOutgoing) ""
                        else wState.contacts.firstOrNull { it.idHex.equals(msg.senderIdHex, ignoreCase = true) }?.displayName
                            ?: "peer-${msg.senderIdHex.take(6)}"
                    }
                    WhisperMessageBubble(
                        message = msg,
                        senderName = senderName,
                        replyTarget = replyTarget,
                        isPlayingAudio = playingFileId != null && playingFileId == msg.attachment?.fileId,
                        onLongPress = { selectedMessageForActions = msg },
                        onToggleReaction = { emoji -> WhisperStateStore.toggleReaction(msg.id, emoji) },
                        onPlayAudio = { att -> toggleAudioPlayback(att) },
                        onDownloadAttachment = { att ->
                            WhisperDownloadManager.downloadLoopbackUrl(
                                context = context,
                                rawUrl = WhisperApiClient.mediaLoopbackUrl(att.fileId),
                                suggestedFilename = att.name,
                                contentDisposition = null,
                                mimeType = att.mimeType
                            )
                        }
                    )
                }
            }
        }

        if (wState.uploading) {
            LinearProgressIndicator(color = WCyan, trackColor = WSurface, modifier = Modifier.fillMaxWidth().height(2.dp))
        }

        // Reply or Edit bar above composer
        val replyMsg = wState.replyingTo
        val editMsg = wState.editingMessage
        if (replyMsg != null || editMsg != null) {
            Surface(
                color = WSurfaceAlt,
                border = BorderStroke(1.dp, WBorder),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (editMsg != null) "Editing message" else "Replying to ${if (replyMsg?.isOutgoing == true) "yourself" else title}",
                            color = WCyan,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = (editMsg?.body ?: replyMsg?.body).orEmpty(),
                            color = WMuted,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = {
                            WhisperStateStore.setReplyingTo(null)
                            WhisperStateStore.setEditingMessage(null)
                        },
                        modifier = Modifier.size(28.dp)
                    ) {
                        Icon(Icons.Default.Close, contentDescription = "Cancel", tint = WMuted, modifier = Modifier.size(17.dp))
                    }
                }
            }
        }

        // Mobile Composer Bar
        Surface(
            color = WSurface,
            border = BorderStroke(0.5.dp, WBorder),
            modifier = Modifier.fillMaxWidth()
        ) {
            if (isRecording) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Box(modifier = Modifier.size(10.dp).clip(CircleShape).background(WRed))
                        Text(
                            text = "Recording ${recordingElapsedSec / 60}:${"%02d".format(recordingElapsedSec % 60)}",
                            color = Color.White,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { stopAndCleanupRecording(send = false) },
                            border = BorderStroke(1.dp, WRed.copy(alpha = 0.6f)),
                            shape = RoundedCornerShape(999.dp)
                        ) {
                            Text("Cancel", color = WRed, fontSize = 12.sp)
                        }
                        Button(
                            onClick = { stopAndCleanupRecording(send = true) },
                            colors = ButtonDefaults.buttonColors(containerColor = WEmerald),
                            shape = RoundedCornerShape(999.dp)
                        ) {
                            Icon(Icons.Default.Stop, null, tint = WBg, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Send", color = WBg, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                    }
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 8.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    IconButton(
                        onClick = onPickAttachment,
                        enabled = !wState.uploading,
                        modifier = Modifier.size(42.dp)
                    ) {
                        Icon(Icons.Default.AttachFile, contentDescription = "Attach file", tint = WCyan)
                    }
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { next ->
                            WhisperStateStore.updateDraft(threadId, next)
                            val now = System.currentTimeMillis()
                            if (next.isNotBlank() && now - lastTypingSentMs > 3000L) {
                                lastTypingSentMs = now
                                WhisperStateStore.sendTypingIndicator()
                            }
                        },
                        placeholder = {
                            Text(
                                text = if (activeTtl > 0L) "Disappearing (${WhisperInviteCodec.formatTtlLabel(activeTtl)})..." else "Encrypted message...",
                                fontSize = 14.sp
                            )
                        },
                        maxLines = 5,
                        shape = RoundedCornerShape(22.dp),
                        modifier = Modifier.weight(1f)
                    )
                    if (draft.isNotBlank()) {
                        Surface(
                            color = WCyan,
                            shape = CircleShape,
                            modifier = Modifier
                                .size(44.dp)
                                .clickable(enabled = !wState.sending) { WhisperStateStore.sendCurrentMessage() }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                if (wState.sending) {
                                    CircularProgressIndicator(color = WBg, strokeWidth = 2.dp, modifier = Modifier.size(18.dp))
                                } else {
                                    Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send", tint = WBg, modifier = Modifier.size(20.dp))
                                }
                            }
                        }
                    } else {
                        Surface(
                            color = WSurfaceAlt,
                            shape = CircleShape,
                            border = BorderStroke(1.dp, WCyan.copy(alpha = 0.4f)),
                            modifier = Modifier
                                .size(44.dp)
                                .clickable {
                                    onRequestMicPermission { startVoiceRecording() }
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(Icons.Default.Mic, contentDescription = "Record voice note", tint = WCyan, modifier = Modifier.size(21.dp))
                            }
                        }
                    }
                }
            }
        }
    }

    // Message Action Bottom Sheet (Reactions, Reply, Copy, Edit, Delete, Save File)
    val actionMsg = selectedMessageForActions
    if (actionMsg != null) {
        ModalBottomSheet(
            onDismissRequest = { selectedMessageForActions = null },
            containerColor = WSurface,
            contentColor = Color.White
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 6.dp)
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceEvenly
                ) {
                    QuickEmojis.forEach { emoji ->
                        Surface(
                            color = WSurfaceAlt,
                            shape = CircleShape,
                            modifier = Modifier
                                .size(44.dp)
                                .clickable {
                                    selectedMessageForActions = null
                                    WhisperStateStore.toggleReaction(actionMsg.id, emoji)
                                }
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Text(emoji, fontSize = 20.sp)
                            }
                        }
                    }
                }
                HorizontalDivider(color = WBorder)
                ActionSheetRow(Icons.AutoMirrored.Filled.Reply, WCyan, "Reply", "Quote this message in your reply") {
                    selectedMessageForActions = null
                    WhisperStateStore.setReplyingTo(actionMsg)
                }
                if (actionMsg.body.isNotBlank() && !actionMsg.deleted) {
                    ActionSheetRow(Icons.Default.ContentCopy, Color.White, "Copy Text", "Copy message text to clipboard") {
                        selectedMessageForActions = null
                        copyTextToClipboard(context, "Message", actionMsg.body)
                    }
                }
                if (actionMsg.attachment != null) {
                    val att = actionMsg.attachment
                    ActionSheetRow(Icons.Default.Download, WEmerald, "Save Attachment to Downloads", att.name) {
                        selectedMessageForActions = null
                        WhisperDownloadManager.downloadLoopbackUrl(
                            context = context,
                            rawUrl = WhisperApiClient.mediaLoopbackUrl(att.fileId),
                            suggestedFilename = att.name,
                            contentDisposition = null,
                            mimeType = att.mimeType
                        )
                    }
                }
                if (actionMsg.isOutgoing && !actionMsg.deleted) {
                    ActionSheetRow(Icons.Default.Edit, WAmber, "Edit Message", "Update message text over E2EE channel") {
                        selectedMessageForActions = null
                        WhisperStateStore.setEditingMessage(actionMsg)
                    }
                }
                if (!actionMsg.deleted) {
                    ActionSheetRow(Icons.Default.Delete, WRed, "Delete Message", "Remove message from thread") {
                        selectedMessageForActions = null
                        WhisperStateStore.deleteMessage(actionMsg.id)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class, ExperimentalLayoutApi::class)
@Composable
private fun WhisperMessageBubble(
    message: WhisperMessage,
    senderName: String,
    replyTarget: WhisperMessage?,
    isPlayingAudio: Boolean,
    onLongPress: () -> Unit,
    onToggleReaction: (String) -> Unit,
    onPlayAudio: (WhisperAttachment) -> Unit,
    onDownloadAttachment: (WhisperAttachment) -> Unit
) {
    val outgoing = message.isOutgoing
    val bubbleShape = RoundedCornerShape(
        topStart = 16.dp,
        topEnd = 16.dp,
        bottomStart = if (outgoing) 16.dp else 4.dp,
        bottomEnd = if (outgoing) 4.dp else 16.dp
    )

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = if (outgoing) Alignment.End else Alignment.Start
    ) {
        Surface(
            color = if (outgoing) WOutBubble else WInBubble,
            border = BorderStroke(1.dp, if (outgoing) WOutBorder.copy(alpha = 0.45f) else WBorder),
            shape = bubbleShape,
            modifier = Modifier
                .widthIn(max = 310.dp)
                .combinedClickable(
                    onClick = { },
                    onLongClick = onLongPress
                )
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                if (senderName.isNotBlank()) {
                    Text(senderName, color = WCyan, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }

                if (replyTarget != null) {
                    Surface(
                        color = WBg.copy(alpha = 0.45f),
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.35f))
                    ) {
                        Text(
                            text = replyTarget.body.ifBlank { replyTarget.attachmentName.ifBlank { "Attachment" } },
                            color = WMuted,
                            fontSize = 11.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }

                if (message.deleted) {
                    Text(
                        text = "This message was deleted",
                        color = WMuted,
                        fontSize = 13.sp,
                        fontStyle = FontStyle.Italic
                    )
                } else {
                    val att = message.attachment
                    if (att != null) {
                        when {
                            att.isImage -> WhisperInlineImagePreview(att, onDownloadAttachment)
                            att.isAudio -> WhisperInlineVoiceNotePlayer(att, isPlayingAudio, onPlayAudio, onDownloadAttachment)
                            else -> WhisperFileAttachmentCard(att, onDownloadAttachment)
                        }
                    }
                    if (message.body.isNotBlank() && (att == null || message.body != att.name)) {
                        Text(
                            text = message.body,
                            color = Color.White,
                            fontSize = 14.sp,
                            lineHeight = 19.sp
                        )
                    }
                }

                // Footer: timestamp, edited, disappearing badge, delivery state
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    modifier = Modifier.align(Alignment.End)
                ) {
                    if (message.expiresAtUnix > 0L) {
                        Icon(Icons.Default.Timer, contentDescription = "Disappearing", tint = WCyan, modifier = Modifier.size(11.dp))
                    }
                    if (message.editedAt > 0L && !message.deleted) {
                        Text("edited", color = WMuted, fontSize = 10.sp, fontStyle = FontStyle.Italic)
                    }
                    Text(
                        text = WhisperInviteCodec.formatClockTime(message.timestampUnix),
                        color = WMuted,
                        fontSize = 10.sp
                    )
                    if (outgoing) {
                        when (message.deliveryState.lowercase(Locale.US)) {
                            "read" -> Icon(Icons.Default.DoneAll, "Read", tint = WCyan, modifier = Modifier.size(14.dp))
                            "delivered" -> Icon(Icons.Default.DoneAll, "Delivered", tint = WMuted, modifier = Modifier.size(14.dp))
                            "queued_offline" -> Icon(Icons.Default.Schedule, "Queued offline", tint = WAmber, modifier = Modifier.size(13.dp))
                            else -> Icon(Icons.Default.Done, "Sent", tint = WMuted, modifier = Modifier.size(13.dp))
                        }
                    }
                }
            }
        }

        // Reaction chips
        if (message.reactions.isNotEmpty()) {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.padding(top = 3.dp, start = 4.dp, end = 4.dp)
            ) {
                message.reactions.forEach { (emoji, senders) ->
                    Surface(
                        color = WSurfaceAlt,
                        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.35f)),
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier.clickable { onToggleReaction(emoji) }
                    ) {
                        Text(
                            text = "$emoji ${senders.size}",
                            color = Color.White,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun WhisperInlineImagePreview(
    att: WhisperAttachment,
    onDownload: (WhisperAttachment) -> Unit
) {
    var bmp by remember(att.fileId) { mutableStateOf(WhisperImageCache.get(att.fileId)) }
    LaunchedEffect(att.fileId) {
        if (bmp == null) {
            val loaded = withContext(Dispatchers.IO) {
                val bytes = WhisperApiClient.fetchMediaBytes(att.fileId, maxBytes = 10 * 1024 * 1024) ?: return@withContext null
                val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
                var sample = 1
                while (bounds.outWidth / sample > 720 || bounds.outHeight / sample > 720) {
                    sample *= 2
                }
                val opts = BitmapFactory.Options().apply { inSampleSize = sample }
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
            }
            if (loaded != null) {
                WhisperImageCache.put(att.fileId, loaded)
                bmp = loaded
            }
        }
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        val loadedBmp = bmp
        if (loadedBmp != null) {
            Image(
                bitmap = loadedBmp.asImageBitmap(),
                contentDescription = att.name,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 120.dp, max = 230.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable { onDownload(att) }
            )
        } else {
            Surface(
                color = WSurface,
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().height(120.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = WCyan, strokeWidth = 2.dp, modifier = Modifier.size(22.dp))
                }
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(att.name, color = WMuted, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            Text(
                text = "Save ↓",
                color = WCyan,
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.clickable { onDownload(att) }.padding(start = 6.dp)
            )
        }
    }
}

@Composable
private fun WhisperInlineVoiceNotePlayer(
    att: WhisperAttachment,
    isPlaying: Boolean,
    onPlayAudio: (WhisperAttachment) -> Unit,
    onDownload: (WhisperAttachment) -> Unit
) {
    Surface(
        color = WBg.copy(alpha = 0.45f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.35f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Surface(
                color = WCyan,
                shape = CircleShape,
                modifier = Modifier.size(34.dp).clickable { onPlayAudio(att) }
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = if (isPlaying) Icons.Default.Pause else Icons.Default.PlayArrow,
                        contentDescription = if (isPlaying) "Pause" else "Play",
                        tint = WBg,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (isPlaying) "Playing voice note..." else "Encrypted Voice Note",
                    color = Color.White,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Text(
                    text = "${WhisperInviteCodec.formatFileSize(att.size)} • PQ Merkle Verified",
                    color = WMuted,
                    fontSize = 10.sp
                )
            }
            IconButton(onClick = { onDownload(att) }, modifier = Modifier.size(30.dp)) {
                Icon(Icons.Default.Download, contentDescription = "Save audio", tint = WCyan, modifier = Modifier.size(17.dp))
            }
        }
    }
}

@Composable
private fun WhisperFileAttachmentCard(
    att: WhisperAttachment,
    onDownload: (WhisperAttachment) -> Unit
) {
    Surface(
        color = WBg.copy(alpha = 0.45f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, WBorder),
        modifier = Modifier.clickable { onDownload(att) }
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            Icon(Icons.AutoMirrored.Filled.InsertDriveFile, contentDescription = null, tint = WCyan, modifier = Modifier.size(26.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(att.name, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${WhisperInviteCodec.formatFileSize(att.size)} • Tap to save", color = WMuted, fontSize = 11.sp)
            }
            Icon(Icons.Default.Download, contentDescription = "Download", tint = WEmerald, modifier = Modifier.size(19.dp))
        }
    }
}

// ============================================================================
// NATIVE COMPOSE MODALS: IDENTITY QR, ADD CONTACT, GROUP, SAFETY NUMBER, DEVICES, FILE DROP
// ============================================================================

@Composable
private fun MyIdentityDialog(
    profile: WhisperProfile,
    vpnProtected: Boolean,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val inviteUri = remember(profile) { WhisperInviteCodec.buildInviteUri(profile) }
    val inviteCardJson = remember(profile) { WhisperInviteCodec.buildInviteCardJson(profile) }
    val qrBitmap = remember(inviteUri) {
        if (inviteUri.isNotBlank()) QrBitmapGenerator.renderQrBitmap(inviteUri, sizePx = 512, ecc = ErrorCorrectionLevel.M)
        else null
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Default.QrCode2, null, tint = WCyan)
                Text("My Post-Quantum Identity", fontSize = 17.sp, fontWeight = FontWeight.Bold)
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (qrBitmap != null) {
                    Surface(
                        color = Color.White,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.padding(4.dp)
                    ) {
                        Image(
                            bitmap = qrBitmap.asImageBitmap(),
                            contentDescription = "Whisper Contact QR",
                            modifier = Modifier.size(210.dp).padding(10.dp)
                        )
                    }
                }
                Text(profile.displayName.ifBlank { "Q-Veil User" }, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                Text(
                    text = "ID: ${profile.idHex.take(16)}…${profile.idHex.takeLast(8)}",
                    color = WMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
                Surface(
                    color = (if (vpnProtected) WEmerald else WAmber).copy(alpha = 0.14f),
                    shape = RoundedCornerShape(999.dp)
                ) {
                    Text(
                        text = if (vpnProtected) "Routed via Q-Veil 2-Hop VPN" else "Direct Mode (Connect Shield for IP Privacy)",
                        color = if (vpnProtected) WEmerald else WAmber,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
                Button(
                    onClick = { sharePlainText(context, "Q-Veil Whisper PQ Invite Card", inviteCardJson) },
                    enabled = inviteCardJson.isNotBlank(),
                    colors = ButtonDefaults.buttonColors(containerColor = WCyan),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Share, null, tint = WBg, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Share Signed PQ Invite Card", color = WBg, fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = { copyTextToClipboard(context, "PQ Invite Card", inviteCardJson) },
                    enabled = inviteCardJson.isNotBlank(),
                    border = BorderStroke(1.dp, WCyan.copy(alpha = 0.5f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.ContentCopy, null, tint = WCyan, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Copy PQ Invite Card JSON", color = WCyan)
                }
                HorizontalDivider(color = WBorder)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Show Notification Previews", color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Off keeps lock-screen notifications private", color = WMuted, fontSize = 11.sp)
                    }
                    Switch(
                        checked = profile.showMessagePreviews,
                        onCheckedChange = { WhisperStateStore.setShowMessagePreviews(it) }
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done", color = WCyan) }
        }
    )
}

@Composable
private fun AddContactDialog(
    initialName: String,
    initialPayload: String,
    onScanQr: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var displayName by remember(initialName) { mutableStateOf(initialName) }
    var rawPayload by remember(initialPayload) { mutableStateOf(initialPayload) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = { Text("Add Whisper Contact", fontSize = 17.sp, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Paste your contact's signed PQ Invite Card JSON (ML-KEM-1024 + HQC-256 + SLH-DSA) or scan their QR code.",
                    color = WMuted,
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("Display Name (optional if in card)") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = rawPayload,
                    onValueChange = { rawPayload = it; errorMsg = null },
                    label = { Text("PQ Invite Card JSON or Base64") },
                    minLines = 3,
                    maxLines = 5,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            val clip = readClipboardText(context)
                            if (clip.isNotBlank()) {
                                rawPayload = clip
                                errorMsg = null
                            } else {
                                errorMsg = "Clipboard is empty"
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("Paste", color = Color.White, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onScanQr,
                        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.55f)),
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Icon(Icons.Default.QrCodeScanner, null, tint = WCyan, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Scan QR", color = WCyan, fontSize = 12.sp)
                    }
                }
                if (!errorMsg.isNullOrBlank()) {
                    Text(errorMsg.orEmpty(), color = WRed, fontSize = 12.sp)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = WMuted) }
        },
        confirmButton = {
            Button(
                enabled = !busy && rawPayload.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = WEmerald),
                onClick = {
                    busy = true
                    errorMsg = null
                    WhisperStateStore.addContactFromInput(rawPayload, displayName) { ok, msg ->
                        busy = false
                        if (!ok) errorMsg = msg
                    }
                }
            ) {
                Text(if (busy) "Verifying..." else "Add Contact", color = WBg, fontWeight = FontWeight.Bold)
            }
        }
    )
}

@Composable
private fun NewGroupDialog(
    contacts: List<WhisperContact>,
    onDismiss: () -> Unit
) {
    var groupName by remember { mutableStateOf("") }
    var selectedIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var errorMsg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = { Text("New Post-Quantum Group", fontSize = 17.sp, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = groupName,
                    onValueChange = { groupName = it; errorMsg = null },
                    label = { Text("Group Name") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                if (contacts.isEmpty()) {
                    Text("Add at least one contact first to invite members to a PQ group.", color = WMuted, fontSize = 12.sp)
                } else {
                    Text("SELECT MEMBERS", color = WMuted, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    contacts.forEach { c ->
                        val checked = selectedIds.contains(c.idHex)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    selectedIds = if (checked) selectedIds - c.idHex else selectedIds + c.idHex
                                }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = {
                                    selectedIds = if (it) selectedIds + c.idHex else selectedIds - c.idHex
                                }
                            )
                            Text(c.displayName, color = Color.White, fontSize = 14.sp)
                        }
                    }
                }
                if (!errorMsg.isNullOrBlank()) {
                    Text(errorMsg.orEmpty(), color = WRed, fontSize = 12.sp)
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = WMuted) }
        },
        confirmButton = {
            Button(
                enabled = !busy && groupName.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = WCyan),
                onClick = {
                    busy = true
                    WhisperStateStore.createGroup(groupName, selectedIds.toList()) { ok, msg ->
                        busy = false
                        if (!ok) errorMsg = msg
                    }
                }
            ) {
                Text(if (busy) "Creating..." else "Create Group", color = WBg, fontWeight = FontWeight.Bold)
            }
        }
    )
}

@Composable
private fun SafetyNumberDialog(
    contact: WhisperContact,
    verifyNotice: String?,
    verifyError: String?,
    onScanSafetyQr: () -> Unit,
    onDismiss: () -> Unit
) {
    val groups = remember(contact.safetyNumber) { WhisperInviteCodec.formatSafetyNumberGroups(contact.safetyNumber) }
    val digitsOnly = remember(contact.safetyNumber) { WhisperInviteCodec.normalizeSafetyNumberDigits(contact.safetyNumber) }
    val qrBitmap = remember(digitsOnly) {
        if (digitsOnly.length == 60) QrBitmapGenerator.renderQrBitmap(digitsOnly, sizePx = 440, ecc = ErrorCorrectionLevel.M)
        else null
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Default.VerifiedUser, null, tint = if (contact.verified) WEmerald else WAmber)
                Text("Safety Number • ${contact.displayName}", fontSize = 16.sp, fontWeight = FontWeight.Bold)
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (!verifyNotice.isNullOrBlank()) {
                    Surface(color = WEmerald.copy(alpha = 0.16f), shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Text(verifyNotice, color = WEmerald, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(10.dp))
                    }
                }
                if (!verifyError.isNullOrBlank()) {
                    Surface(color = WRed.copy(alpha = 0.16f), shape = RoundedCornerShape(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Text(verifyError, color = WRed, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(10.dp))
                    }
                }
                if (qrBitmap != null) {
                    Surface(color = Color.White, shape = RoundedCornerShape(12.dp)) {
                        Image(
                            bitmap = qrBitmap.asImageBitmap(),
                            contentDescription = "60-digit Safety Number QR",
                            modifier = Modifier.size(185.dp).padding(8.dp)
                        )
                    }
                }
                // 4x3 grid of 5-digit blocks (60 digits)
                Surface(
                    color = WBg,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, WBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        groups.chunked(4).forEach { rowGroups ->
                            Text(
                                text = rowGroups.joinToString("   "),
                                color = Color.White,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 14.sp
                            )
                        }
                    }
                }
                Button(
                    onClick = onScanSafetyQr,
                    colors = ButtonDefaults.buttonColors(containerColor = WCyan),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.QrCodeScanner, null, tint = WBg, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Scan Contact's QR to Auto-Verify", color = WBg, fontWeight = FontWeight.Bold)
                }
                OutlinedButton(
                    onClick = { WhisperStateStore.setContactVerified(contact.idHex, !contact.verified) },
                    border = BorderStroke(1.dp, if (contact.verified) WBorder else WEmerald.copy(alpha = 0.65f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = if (contact.verified) "Clear Verified Status" else "Mark Safety Number Verified",
                        color = if (contact.verified) WMuted else WEmerald,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close", color = WCyan) }
        }
    )
}

@Composable
private fun LinkedDevicesDialog(
    devicesState: WhisperDevicesState,
    initialLinkBundle: String,
    onScanLinkQr: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var selectedTab by remember(initialLinkBundle) { mutableIntStateOf(if (initialLinkBundle.isNotBlank()) 2 else 0) }
    var linkPin by remember { mutableStateOf("") }
    var linkResult by remember { mutableStateOf<WhisperLinkBundleResult?>(null) }
    var redeemBundle by remember(initialLinkBundle) { mutableStateOf(initialLinkBundle) }
    var redeemPin by remember { mutableStateOf("") }
    var redeemName by remember { mutableStateOf(Build.MODEL ?: "Android Phone") }
    var statusErr by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = { Text("Multi-Device PQ Sync", fontSize = 17.sp, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                TabRow(
                    selectedTabIndex = selectedTab,
                    containerColor = WSurfaceAlt,
                    contentColor = WCyan
                ) {
                    Tab(selected = selectedTab == 0, onClick = { selectedTab = 0 }, text = { Text("Devices", fontSize = 12.sp) })
                    Tab(selected = selectedTab == 1, onClick = { selectedTab = 1 }, text = { Text("Link New", fontSize = 12.sp) })
                    Tab(selected = selectedTab == 2, onClick = { selectedTab = 2 }, text = { Text("Import", fontSize = 12.sp) })
                }

                when (selectedTab) {
                    0 -> {
                        if (devicesState.accountId.isNotBlank()) {
                            Text(
                                text = "Account ${devicesState.accountId.take(12)}… • Epoch ${devicesState.syncEpoch}",
                                color = WMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        if (devicesState.devices.isEmpty()) {
                            Text("No linked devices reported yet.", color = WMuted, fontSize = 12.sp)
                        } else {
                            devicesState.devices.forEach { d ->
                                val isSelf = d.deviceId == devicesState.deviceId
                                Surface(
                                    color = WSurfaceAlt,
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, WBorder),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Row(
                                        modifier = Modifier.padding(10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(
                                                text = d.name + if (isSelf) " (This phone)" else "",
                                                color = if (d.revoked) WMuted else Color.White,
                                                fontSize = 13.sp,
                                                fontWeight = FontWeight.SemiBold
                                            )
                                            Text(
                                                text = "${d.platform.uppercase(Locale.US)} • ${if (d.revoked) "Revoked" else "Active"}",
                                                color = if (d.revoked) WRed else WEmerald,
                                                fontSize = 11.sp
                                            )
                                        }
                                        if (!isSelf && !d.revoked) {
                                            TextButton(onClick = { WhisperStateStore.revokeDevice(d.deviceId) }) {
                                                Text("Revoke", color = WRed, fontSize = 12.sp)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    1 -> {
                        Text("Create a 6+ digit pairing PIN to link another phone or desktop to this Whisper account.", color = WMuted, fontSize = 12.sp)
                        OutlinedTextField(
                            value = linkPin,
                            onValueChange = { linkPin = it; statusErr = null },
                            label = { Text("Pairing PIN (6+ chars)") },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            enabled = !busy && linkPin.trim().length >= 6,
                            colors = ButtonDefaults.buttonColors(containerColor = WCyan),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                busy = true
                                statusErr = null
                                WhisperStateStore.createDeviceLinkBundle(linkPin.trim()) { res ->
                                    busy = false
                                    if (res.ok && res.value != null) {
                                        linkResult = res.value
                                    } else {
                                        statusErr = res.error ?: "Could not generate link bundle"
                                    }
                                }
                            }
                        ) {
                            Text(if (busy) "Generating..." else "Generate PQ Link QR & Bundle", color = WBg, fontWeight = FontWeight.Bold)
                        }
                        val lr = linkResult
                        if (lr != null) {
                            val bmp = remember(lr.qrLinkBundle) {
                                QrBitmapGenerator.renderQrBitmap(lr.qrLinkBundle, sizePx = 460, ecc = ErrorCorrectionLevel.L)
                            }
                            if (bmp != null) {
                                Surface(color = Color.White, shape = RoundedCornerShape(12.dp), modifier = Modifier.align(Alignment.CenterHorizontally)) {
                                    Image(bmp.asImageBitmap(), "Device Link QR", modifier = Modifier.size(190.dp).padding(8.dp))
                                }
                            }
                            OutlinedButton(
                                onClick = { copyTextToClipboard(context, "Q-Veil Link Bundle", lr.linkBundle) },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Copy QVEIL-LINK-V1 Bundle", color = WCyan)
                            }
                        }
                    }
                    2 -> {
                        Text("Scan a QVEIL-LINK-V1 QR from your desktop or paste the link bundle to sync your account onto this phone.", color = WMuted, fontSize = 12.sp)
                        OutlinedButton(
                            onClick = onScanLinkQr,
                            border = BorderStroke(1.dp, WCyan.copy(alpha = 0.55f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.QrCodeScanner, null, tint = WCyan, modifier = Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Scan Device Link QR", color = WCyan)
                        }
                        OutlinedTextField(
                            value = redeemBundle,
                            onValueChange = { redeemBundle = it; statusErr = null },
                            label = { Text("QVEIL-LINK-V1:... Bundle") },
                            minLines = 2,
                            maxLines = 4,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = redeemPin,
                            onValueChange = { redeemPin = it; statusErr = null },
                            label = { Text("Pairing PIN") },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        OutlinedTextField(
                            value = redeemName,
                            onValueChange = { redeemName = it },
                            label = { Text("This Phone's Name") },
                            singleLine = true,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        )
                        Button(
                            enabled = !busy && redeemBundle.isNotBlank() && redeemPin.trim().length >= 6,
                            colors = ButtonDefaults.buttonColors(containerColor = WEmerald),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                busy = true
                                statusErr = null
                                WhisperStateStore.redeemDeviceLinkBundle(
                                    redeemBundle.trim(),
                                    redeemPin.trim(),
                                    redeemName.trim()
                                ) { ok, msg ->
                                    busy = false
                                    if (ok) selectedTab = 0 else statusErr = msg
                                }
                            }
                        ) {
                            Text(if (busy) "Linking..." else "Import & Link This Phone", color = WBg, fontWeight = FontWeight.Bold)
                        }
                    }
                }
                if (!statusErr.isNullOrBlank()) {
                    Text(statusErr.orEmpty(), color = WRed, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close", color = WCyan) }
        }
    )
}

@Composable
private fun BackgroundFileDropDialog(
    jobs: List<WhisperDropJob>,
    initialUrl: String,
    onScanDropQr: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    var dropUrl by remember(initialUrl) { mutableStateOf(initialUrl) }
    var pin by remember { mutableStateOf("") }
    var errMsg by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = WSurface,
        titleContentColor = Color.White,
        title = { Text("Background File Drop", fontSize = 17.sp, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Paste or scan an offline #async=... drop link from workbench.tsotchke.net/drop. Whisper downloads, decrypts, and verifies SHA-256 in the background.",
                    color = WMuted,
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = dropUrl,
                    onValueChange = { dropUrl = it; errMsg = null },
                    label = { Text("https://workbench.tsotchke.net/drop#async=...") },
                    minLines = 2,
                    maxLines = 3,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = { dropUrl = readClipboardText(context) },
                        modifier = Modifier.weight(1f)
                    ) { Text("Paste", color = Color.White, fontSize = 12.sp) }
                    OutlinedButton(
                        onClick = onScanDropQr,
                        border = BorderStroke(1.dp, WCyan.copy(alpha = 0.55f)),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.QrCodeScanner, null, tint = WCyan, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Scan QR", color = WCyan, fontSize = 12.sp)
                    }
                }
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    label = { Text("6-Digit PIN (if required)") },
                    singleLine = true,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    enabled = !busy && dropUrl.isNotBlank(),
                    colors = ButtonDefaults.buttonColors(containerColor = WEmerald),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        busy = true
                        errMsg = null
                        WhisperStateStore.startDropReceive(dropUrl, pin) { ok, msg ->
                            busy = false
                            if (ok) {
                                dropUrl = ""
                                pin = ""
                            } else {
                                errMsg = msg
                            }
                        }
                    }
                ) {
                    Text(if (busy) "Starting..." else "Download in Background", color = WBg, fontWeight = FontWeight.Bold)
                }
                if (!errMsg.isNullOrBlank()) {
                    Text(errMsg.orEmpty(), color = WRed, fontSize = 12.sp)
                }
                if (jobs.isNotEmpty()) {
                    HorizontalDivider(color = WBorder)
                    Text("RECENT DOWNLOADS", color = WMuted, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    jobs.take(6).forEach { j ->
                        Surface(
                            color = WSurfaceAlt,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, WBorder),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = j.filename.ifBlank { j.dropId },
                                        color = Color.White,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        text = j.status.uppercase(Locale.US),
                                        color = when (j.status) {
                                            "completed" -> WEmerald
                                            "failed" -> WRed
                                            else -> WCyan
                                        },
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                if (j.status == "running" && j.totalChunks > 0) {
                                    LinearProgressIndicator(
                                        progress = { (j.doneChunks.toFloat() / j.totalChunks.toFloat()).coerceIn(0f, 1f) },
                                        color = WCyan,
                                        trackColor = WBg,
                                        modifier = Modifier.fillMaxWidth().height(4.dp)
                                    )
                                    Text(
                                        text = "${j.doneChunks}/${j.totalChunks} chunks • ${WhisperInviteCodec.formatFileSize(j.bytesDone)}",
                                        color = WMuted,
                                        fontSize = 11.sp
                                    )
                                } else if (j.status == "completed") {
                                    Text(
                                        text = "${WhisperInviteCodec.formatFileSize(j.totalBytes)} • SHA-256 Verified",
                                        color = WEmerald,
                                        fontSize = 11.sp
                                    )
                                } else if (j.error.isNotBlank()) {
                                    Text(j.error, color = WRed, fontSize = 11.sp)
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Close", color = WCyan) }
        }
    )
}

/**
 * Hardened loopback-only WebView sheet mounted strictly on-demand for PQ-SFrame WebRTC
 * encrypted voice/video calls, keeping normal messaging 100% native Jetpack Compose.
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun EncryptedCallOverlayDialog(
    peerLabel: String,
    onShowFileChooser: (ValueCallback<Array<Uri>>?, WebChromeClient.FileChooserParams?) -> Boolean,
    onRequestMediaPermission: (PermissionRequest, Array<String>) -> Unit,
    onCancelPermissionRequest: (PermissionRequest?) -> Unit,
    onRegisterWhisperWebView: (WebView?) -> Unit,
    onDismiss: () -> Unit
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Column(modifier = Modifier.fillMaxSize().background(WBg)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(WSurface)
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Default.Call, null, tint = WEmerald, modifier = Modifier.size(18.dp))
                    Column {
                        Text("PQ-SFrame Encrypted Call", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(peerLabel, color = WMuted, fontSize = 11.sp)
                    }
                }
                OutlinedButton(
                    onClick = onDismiss,
                    border = BorderStroke(1.dp, WRed.copy(alpha = 0.6f)),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text("Close Call", color = WRed, fontSize = 12.sp)
                }
            }
            AndroidView(
                modifier = Modifier.fillMaxSize(),
                factory = { ctx ->
                    WebView(ctx).apply {
                        val cm = CookieManager.getInstance()
                        cm.setAcceptCookie(true)
                        cm.setAcceptThirdPartyCookies(this, false)
                        setBackgroundColor(android.graphics.Color.parseColor("#070B12"))
                        settings.javaScriptEnabled = true
                        settings.domStorageEnabled = true
                        settings.allowFileAccess = false
                        settings.allowContentAccess = false
                        settings.mediaPlaybackRequiresUserGesture = false
                        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        settings.setSupportMultipleWindows(false)

                        webChromeClient = object : WebChromeClient() {
                            override fun onShowFileChooser(
                                webView: WebView?,
                                filePathCallback: ValueCallback<Array<Uri>>?,
                                fileChooserParams: FileChooserParams?
                            ): Boolean = onShowFileChooser(filePathCallback, fileChooserParams)

                            override fun onPermissionRequest(request: PermissionRequest?) {
                                if (request == null) return
                                if (!WhisperWebSecurity.isAllowedPermissionOriginUri(request.origin)) {
                                    request.deny()
                                    return
                                }
                                val allowed = (request.resources ?: emptyArray()).filter {
                                    it == PermissionRequest.RESOURCE_AUDIO_CAPTURE ||
                                        it == PermissionRequest.RESOURCE_VIDEO_CAPTURE
                                }.toTypedArray()
                                if (allowed.isEmpty()) request.deny()
                                else onRequestMediaPermission(request, allowed)
                            }

                            override fun onPermissionRequestCanceled(request: PermissionRequest?) {
                                onCancelPermissionRequest(request)
                            }
                        }

                        webViewClient = object : WebViewClient() {
                            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                                val uri = request?.url
                                val isMainFrame = request?.isForMainFrame ?: true
                                return WhisperWebSecurity.classifyNavigationUri(uri, isMainFrame) !=
                                    WhisperWebSecurity.NavigationAction.ALLOW_IN_WEBVIEW
                            }

                            override fun shouldInterceptRequest(view: WebView?, request: WebResourceRequest?): WebResourceResponse? {
                                if (!WhisperWebSecurity.isAllowedWhisperSubresourceUri(request?.url)) {
                                    return WebResourceResponse("text/plain", "utf-8", 403, "Forbidden", emptyMap(), ByteArrayInputStream(ByteArray(0)))
                                }
                                return null
                            }
                        }

                        val tok = QVeilStateBus.whisperToken
                        loadUrl(QVeilEngineClient.whisperBootstrapUrl(tok), mapOf("X-QVeil-Token" to tok))
                        onRegisterWhisperWebView(this)
                    }
                },
                onRelease = { view ->
                    onRegisterWhisperWebView(null)
                    view.stopLoading()
                    view.destroy()
                }
            )
        }
    }
}
