package net.tsotchke.qveil

import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

internal object WhisperSseNotificationParser {
    data class ParsedNotification(
        val dedupeKey: String,
        val title: String,
        val text: String,
        val isCall: Boolean,
        val peerIdHex: String = ""
    )

    private class MiniJsonParser(private val src: String) {
        private var idx = 0

        fun parseObject(): Map<String, Any?>? {
            skipWs()
            if (idx >= src.length || src[idx] != '{') return null
            idx++
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (idx < src.length && src[idx] == '}') {
                idx++
                return map
            }
            while (idx < src.length) {
                skipWs()
                val key = parseString() ?: return null
                skipWs()
                if (idx >= src.length || src[idx] != ':') return null
                idx++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (idx >= src.length) return null
                when (src[idx]) {
                    ',' -> idx++
                    '}' -> {
                        idx++
                        return map
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun parseValue(): Any? {
            skipWs()
            if (idx >= src.length) return null
            return when (src[idx]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> if (src.startsWith("true", idx)) { idx += 4; true } else null
                'f' -> if (src.startsWith("false", idx)) { idx += 5; false } else null
                'n' -> if (src.startsWith("null", idx)) { idx += 4; null } else null
                else -> parseNumber()
            }
        }

        private fun parseArray(): List<Any?>? {
            if (src[idx] != '[') return null
            idx++
            val list = ArrayList<Any?>()
            skipWs()
            if (idx < src.length && src[idx] == ']') {
                idx++
                return list
            }
            while (idx < src.length) {
                list.add(parseValue())
                skipWs()
                if (idx >= src.length) return null
                when (src[idx]) {
                    ',' -> idx++
                    ']' -> {
                        idx++
                        return list
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun parseString(): String? {
            if (idx >= src.length || src[idx] != '"') return null
            idx++
            val sb = StringBuilder()
            while (idx < src.length) {
                val c = src[idx++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (idx >= src.length) return null
                        when (val esc = src[idx++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (idx + 4 > src.length) return null
                                val code = src.substring(idx, idx + 4).toIntOrNull(16) ?: return null
                                sb.append(code.toChar())
                                idx += 4
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            return null
        }

        private fun parseNumber(): String? {
            val start = idx
            while (idx < src.length && src[idx] in "0123456789-+eE.") idx++
            return if (idx > start) src.substring(start, idx) else null
        }

        private fun skipWs() {
            while (idx < src.length && src[idx].isWhitespace()) idx++
        }
    }

    @Suppress("UNCHECKED_CAST")
    fun parse(eventName: String?, dataJson: String): ParsedNotification? {
        if (dataJson.isBlank()) return null
        val obj = MiniJsonParser(dataJson).parseObject() ?: return null
        val kind = (eventName?.takeIf { it.isNotBlank() } ?: (obj["type"] as? String ?: "")).lowercase()
        return when (kind) {
            "message" -> {
                val msg = obj["message"] as? Map<String, Any?> ?: return null
                val direction = msg["direction"] as? String ?: ""
                if (!direction.equals("in", ignoreCase = true)) {
                    return null
                }
                val msgId = (msg["id"] as? String)?.takeIf { it.isNotBlank() }
                    ?: "${obj["peerIdHex"] ?: ""}:${obj["timestampUnix"] ?: "0"}"
                val threadPeer = (obj["groupId"] as? String)?.takeIf { it.isNotBlank() }
                    ?: (obj["peerIdHex"] as? String)?.takeIf { it.isNotBlank() }
                    ?: (msg["peerIdHex"] as? String).orEmpty()
                ParsedNotification(
                    dedupeKey = "msg:$msgId",
                    title = "Q-Veil Whisper",
                    text = "New encrypted Whisper message",
                    isCall = false,
                    peerIdHex = threadPeer.trim().lowercase()
                )
            }
            "call_signal" -> {
                val sig = obj["callSignal"] as? Map<String, Any?> ?: return null
                val sigKind = sig["kind"] as? String ?: ""
                if (!sigKind.equals("call_offer", ignoreCase = true)) {
                    return null
                }
                val callId = (sig["callId"] as? String)?.takeIf { it.isNotBlank() }
                    ?: "${obj["peerIdHex"] ?: ""}:${obj["timestampUnix"] ?: "0"}"
                val isVideo = (sig["mediaMode"] as? String).equals("video", ignoreCase = true)
                val callerPeer = (obj["peerIdHex"] as? String)?.takeIf { it.isNotBlank() }
                    ?: (sig["peerIdHex"] as? String).orEmpty()
                ParsedNotification(
                    dedupeKey = "call:$callId",
                    title = "Incoming Encrypted Whisper Call",
                    text = if (isVideo) "Tap to answer post-quantum video call" else "Tap to answer post-quantum voice call",
                    isCall = true,
                    peerIdHex = callerPeer.trim().lowercase()
                )
            }
            else -> null
        }
    }
}

class QVeilVpnService : VpnService() {
    private val engineLock = Any()
    private val whisperLock = Any()
    private val tunLock = Any()

    @Volatile private var engineProcess: Process? = null
    @Volatile private var whisperProcess: Process? = null
    @Volatile private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var tunSocket: Socket? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkId: String? = null
    private val monitoring = AtomicBoolean(false)
    private val whisperWatchdogRunning = AtomicBoolean(false)
    private val whisperSseRunning = AtomicBoolean(false)
    private val whisperDesired = AtomicBoolean(false)
    private val whisperRestartScheduled = AtomicBoolean(false)
    private val pumping = AtomicBoolean(false)
    private val engineRunning = AtomicBoolean(false)
    private val connectGen = AtomicLong(0L)
    private val whisperGen = AtomicLong(0L)
    private val whisperNotifIdSeq = AtomicInteger(2100)
    private var whisperWatchdogThread: Thread? = null
    private var whisperSseThread: Thread? = null
    @Volatile private var whisperSseConn: HttpURLConnection? = null
    private val recentWhisperNotifIds = LinkedHashSet<String>()
    private var engineCrashCount = 0
    private val maxEngineCrashRetries = 3
    private var whisperCrashCount = 0
    private val maxWhisperCrashRetries = 5
    @Volatile private var whisperStartedAtMs = 0L
    @Volatile private var desiredWhisperUpstreamSocks5: String? = null
    @Volatile private var activeWhisperUpstreamSocks5: String? = null
    @Volatile private var lastConnected = false
    private var lastRouteKey = ""
    private var lastRxBytes = 0L
    private var lastTxBytes = 0L
    private var lastSampleMs = 0L
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    private var captiveResumeTask: ScheduledFuture<*>? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val startAction = VpnStartPolicy.resolveStartAction(intent?.action)
        if (startAction == VpnStartPolicy.StartAction.STOP) {
            startForegroundNotification(false)
            teardownService(clearDesiredConnected = true, callStopSelf = true)
            return START_NOT_STICKY
        }

        val savedPreset = SplitTunnelStore.getSelectedPreset(this)
        val excludedCount = SplitTunnelStore.getExcludedPackages(this).size
        val dnsProfile = SplitTunnelStore.getDnsProfile(this)
        val customDns = SplitTunnelStore.getCustomDns(this)
        val daitaStealth = SplitTunnelStore.isDaitaStealth(this)
        val onion3Hop = SplitTunnelStore.isOnion3Hop(this)
        val autoBoot = SplitTunnelStore.isAutoConnectOnBoot(this)
        QVeilStateBus.update {
            it.copy(
                preset = savedPreset,
                excludedCount = excludedCount,
                dnsProfile = dnsProfile,
                customDns = customDns,
                daitaStealth = daitaStealth,
                onion3Hop = onion3Hop,
                autoConnectOnBoot = autoBoot
            )
        }

        startForegroundNotification(lastConnected)
        engineCrashCount = 0
        whisperDesired.set(true)
        startEngineIfNeeded()
        startWhisperIfNeeded()
        startCircuitMonitor()
        startWhisperWatchdog()
        startWhisperSseListener()
        registerNetworkMigrationCallback()

        return when (startAction) {
            VpnStartPolicy.StartAction.CONNECT_EXPLICIT -> {
                cancelCaptivePause()
                val presetId = intent?.getStringExtra(EXTRA_PRESET_ID)
                val preset = if (presetId != null) CircuitPreset.fromId(presetId) else savedPreset
                val effectiveOnion3Hop = if (intent?.hasExtra(EXTRA_ONION_3HOP) == true) {
                    intent.getBooleanExtra(EXTRA_ONION_3HOP, onion3Hop).also {
                        SplitTunnelStore.setOnion3Hop(this, it)
                    }
                } else {
                    onion3Hop
                }
                SplitTunnelStore.setSelectedPreset(this, preset)
                SplitTunnelStore.setDesiredConnected(this, true)
                triggerConnectAsync(preset, daitaStealth, effectiveOnion3Hop, isAutoRecovery = false)
                START_STICKY
            }
            VpnStartPolicy.StartAction.CONNECT_AUTO_RECOVERY -> {
                // Always-On VPN boot/reconnect (`android.net.VpnService`) or sticky OOM restart (`intent == null`).
                // Restore persisted user config and execute full engine launch + connect + TUN establishment!
                Log.i(
                    "QVeilVPN",
                    "Auto-recovery start (action=${intent?.action ?: "null-sticky"}, preset=${savedPreset.id}, daita=$daitaStealth, onion3Hop=$onion3Hop)"
                )
                cancelCaptivePause()
                if (VpnService.prepare(this) == null) {
                    SplitTunnelStore.setDesiredConnected(this, true)
                    triggerConnectAsync(savedPreset, daitaStealth, onion3Hop, isAutoRecovery = true)
                } else {
                    Log.w("QVeilVPN", "Auto-recovery skipped connect: OS VPN consent not granted")
                    QVeilStateBus.update {
                        it.copy(
                            connecting = false,
                            lastError = "OS VPN permission is required"
                        )
                    }
                }
                START_STICKY
            }
            VpnStartPolicy.StartAction.DISCONNECT -> {
                cancelCaptivePause()
                SplitTunnelStore.setDesiredConnected(this, false)
                triggerDisconnectAsync()
                START_NOT_STICKY
            }
            VpnStartPolicy.StartAction.PAUSE_CAPTIVE -> {
                pauseForCaptivePortal(5 * 60 * 1000L)
                START_STICKY
            }
            VpnStartPolicy.StartAction.RESUME_CAPTIVE -> {
                cancelCaptivePause()
                SplitTunnelStore.setDesiredConnected(this, true)
                triggerConnectAsync(savedPreset, daitaStealth, onion3Hop, isAutoRecovery = false)
                START_STICKY
            }
            VpnStartPolicy.StartAction.REBUILD_TUN -> {
                if (lastConnected) {
                    Thread {
                        // Atomic zero-leak TUN handover: establish() the new interface BEFORE
                        // closing the old ParcelFileDescriptor so 0ms plaintext leak occurs!
                        rebuildVpnInterfaceAtomically()
                    }.start()
                }
                if (lastConnected || SplitTunnelStore.isDesiredConnected(this) || isAlwaysOnCompat()) {
                    START_STICKY
                } else {
                    START_NOT_STICKY
                }
            }
            VpnStartPolicy.StartAction.RESTART_WHISPER -> {
                whisperCrashCount = 0
                scheduleWhisperRestart("user-requested")
                if (lastConnected || SplitTunnelStore.isDesiredConnected(this) || isAlwaysOnCompat()) {
                    START_STICKY
                } else {
                    START_NOT_STICKY
                }
            }
            VpnStartPolicy.StartAction.STANDBY -> {
                if (lastConnected || isAlwaysOnCompat()) START_STICKY else START_NOT_STICKY
            }
            VpnStartPolicy.StartAction.STOP -> START_NOT_STICKY
        }
    }

    private fun isAlwaysOnCompat(): Boolean {
        return try {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Bridges to the Go gomobile binding `StartStealth3HopVPN(...)` when `onion3Hop == true`
     * and the gomobile AAR (`mobile.Mobile`) is packaged alongside a configured 3-hop stealth
     * route. Gracefully returns `null` so standard builds route 3-hop onion circuits via the
     * embedded `libqveil_engine.so` (`/api/connect` with `"onion3Hop": true`).
     */
    private fun invokeMobileStartStealth3HopVPN(cfg: SplitTunnelStore.Stealth3HopConfig): String? {
        return try {
            val mobileCls = Class.forName("mobile.Mobile")
            val method = mobileCls.methods.firstOrNull { m ->
                (m.name == "startStealth3HopVPN" || m.name == "StartStealth3HopVPN") &&
                    m.parameterTypes.size == 9
            } ?: return null
            val socks = method.invoke(
                null,
                QVeilEngineClient.DEFAULT_ENGINE_SOCKS5,
                cfg.guardAddr,
                cfg.serverName,
                cfg.middleAddr,
                cfg.exitAddr,
                cfg.bridgeSecret,
                "chrome",
                "",
                false
            ) as? String
            VpnStartPolicy.sanitizeLoopbackSocks5Addr(socks)
        } catch (t: Throwable) {
            Log.d("QVeilVPN", "Go mobile StartStealth3HopVPN binding unavailable; using engine 3-hop route (${t.javaClass.simpleName})")
            null
        }
    }

    private fun triggerConnectAsync(
        preset: CircuitPreset,
        daitaStealth: Boolean,
        onion3Hop: Boolean = false,
        isAutoRecovery: Boolean = false
    ) {
        val myGen = connectGen.incrementAndGet()
        QVeilStateBus.update {
            it.copy(
                connecting = true,
                lastError = null,
                preset = preset,
                onion3Hop = onion3Hop,
                exitIp = "",
                captivePausedUntilMs = 0L
            )
        }
        requestTileRefresh()
        Thread({
            val readyTimeoutMs = if (isAutoRecovery) 10_000L else 5_000L
            waitForEngineReady(readyTimeoutMs)
            if (connectGen.get() != myGen) return@Thread

            if (onion3Hop) {
                val stealthCfg = SplitTunnelStore.getStealth3HopConfig(this)
                if (stealthCfg != null) {
                    val mobileSocks = invokeMobileStartStealth3HopVPN(stealthCfg)
                    if (mobileSocks != null) {
                        Log.i("QVeilVPN", "Connected via Go mobile StartStealth3HopVPN on $mobileSocks")
                        reconcileWhisperUpstreamSocks5(mobileSocks)
                    }
                }
            }

            val maxAttempts = if (isAutoRecovery) 4 else 1
            var connectedOk = false
            var lastErr: String? = null
            for (attempt in 1..maxAttempts) {
                if (connectGen.get() != myGen || !monitoring.get()) return@Thread
                startEngineIfNeeded()
                val (ok, err) = QVeilEngineClient.connect(preset, daitaStealth, onion3Hop)
                if (connectGen.get() != myGen) return@Thread
                if (ok) {
                    connectedOk = true
                    lastErr = null
                    break
                }
                lastErr = err
                if (attempt < maxAttempts) {
                    val backoffMs = VpnStartPolicy.computeBackoffMs(attempt, baseMs = 2000L, maxMs = 10_000L)
                    Log.w(
                        "QVeilVPN",
                        "Auto-recovery connect attempt $attempt/$maxAttempts failed (${friendlyError(err)}); retrying in ${backoffMs}ms"
                    )
                    try {
                        Thread.sleep(backoffMs)
                    } catch (_: InterruptedException) {
                        return@Thread
                    }
                }
            }

            if (connectGen.get() != myGen) return@Thread
            if (!connectedOk) {
                QVeilStateBus.update { it.copy(connecting = false, lastError = friendlyError(lastErr)) }
                requestTileRefresh()
            } else {
                refreshStatusOnce()
                // Guarantee TUN interface & L3 pump are established immediately after connect succeeds.
                startVpnInterfaceIfConsented()
                val pfd = vpnInterface
                if (pfd != null && !pumping.get()) {
                    startL3TunPump(pfd)
                }
                // Fetch public exit IP immediately via in-tunnel /api/audit (no artificial delay)
                Thread {
                    val ip = QVeilEngineClient.fetchPublicExitIp()
                    if (connectGen.get() == myGen && !ip.isNullOrBlank()) {
                        QVeilStateBus.update { it.copy(exitIp = ip) }
                    }
                }.start()
            }
        }, "qveil-connect").start()
    }

    private fun friendlyError(raw: String?): String {
        if (raw.isNullOrBlank()) return "Could not establish tunnel. Tap to retry."
        return raw.removePrefix("FAIL-CLOSED:").trim()
    }

    private fun triggerDisconnectAsync() {
        connectGen.incrementAndGet()
        QVeilStateBus.update { it.copy(connecting = false, lastError = null) }
        Thread {
            QVeilEngineClient.disconnect()
            stopVpnInterface()
            reconcileWhisperUpstreamSocks5(null)
            QVeilStateBus.update {
                it.copy(
                    connected = false,
                    connecting = false,
                    tunActive = false,
                    exitIp = "",
                    downMbps = 0f,
                    upMbps = 0f
                )
            }
            lastConnected = false
            startForegroundNotification(false)
            requestTileRefresh()
        }.start()
    }

    private fun pauseForCaptivePortal(durationMs: Long) {
        cancelCaptivePause()
        val until = System.currentTimeMillis() + durationMs
        QVeilStateBus.update { it.copy(captivePausedUntilMs = until, connecting = false) }
        Thread {
            QVeilEngineClient.disconnect()
            stopVpnInterface()
            reconcileWhisperUpstreamSocks5(null)
            lastConnected = false
            startForegroundNotification(false)
            requestTileRefresh()
        }.start()
        // Doze-proof wakeup via AlarmManager.setAndAllowWhileIdle so locked-screen hotel/airport
        // pauses ALWAYS auto-reconnect even when Android Doze freezes background executors!
        try {
            val am = getSystemService(AlarmManager::class.java)
            val resumeIntent = Intent(this, QVeilVpnService::class.java).setAction(ACTION_RESUME_CAPTIVE)
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PendingIntent.getForegroundService(this, 1409, resumeIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            } else {
                PendingIntent.getService(this, 1409, resumeIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            }
            am?.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + durationMs, pi)
        } catch (_: Exception) {}
        captiveResumeTask = scheduler.schedule({
            QVeilStateBus.update { it.copy(captivePausedUntilMs = 0L) }
            triggerConnectAsync(
                SplitTunnelStore.getSelectedPreset(this),
                SplitTunnelStore.isDaitaStealth(this),
                SplitTunnelStore.isOnion3Hop(this)
            )
        }, durationMs, TimeUnit.MILLISECONDS)
    }

    private fun cancelCaptivePause() {
        captiveResumeTask?.cancel(false)
        captiveResumeTask = null
        try {
            val am = getSystemService(AlarmManager::class.java)
            val resumeIntent = Intent(this, QVeilVpnService::class.java).setAction(ACTION_RESUME_CAPTIVE)
            val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                PendingIntent.getForegroundService(this, 1409, resumeIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE)
            } else {
                PendingIntent.getService(this, 1409, resumeIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE)
            }
            if (pi != null) am?.cancel(pi)
        } catch (_: Exception) {}
        QVeilStateBus.update { it.copy(captivePausedUntilMs = 0L) }
    }

    private fun waitForEngineReady(timeoutMs: Long) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (QVeilEngineClient.fetchStatus() != null) return
            try { Thread.sleep(150) } catch (_: InterruptedException) { return }
        }
    }

    override fun onRevoke() {
        Log.i("QVeilVPN", "VPN permission revoked by OS; tearing down tunnel and child processes")
        teardownService(clearDesiredConnected = true, callStopSelf = true)
        super.onRevoke()
    }

    private fun teardownService(clearDesiredConnected: Boolean, callStopSelf: Boolean) {
        connectGen.incrementAndGet()
        cancelCaptivePause()
        monitoring.set(false)
        whisperDesired.set(false)
        whisperWatchdogRunning.set(false)
        whisperWatchdogThread?.interrupt()
        whisperWatchdogThread = null
        stopWhisperSseListener()
        unregisterNetworkMigrationCallback()
        stopVpnInterface()
        stopWhisper()
        stopEngine()
        desiredWhisperUpstreamSocks5 = null
        activeWhisperUpstreamSocks5 = null
        lastConnected = false
        lastRouteKey = ""
        if (clearDesiredConnected) {
            try {
                SplitTunnelStore.setDesiredConnected(this, false)
            } catch (_: Exception) {
            }
        }
        QVeilStateBus.update {
            it.copy(
                engineReady = false,
                whisperReady = false,
                whisperViaVpn = false,
                connected = false,
                connecting = false,
                reconnecting = false,
                tunActive = false,
                captivePausedUntilMs = 0L,
                downMbps = 0f,
                upMbps = 0f
            )
        }
        requestTileRefresh()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
        if (callStopSelf) {
            try {
                stopSelf()
            } catch (_: Exception) {
            }
        }
    }

    private fun registerNetworkMigrationCallback() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        if (networkCallback != null) return
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val nid = network.toString()
                val prev = lastNetworkId
                lastNetworkId = nid
                if (prev != null && prev != nid && lastConnected) {
                    Thread {
                        try {
                            val conn = URL("http://127.0.0.1:${QVeilEngineClient.ENGINE_PORT}/api/network/migrate").openConnection() as HttpURLConnection
                            conn.requestMethod = "POST"
                            conn.connectTimeout = 2000
                            conn.readTimeout = 4000
                            conn.setRequestProperty("X-QVeil-Tun-Secret", QVeilStateBus.tunSecret)
                            conn.responseCode
                            conn.disconnect()
                        } catch (_: Exception) {}
                    }.start()
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (_: Exception) {}
    }

    private fun unregisterNetworkMigrationCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    private fun refreshStatusOnce() {
        val json = QVeilEngineClient.fetchStatus() ?: return
        val connected = json.optBoolean("connected", false)
        val userDisconnected = json.optBoolean("userDisconnected", false)
        val reconnecting = json.optBoolean("reconnecting", false)
        val tunActive = json.optBoolean("tunStreamActive", false)
        val udpFastPath = json.optBoolean("udpFastPathActive", false)
        val txPkts = json.optLong("tunTxPkts", 0L)
        val rxPkts = json.optLong("tunRxPkts", 0L)
        val txBytes = json.optLong("tunTxBytes", 0L)
        val rxBytes = json.optLong("tunRxBytes", 0L)
        val spqrRekeys = json.optLong("spqrRekeys", 0L)
        val uptime = json.optLong("uptimeSeconds", 0L)
        val protocol = json.optString("protocol", "QIP-01/QVEIL-GO-V1")
        val guardObj: JSONObject? = json.optJSONObject("guard")
        val exitObj: JSONObject? = json.optJSONObject("exit")
        val guardLabel = guardObj?.optString("jurisdiction", "")
            ?.ifBlank { guardObj.optString("idPrefix", "") } ?: ""
        val exitLabel = exitObj?.optString("jurisdiction", "")
            ?.ifBlank { exitObj.optString("idPrefix", "") } ?: ""
        val guardAsn = guardObj?.optLong("asn", 0L) ?: 0L
        val exitAsn = exitObj?.optLong("asn", 0L) ?: 0L

        val nowMs = System.currentTimeMillis()
        var downMbps = 0f
        var upMbps = 0f
        if (lastSampleMs > 0L && nowMs > lastSampleMs && connected) {
            val dtSec = (nowMs - lastSampleMs) / 1000f
            val dRx = (rxBytes - lastRxBytes).coerceAtLeast(0L)
            val dTx = (txBytes - lastTxBytes).coerceAtLeast(0L)
            downMbps = (dRx * 8f) / (dtSec * 1_000_000f)
            upMbps = (dTx * 8f) / (dtSec * 1_000_000f)
        }
        lastRxBytes = rxBytes
        lastTxBytes = txBytes
        lastSampleMs = nowMs

        if (connected) {
            startVpnInterfaceIfConsented()
            val pfd = vpnInterface
            if (pfd != null && !pumping.get()) {
                startL3TunPump(pfd)
            }
            val engineSocks5 = VpnStartPolicy.sanitizeLoopbackSocks5Addr(json.optString("socks5", ""))
                ?: QVeilEngineClient.DEFAULT_ENGINE_SOCKS5
            reconcileWhisperUpstreamSocks5(engineSocks5)
        } else if (userDisconnected) {
            stopVpnInterface()
            reconcileWhisperUpstreamSocks5(null)
        } else if (!reconnecting && !QVeilStateBus.current().connecting) {
            reconcileWhisperUpstreamSocks5(null)
        }

        if (connected && uptime >= 30L && engineCrashCount > 0) {
            engineCrashCount = 0
        }

        val routeKey = "$guardLabel->$exitLabel"
        val stateChanged = connected != lastConnected
        val routeChanged = connected && routeKey != lastRouteKey
        if (stateChanged || routeChanged) {
            lastConnected = connected
            lastRouteKey = if (connected) routeKey else ""
            startForegroundNotification(connected)
        }

        QVeilStateBus.update { prev ->
            val nextHist = (prev.speedHistory.drop(1) + downMbps)
            prev.copy(
                engineReady = true,
                connected = connected,
                connecting = if (connected) false else prev.connecting,
                reconnecting = reconnecting,
                guardLabel = guardLabel,
                exitLabel = exitLabel,
                guardAsn = guardAsn,
                exitAsn = exitAsn,
                udpFastPathActive = udpFastPath,
                protocol = protocol,
                tunActive = tunActive || (vpnInterface != null && pumping.get()),
                tunTxPkts = txPkts,
                tunRxPkts = rxPkts,
                tunTxBytes = txBytes,
                tunRxBytes = rxBytes,
                downMbps = downMbps,
                upMbps = upMbps,
                speedHistory = nextHist,
                spqrRekeys = spqrRekeys,
                uptimeSeconds = uptime
            )
        }
        if (stateChanged) {
            requestTileRefresh()
        }
    }

    private fun isProcessAlive(proc: Process?): Boolean {
        if (proc == null) return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            proc.isAlive
        } else {
            try {
                proc.exitValue()
                false
            } catch (_: IllegalThreadStateException) {
                true
            }
        }
    }

    private fun isScreenInteractive(): Boolean {
        return try {
            val pm = getSystemService(PowerManager::class.java)
            pm?.isInteractive ?: true
        } catch (_: Exception) {
            true
        }
    }

    private fun checkEngineWatchdog(): Boolean {
        if (!engineRunning.get()) return true
        if (isProcessAlive(engineProcess)) return true

        val wasConnected = lastConnected || vpnInterface != null
        engineCrashCount++
        Log.w(
            "QVeilWatchdog",
            "libqveil_engine.so died unexpectedly (retry $engineCrashCount/$maxEngineCrashRetries)"
        )

        if (engineCrashCount <= maxEngineCrashRetries) {
            val backoffMs = 1000L * (1 shl (engineCrashCount - 1))
            QVeilStateBus.update {
                it.copy(
                    engineReady = false,
                    reconnecting = wasConnected,
                    lastError = "VPN engine crashed; restarting ($engineCrashCount/$maxEngineCrashRetries)..."
                )
            }
            try {
                Thread.sleep(backoffMs)
            } catch (_: InterruptedException) {
                return false
            }
            if (!monitoring.get() || !engineRunning.get()) return false

            startEngineIfNeeded()
            waitForEngineReady(5000L)

            if (isProcessAlive(engineProcess) && QVeilEngineClient.fetchStatus() != null) {
                Log.i("QVeilWatchdog", "Engine recovered on attempt $engineCrashCount")
                if (wasConnected) {
                    val preset = SplitTunnelStore.getSelectedPreset(this)
                    val daita = SplitTunnelStore.isDaitaStealth(this)
                    val onion3Hop = SplitTunnelStore.isOnion3Hop(this)
                    val (ok, err) = QVeilEngineClient.connect(preset, daita, onion3Hop)
                    if (!ok) {
                        Log.w("QVeilWatchdog", "Reconnect after engine restart failed: $err")
                        QVeilStateBus.update {
                            it.copy(reconnecting = false, lastError = friendlyError(err))
                        }
                    } else {
                        QVeilStateBus.update { it.copy(lastError = null) }
                    }
                } else {
                    QVeilStateBus.update { it.copy(lastError = null) }
                }
            }
            return true
        }

        // Unrecoverable after max retries: tear down TUN so phone internet is never blackholed.
        Log.e(
            "QVeilWatchdog",
            "Engine crashed $maxEngineCrashRetries times; tearing down TUN to restore connectivity"
        )
        engineRunning.set(false)
        stopVpnInterface()
        stopEngine()
        reconcileWhisperUpstreamSocks5(null)
        lastConnected = false
        QVeilStateBus.update {
            it.copy(
                engineReady = false,
                connected = false,
                connecting = false,
                reconnecting = false,
                tunActive = false,
                downMbps = 0f,
                upMbps = 0f,
                lastError = "VPN engine crashed repeatedly. Tunnel stopped to restore internet."
            )
        }
        startForegroundNotification(false)
        requestTileRefresh()
        return false
    }

    private fun startCircuitMonitor() {
        if (!monitoring.compareAndSet(false, true)) return
        Thread {
            var walletTick = 0
            while (monitoring.get()) {
                if (!checkEngineWatchdog()) {
                    try {
                        Thread.sleep(5000L)
                    } catch (_: InterruptedException) {
                        break
                    }
                    continue
                }
                refreshStatusOnce()
                if (walletTick % 10 == 0) {
                    val w = QVeilEngineClient.fetchWalletStatus()
                    if (w.loaded) QVeilStateBus.update { it.copy(wallet = w) }
                }
                walletTick++
                val pollMs = when {
                    QVeilStateBus.current().connecting -> 400L
                    isScreenInteractive() -> 1500L
                    else -> 10000L
                }
                try {
                    Thread.sleep(pollMs)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }.start()
    }

    private fun requestTileRefresh() {
        try {
            TileService.requestListeningState(this, ComponentName(this, QVeilTileService::class.java))
        } catch (_: Exception) {}
    }

    @Synchronized
    private fun rebuildVpnInterfaceAtomically(): Unit = synchronized(tunLock) {
        if (VpnService.prepare(this) != null) return
        val oldPfd = vpnInterface
        val oldSock = tunSocket
        val newPfd = establishVpnBuilder() ?: return
        pumping.set(false)
        vpnInterface = newPfd
        tunSocket = null
        try { oldSock?.close() } catch (_: Exception) {}
        try { oldPfd?.close() } catch (_: Exception) {}
        startL3TunPump(newPfd)
    }

    private fun startVpnInterfaceIfConsented(): Unit = synchronized(tunLock) {
        if (vpnInterface != null) return
        if (VpnService.prepare(this) != null) return
        val pfd = establishVpnBuilder() ?: return
        vpnInterface = pfd
        startL3TunPump(pfd)
    }

    private fun establishVpnBuilder(): ParcelFileDescriptor? {
        return try {
            val builder = Builder()
                .setSession("Q-Veil Post-Quantum VPN")
                .addAddress("10.77.0.2", 32)
                .addRoute("0.0.0.0", 0)
                .setBlocking(true)
                .setMtu(1280)
            // Capture all IPv6 traffic when supported so dual-stack 5G/LTE/Wi-Fi cannot leak IPv6 in plaintext
            // (startL3TunPump drops ver != 4, cleanly sinkholing IPv6 and forcing Happy Eyeballs onto IPv4).
            try {
                builder.addAddress("fd77::2", 128)
                builder.addRoute("::", 0)
            } catch (e: Exception) {
                Log.w("QVeilVPN", "IPv6 capture skipped on this network: ${e.message}")
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            var dnsAdded = 0
            for (dns in SplitTunnelStore.resolveActiveDnsServers(this)) {
                try {
                    builder.addDnsServer(dns)
                    dnsAdded++
                } catch (_: Exception) {}
            }
            if (dnsAdded == 0) {
                try { builder.addDnsServer("192.0.2.1") } catch (_: Exception) {}
            }
            try { builder.addDisallowedApplication(packageName) } catch (_: Exception) {}
            for (pkg in SplitTunnelStore.getExcludedPackages(this)) {
                try { builder.addDisallowedApplication(pkg) } catch (_: Exception) {}
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val localPrefixes = listOf(
                    "192.168.0.0" to 16,
                    "172.16.0.0" to 12,
                    "169.254.0.0" to 16,
                    "224.0.0.0" to 4
                )
                for ((addr, prefixLen) in localPrefixes) {
                    try {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName(addr), prefixLen))
                    } catch (_: Exception) {}
                }
            }
            builder.establish()
        } catch (_: Exception) {
            null
        }
    }

    private fun startL3TunPump(pfd: ParcelFileDescriptor) {
        if (!pumping.compareAndSet(false, true)) return
        Thread {
            var sock: Socket? = null
            try {
                sock = Socket("127.0.0.1", QVeilEngineClient.ENGINE_PORT)
                sock.tcpNoDelay = true
                try {
                    sock.sendBufferSize = 2 * 1024 * 1024
                    sock.receiveBufferSize = 2 * 1024 * 1024
                } catch (_: Exception) {}
                tunSocket = sock
                val rawOut = sock.getOutputStream()
                val req = "GET /api/tun/stream HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:${QVeilEngineClient.ENGINE_PORT}\r\n" +
                    "X-QVeil-Tun-Secret: ${QVeilStateBus.tunSecret}\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Upgrade: qveil-l3-tun\r\n\r\n"
                rawOut.write(req.toByteArray(Charsets.US_ASCII))
                rawOut.flush()

                val rawIn = sock.getInputStream()
                val hdrBuf = ByteArray(512)
                var hdrLen = 0
                while (hdrLen < hdrBuf.size) {
                    val b = rawIn.read()
                    if (b < 0) return@Thread
                    hdrBuf[hdrLen++] = b.toByte()
                    if (hdrLen >= 4 &&
                        hdrBuf[hdrLen - 4] == '\r'.code.toByte() &&
                        hdrBuf[hdrLen - 3] == '\n'.code.toByte() &&
                        hdrBuf[hdrLen - 2] == '\r'.code.toByte() &&
                        hdrBuf[hdrLen - 1] == '\n'.code.toByte()
                    ) break
                }
                val hdrStr = String(hdrBuf, 0, hdrLen, Charsets.US_ASCII)
                if (!hdrStr.startsWith("HTTP/1.1 101")) {
                    Log.w("QVeilTUN", "TUN upgrade rejected: ${hdrStr.trim()}")
                    return@Thread
                }
                Log.i("QVeilTUN", "L3 TUN stream attached (101 Switching Protocols)")

                val tunIn = FileInputStream(pfd.fileDescriptor)
                val tunOut = FileOutputStream(pfd.fileDescriptor)
                val tunOutLock = Any()
                val sockIn = DataInputStream(BufferedInputStream(rawIn, 262144))

                val rxThread = Thread {
                    val rxBuf = ByteArray(2048)
                    try {
                        while (pumping.get()) {
                            val pktLen = sockIn.readUnsignedShort()
                            if (pktLen == 0 || pktLen > rxBuf.size) break
                            sockIn.readFully(rxBuf, 0, pktLen)
                            synchronized(tunOutLock) {
                                tunOut.write(rxBuf, 0, pktLen)
                            }
                        }
                    } catch (_: Exception) {}
                }
                rxThread.start()

                val txFrame = ByteArray(2050)
                var emptyReads = 0
                while (pumping.get()) {
                    val n = tunIn.read(txFrame, 2, 2048)
                    if (n < 0) break
                    if (n == 0) {
                        emptyReads++
                        if (emptyReads < 32) Thread.yield() else Thread.sleep(1)
                        continue
                    }
                    emptyReads = 0
                    val ver = (txFrame[2].toInt() ushr 4) and 0x0F
                    if (ver != 4 || n < 20) continue
                    txFrame[0] = ((n ushr 8) and 0xFF).toByte()
                    txFrame[1] = (n and 0xFF).toByte()
                    rawOut.write(txFrame, 0, n + 2)
                }
                rxThread.interrupt()
            } catch (e: Exception) {
                Log.w("QVeilTUN", "L3 TUN pump exited: ${e.message}")
            } finally {
                pumping.set(false)
                try { sock?.close() } catch (_: Exception) {}
                if (tunSocket === sock) tunSocket = null
            }
        }.start()
    }

    private fun stopVpnInterface(): Unit = synchronized(tunLock) {
        pumping.set(false)
        try { tunSocket?.close() } catch (_: Exception) {}
        tunSocket = null
        try { vpnInterface?.close() } catch (_: Exception) {}
        vpnInterface = null
    }

    private fun startForegroundNotification(connected: Boolean) {
        val channelId = "qveil_vpn_channel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(channelId) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(channelId, "Q-Veil Post-Quantum VPN", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val s = QVeilStateBus.current()
        val routeStr = if (s.guardLabel.isNotBlank() && s.exitLabel.isNotBlank()) " (${s.guardLabel} -> ${s.exitLabel})" else ""
        val title = if (connected) "Q-Veil Protected$routeStr" else "Q-Veil Ready"
        val text = if (connected) "ML-KEM-1024 + HQC-256 • ${s.dnsProfile.label}" else "Tap to protect all apps with Post-Quantum L3"
        val notif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
            .setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val hasVpnConsent = try {
                VpnService.prepare(this) == null
            } catch (_: Exception) {
                false
            }
            if (hasVpnConsent) {
                try {
                    startForeground(
                        1401,
                        notif,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
                    )
                } catch (_: SecurityException) {
                    startForeground(
                        1401,
                        notif,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    )
                }
            } else {
                startForeground(
                    1401,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            }
        } else {
            startForeground(1401, notif)
        }
    }

    private fun terminateProcess(proc: Process?) {
        if (proc == null) return
        try {
            proc.destroy()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                if (!proc.waitFor(250, TimeUnit.MILLISECONDS)) {
                    proc.destroyForcibly()
                }
            }
        } catch (_: Exception) {
            try { proc.destroyForcibly() } catch (_: Exception) {}
        }
    }

    private fun startEngineIfNeeded(): Unit = synchronized(engineLock) {
        if (isProcessAlive(engineProcess)) {
            engineRunning.set(true)
            return
        }
        val bin = File(applicationInfo.nativeLibraryDir, "libqveil_engine.so")
        if (!bin.exists()) return
        try {
            val pb = ProcessBuilder(bin.absolutePath, "-no-open", "-listen", "127.0.0.1:${QVeilEngineClient.ENGINE_PORT}")
            pb.environment()["QVEIL_TUN_SECRET"] = QVeilStateBus.tunSecret
            pb.environment()["QVEIL_AUTH_TOKEN"] = QVeilStateBus.authToken
            pb.environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
            pb.redirectErrorStream(true)
            val proc = pb.start()
            engineProcess = proc
            engineRunning.set(true)
            // Drain merged stdout+stderr immediately so the 64 KB pipe buffer can never deadlock libqveil_engine.so.
            ProcessOutputDrainer.drainMergedStream(
                process = proc,
                tag = "QVeilEngine",
                ringBuffer = QVeilStateBus.engineLogBuffer,
                secretsProvider = { QVeilStateBus.allSecrets() }
            ) { tag, line ->
                Log.d(tag, line)
            }
        } catch (e: Exception) {
            Log.w("QVeilEngine", "Failed to start libqveil_engine.so: ${e.message}")
        }
    }

    private fun startWhisperIfNeeded(): Unit = synchronized(whisperLock) {
        if (isProcessAlive(whisperProcess)) {
            return
        }
        launchWhisperProcessLocked(desiredWhisperUpstreamSocks5, reason = "initial-start")
    }

    private fun reconcileWhisperUpstreamSocks5(targetSocks5: String?) {
        val sanitized = VpnStartPolicy.sanitizeLoopbackSocks5Addr(targetSocks5)
        val prevDesired = desiredWhisperUpstreamSocks5
        desiredWhisperUpstreamSocks5 = sanitized
        if (prevDesired == sanitized && activeWhisperUpstreamSocks5 == sanitized && isProcessAlive(whisperProcess)) {
            return
        }
        if (!whisperDesired.get()) return
        scheduleWhisperRestart(if (sanitized != null) "route-via-vpn" else "route-direct")
    }

    private fun scheduleWhisperRestart(reason: String) {
        if (!whisperDesired.get()) return
        if (!whisperRestartScheduled.compareAndSet(false, true)) return
        Thread({
            try {
                while (whisperDesired.get()) {
                    val target = desiredWhisperUpstreamSocks5
                    synchronized(whisperLock) {
                        if (!whisperDesired.get()) return@Thread
                        launchWhisperProcessLocked(target, reason)
                    }
                    // If VPN state flipped again while we were restarting, coalesce into one more pass.
                    if (desiredWhisperUpstreamSocks5 == activeWhisperUpstreamSocks5) {
                        break
                    }
                }
            } finally {
                whisperRestartScheduled.set(false)
            }
        }, "qveil-whisper-restart").apply {
            isDaemon = true
            start()
        }
    }

    private fun launchWhisperProcessLocked(upstreamSocks5: String?, reason: String) {
        val bin = File(applicationInfo.nativeLibraryDir, "libqveil_whisper.so")
        if (!bin.exists()) return

        val oldProc = whisperProcess
        if (oldProc != null) {
            whisperProcess = null
            terminateProcess(oldProc)
        }
        disconnectWhisperSse()
        QVeilStateBus.update { it.copy(whisperReady = false, whisperViaVpn = upstreamSocks5 != null) }

        try {
            val freshToken = QVeilStateBus.rotateWhisperToken()
            val storeFile = File(filesDir, "whisper-store.enc")
            val pb = ProcessBuilder(
                bin.absolutePath,
                "-no-open",
                "-listen", "127.0.0.1:${QVeilEngineClient.WHISPER_PORT}",
                "-store", storeFile.absolutePath
            )
            val env = pb.environment()
            env["QVEIL_WHISPER_TOKEN"] = freshToken
            env["QVEIL_AUTH_TOKEN"] = freshToken
            env["HOME"] = filesDir.absolutePath
            env["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
            if (upstreamSocks5 != null) {
                env["QVEIL_UPSTREAM_SOCKS5"] = upstreamSocks5
            } else {
                env.remove("QVEIL_UPSTREAM_SOCKS5")
            }
            pb.redirectErrorStream(true)
            val proc = pb.start()
            whisperProcess = proc
            activeWhisperUpstreamSocks5 = upstreamSocks5
            whisperStartedAtMs = System.currentTimeMillis()
            Log.i(
                "QVeilWhisper",
                "Started libqveil_whisper.so ($reason, upstreamSocks5=${upstreamSocks5 ?: "direct"})"
            )

            // Drain merged stdout+stderr immediately so the 64 KB pipe buffer can never deadlock libqveil_whisper.so.
            ProcessOutputDrainer.drainMergedStream(
                process = proc,
                tag = "QVeilWhisper",
                ringBuffer = QVeilStateBus.whisperLogBuffer,
                secretsProvider = { QVeilStateBus.allSecrets() }
            ) { tag, line ->
                Log.d(tag, line)
            }

            // Probe readiness and bump whisperGeneration so WhisperWebViewScreen reloads cleanly.
            Thread({
                val deadline = System.currentTimeMillis() + 8_000L
                while (System.currentTimeMillis() < deadline && whisperDesired.get() && whisperProcess === proc && isProcessAlive(proc)) {
                    if (QVeilEngineClient.isWhisperReady()) {
                        val gen = whisperGen.incrementAndGet()
                        QVeilStateBus.update {
                            it.copy(
                                whisperReady = true,
                                whisperGeneration = gen,
                                whisperViaVpn = (upstreamSocks5 != null)
                            )
                        }
                        return@Thread
                    }
                    try {
                        Thread.sleep(200)
                    } catch (_: InterruptedException) {
                        return@Thread
                    }
                }
            }, "qveil-whisper-ready").apply {
                isDaemon = true
                start()
            }
        } catch (e: Exception) {
            Log.w("QVeilWhisper", "Failed to start libqveil_whisper.so: ${e.message}")
        }
    }

    private fun startWhisperWatchdog() {
        if (!whisperWatchdogRunning.compareAndSet(false, true)) return
        whisperWatchdogThread = Thread({
            try {
                while (whisperWatchdogRunning.get() && whisperDesired.get()) {
                    val pollMs = if (isScreenInteractive()) 1500L else 5000L
                    try {
                        Thread.sleep(pollMs)
                    } catch (_: InterruptedException) {
                        break
                    }
                    if (!whisperWatchdogRunning.get() || !whisperDesired.get()) break
                    if (whisperRestartScheduled.get()) continue

                    val proc = whisperProcess
                    if (isProcessAlive(proc)) {
                        if (whisperCrashCount > 0 && whisperStartedAtMs > 0L &&
                            (System.currentTimeMillis() - whisperStartedAtMs) >= 30_000L
                        ) {
                            whisperCrashCount = 0
                        }
                        continue
                    }

                    val bin = File(applicationInfo.nativeLibraryDir, "libqveil_whisper.so")
                    if (!bin.exists()) continue

                    whisperCrashCount++
                    QVeilStateBus.update { it.copy(whisperReady = false) }
                    if (whisperCrashCount <= maxWhisperCrashRetries) {
                        val backoffMs = VpnStartPolicy.computeBackoffMs(
                            attempt = whisperCrashCount,
                            baseMs = 1000L,
                            maxMs = 30_000L
                        )
                        Log.w(
                            "QVeilWhisperWatchdog",
                            "libqveil_whisper.so exited unexpectedly; restarting in ${backoffMs}ms (attempt $whisperCrashCount/$maxWhisperCrashRetries)"
                        )
                        try {
                            Thread.sleep(backoffMs)
                        } catch (_: InterruptedException) {
                            break
                        }
                        if (!whisperWatchdogRunning.get() || !whisperDesired.get()) break
                        if (whisperRestartScheduled.get()) continue
                        synchronized(whisperLock) {
                            if (whisperDesired.get() && !isProcessAlive(whisperProcess)) {
                                launchWhisperProcessLocked(desiredWhisperUpstreamSocks5, reason = "watchdog-attempt-$whisperCrashCount")
                            }
                        }
                    } else {
                        Log.e(
                            "QVeilWhisperWatchdog",
                            "libqveil_whisper.so crashed $maxWhisperCrashRetries consecutive times; pausing watchdog for 60s cooldown"
                        )
                        try {
                            Thread.sleep(60_000L)
                        } catch (_: InterruptedException) {
                            break
                        }
                        whisperCrashCount = 0
                    }
                }
            } finally {
                whisperWatchdogRunning.set(false)
            }
        }, "qveil-whisper-watchdog").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopWhisper(): Unit = synchronized(whisperLock) {
        disconnectWhisperSse()
        val proc = whisperProcess
        whisperProcess = null
        activeWhisperUpstreamSocks5 = null
        terminateProcess(proc)
        QVeilStateBus.update { it.copy(whisperReady = false, whisperViaVpn = false) }
    }

    private fun disconnectWhisperSse() {
        val conn = whisperSseConn
        whisperSseConn = null
        try {
            conn?.disconnect()
        } catch (_: Exception) {}
    }

    private fun stopWhisperSseListener() {
        whisperSseRunning.set(false)
        disconnectWhisperSse()
        whisperSseThread?.interrupt()
        whisperSseThread = null
    }

    private fun ensureWhisperMessageChannel(): NotificationManager? {
        val nm = getSystemService(NotificationManager::class.java) ?: return null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            nm.getNotificationChannel(WHISPER_NOTIF_CHANNEL_ID) == null
        ) {
            nm.createNotificationChannel(
                NotificationChannel(
                    WHISPER_NOTIF_CHANNEL_ID,
                    "Whisper Encrypted Messages",
                    NotificationManager.IMPORTANCE_HIGH
                )
            )
        }
        return nm
    }

    private fun postWhisperBackgroundNotification(parsed: WhisperSseNotificationParser.ParsedNotification) {
        synchronized(recentWhisperNotifIds) {
            if (!recentWhisperNotifIds.add(parsed.dedupeKey)) {
                return
            }
            if (recentWhisperNotifIds.size > 256) {
                val it = recentWhisperNotifIds.iterator()
                if (it.hasNext()) {
                    it.next()
                    it.remove()
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }

        val nm = ensureWhisperMessageChannel() ?: return
        val openIntent = Intent(this, MainActivity::class.java).apply {
            putExtra(MainActivity.EXTRA_OPEN_TAB, MainActivity.TAB_WHISPER)
            if (parsed.peerIdHex.isNotBlank()) {
                putExtra(MainActivity.EXTRA_PEER_ID, parsed.peerIdHex)
            }
            putExtra(MainActivity.EXTRA_IS_CALL, parsed.isCall)
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val pi = PendingIntent.getActivity(
            this,
            if (parsed.isCall) 2201 else (2200 + (parsed.peerIdHex.hashCode() and 0x7fff)),
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, WHISPER_NOTIF_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle(parsed.title)
            .setContentText(parsed.text)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setCategory(if (parsed.isCall) Notification.CATEGORY_CALL else Notification.CATEGORY_MESSAGE)
            .build()

        val notifId = if (parsed.isCall) 2099 else whisperNotifIdSeq.incrementAndGet()
        try {
            nm.notify(notifId, notif)
        } catch (e: SecurityException) {
            Log.w("QVeilWhisperSSE", "Notification post denied: ${LogRedactor.redact(e.message.orEmpty(), QVeilStateBus.allSecrets())}")
        } catch (e: Exception) {
            Log.w("QVeilWhisperSSE", "Notification post error: ${LogRedactor.redact(e.message.orEmpty(), QVeilStateBus.allSecrets())}")
        }
    }

    private fun startWhisperSseListener() {
        if (!whisperSseRunning.compareAndSet(false, true)) return
        ensureWhisperMessageChannel()
        whisperSseThread = Thread({
            var attempt = 0
            try {
                while (whisperSseRunning.get() && whisperDesired.get()) {
                    if (!isProcessAlive(whisperProcess)) {
                        attempt = 0
                        try {
                            Thread.sleep(750L)
                        } catch (_: InterruptedException) {
                            break
                        }
                        continue
                    }

                    val token = QVeilStateBus.whisperToken
                    var conn: HttpURLConnection? = null
                    try {
                        val url = URL("http://127.0.0.1:${QVeilEngineClient.WHISPER_PORT}/api/whisper/events")
                        conn = (url.openConnection() as HttpURLConnection).apply {
                            requestMethod = "GET"
                            connectTimeout = 5_000
                            readTimeout = 35_000
                            instanceFollowRedirects = false
                            setRequestProperty("X-QVeil-Token", token)
                            setRequestProperty("Accept", "text/event-stream")
                        }
                        whisperSseConn = conn
                        val code = conn.responseCode
                        if (code != 200) {
                            throw IllegalStateException("Whisper SSE HTTP $code")
                        }
                        attempt = 0
                        BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { reader ->
                            var curEvent: String? = null
                            val dataBuf = StringBuilder()
                            while (whisperSseRunning.get() && whisperDesired.get()) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) {
                                    if (dataBuf.isNotEmpty()) {
                                        val parsed = WhisperSseNotificationParser.parse(curEvent, dataBuf.toString())
                                        if (parsed != null) {
                                            postWhisperBackgroundNotification(parsed)
                                        }
                                        dataBuf.setLength(0)
                                    }
                                    curEvent = null
                                } else if (line.startsWith(":")) {
                                    // SSE keepalive comment
                                } else if (line.startsWith("event:")) {
                                    curEvent = line.substring(6).trim()
                                } else if (line.startsWith("data:")) {
                                    if (dataBuf.isNotEmpty()) dataBuf.append('\n')
                                    dataBuf.append(line.substring(5).trimStart())
                                }
                            }
                        }
                    } catch (e: Exception) {
                        if (whisperSseRunning.get() && whisperDesired.get()) {
                            attempt++
                            val backoffMs = VpnStartPolicy.computeBackoffMs(attempt, baseMs = 1000L, maxMs = 15_000L)
                            Log.d("QVeilWhisperSSE", "SSE reconnect in ${backoffMs}ms (${LogRedactor.redact(e.message.orEmpty(), QVeilStateBus.allSecrets())})")
                            try {
                                Thread.sleep(backoffMs)
                            } catch (_: InterruptedException) {
                                break
                            }
                        }
                    } finally {
                        if (whisperSseConn === conn) {
                            whisperSseConn = null
                        }
                        try {
                            conn?.disconnect()
                        } catch (_: Exception) {}
                    }
                }
            } finally {
                whisperSseRunning.set(false)
            }
        }, "qveil-whisper-sse").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopEngine(): Unit = synchronized(engineLock) {
        engineRunning.set(false)
        val proc = engineProcess
        engineProcess = null
        terminateProcess(proc)
    }

    override fun onDestroy() {
        teardownService(clearDesiredConnected = false, callStopSelf = false)
        scheduler.shutdownNow()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
        const val ACTION_CONNECT = "net.tsotchke.qveil.CONNECT"
        const val ACTION_DISCONNECT = "net.tsotchke.qveil.DISCONNECT"
        const val ACTION_PAUSE_CAPTIVE = "net.tsotchke.qveil.PAUSE_CAPTIVE"
        const val ACTION_RESUME_CAPTIVE = "net.tsotchke.qveil.RESUME_CAPTIVE"
        const val ACTION_REBUILD_TUN = "net.tsotchke.qveil.REBUILD_TUN"
        const val ACTION_RESTART_WHISPER = "net.tsotchke.qveil.RESTART_WHISPER"
        const val EXTRA_PRESET_ID = "preset_id"
        const val EXTRA_ONION_3HOP = "onion_3hop"
        const val WHISPER_NOTIF_CHANNEL_ID = "qveil_whisper_messages"
    }
}
