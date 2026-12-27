package net.tsotchke.qveil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean

/**
 * QVeilVpnService runs the bundled zero-CGO ARM64 Q-Veil Post-Quantum VPN engine
 * (libqveil_engine.so) natively in the foreground with RAM-only state. It monitors
 * http://127.0.0.1:9099/api/status and ONLY establishes the Android VpnService
 * interface (and OS VPN key icon) once an authenticated post-quantum circuit is live.
 */
class QVeilVpnService : VpnService() {
    private var engineProcess: Process? = null
    private var vpnInterface: ParcelFileDescriptor? = null
    private val monitoring = AtomicBoolean(false)
    private var lastConnected = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            monitoring.set(false)
            stopVpnInterface()
            stopEngine()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundNotification(false)
        startEngineIfNeeded()
        startCircuitMonitor()
        return START_STICKY
    }

    private fun startCircuitMonitor() {
        if (!monitoring.compareAndSet(false, true)) return
        Thread {
            while (monitoring.get()) {
                var connected = false
                try {
                    val conn = URL("http://127.0.0.1:9099/api/status").openConnection() as HttpURLConnection
                    conn.connectTimeout = 800
                    conn.readTimeout = 800
                    if (conn.responseCode == 200) {
                        val body = conn.inputStream.bufferedReader().use { it.readText() }
                        connected = body.contains("\"connected\":true") || body.contains("\"connected\": true")
                    }
                    conn.disconnect()
                } catch (_: Exception) {}

                if (connected) {
                    startVpnInterfaceIfConsented()
                } else {
                    stopVpnInterface()
                }
                if (connected != lastConnected) {
                    lastConnected = connected
                    startForegroundNotification(connected)
                }
                try {
                    Thread.sleep(1500)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }.start()
    }

    @Synchronized
    private fun startVpnInterfaceIfConsented() {
        if (vpnInterface != null) return
        if (VpnService.prepare(this) != null) return // User has not granted OS VPN permission yet
        try {
            val builder = Builder()
                .setSession("Q-Veil Post-Quantum VPN")
                .addAddress("10.77.0.2", 24)
                .addDnsServer("1.1.1.1")
                .setMtu(1400)
            try {
                // Exclude Q-Veil itself so libqveil_engine.so reaches relays directly without a routing loop
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {}
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", 1080))
            }
            vpnInterface = builder.establish()
        } catch (_: Exception) {}
    }

    @Synchronized
    private fun stopVpnInterface() {
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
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
        val title = if (connected) "Q-Veil VPN Protected" else "Q-Veil Engine Ready"
        val text = if (connected) "Post-Quantum tunnel active (127.0.0.1:1080)" else "Disconnected — tap to connect Post-Quantum tunnel"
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
        startForeground(1401, notif)
    }

    @Synchronized
    private fun startEngineIfNeeded() {
        val existing = engineProcess
        if (existing != null) {
            try {
                existing.exitValue()
            } catch (_: IllegalThreadStateException) {
                return // Still running
            }
        }
        val bin = File(applicationInfo.nativeLibraryDir, "libqveil_engine.so")
        if (!bin.exists()) return
        try {
            val pb = ProcessBuilder(bin.absolutePath, "-no-open", "-listen", "127.0.0.1:9099")
            pb.redirectErrorStream(true)
            engineProcess = pb.start()
        } catch (_: Exception) {}
    }

    @Synchronized
    private fun stopEngine() {
        try {
            engineProcess?.destroy()
        } catch (_: Exception) {}
        engineProcess = null
    }

    override fun onDestroy() {
        monitoring.set(false)
        stopVpnInterface()
        stopEngine()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
    }
}
