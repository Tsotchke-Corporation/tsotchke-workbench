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

/**
 * QVeilVpnService runs the bundled zero-CGO ARM64 Q-Veil Post-Quantum VPN engine
 * (libqveil_engine.so) natively in the foreground with RAM-only state, establishing
 * a system-wide Android VpnService interface bridged to Q-Veil's local dual-protocol
 * SOCKS5 + HTTP CONNECT proxy (127.0.0.1:1080) with routing-loop exclusion.
 */
class QVeilVpnService : VpnService() {
    private var engineProcess: Process? = null
    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpnInterface()
            stopEngine()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundNotification()
        startEngineIfNeeded()
        startVpnInterfaceIfConsented()
        return START_STICKY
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

    private fun startForegroundNotification() {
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
        val notif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
            .setContentTitle("Q-Veil Engine Running")
            .setContentText("Tap to connect Post-Quantum tunnel (HTTP/SOCKS5 proxy active)")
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
        stopVpnInterface()
        stopEngine()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
    }
}
