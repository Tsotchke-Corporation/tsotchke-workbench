package net.tsotchke.qveil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import java.io.File

/**
 * QVeilVpnService runs the bundled zero-CGO ARM64 Q-Veil Post-Quantum VPN engine
 * (libqveil_engine.so) natively in the foreground with RAM-only state and zero browser dependency.
 */
class QVeilVpnService : VpnService() {
    private var engineProcess: Process? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEngine()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundNotification()
        startEngineIfNeeded()
        return START_STICKY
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
            .setContentTitle("Q-Veil VPN Active")
            .setContentText("Zero-Lattice-SPOF Post-Quantum Engine Running")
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
        stopEngine()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
    }
}
