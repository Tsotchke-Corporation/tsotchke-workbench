package net.tsotchke.qveil

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Native Android Quick Settings Tile so users can toggle Q-Veil Post-Quantum VPN
 * in 1 tap from the notification shade without opening the app.
 */
class QVeilTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val s = QVeilStateBus.current()
        if (s.connected || s.connecting) {
            val i = Intent(this, QVeilVpnService::class.java)
                .setAction(QVeilVpnService.ACTION_DISCONNECT)
            startServiceCompat(i)
        } else {
            if (VpnService.prepare(this) != null) {
                val launch = Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        android.app.PendingIntent.getActivity(
                            this, 0, launch,
                            android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                        )
                    )
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(launch)
                }
                return
            }
            val i = Intent(this, QVeilVpnService::class.java)
                .setAction(QVeilVpnService.ACTION_CONNECT)
            startServiceCompat(i)
        }
        refreshTile()
    }

    private fun startServiceCompat(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val s = QVeilStateBus.current()
        tile.label = "Q-Veil VPN"
        tile.state = when {
            s.connected -> Tile.STATE_ACTIVE
            s.connecting -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                s.captivePausedUntilMs > System.currentTimeMillis() -> "Paused (Wi-Fi)"
                s.connected && s.guardLabel.isNotBlank() && s.exitLabel.isNotBlank() ->
                    "${s.guardLabel} -> ${s.exitLabel}"
                s.connected -> "Protected"
                s.connecting -> "Connecting..."
                else -> "Disconnected"
            }
        }
        tile.updateTile()
    }
}
