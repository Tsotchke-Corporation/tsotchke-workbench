package net.tsotchke.qveil

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build

/**
 * Automatically reconnects Q-Veil Post-Quantum VPN after device reboot when the user
 * has enabled "Auto-Connect on Boot" and previously granted OS VPN consent.
 */
class QVeilBootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!SplitTunnelStore.isAutoConnectOnBoot(context)) return
        if (VpnService.prepare(context) != null) return
        val svc = Intent(context, QVeilVpnService::class.java)
            .setAction(QVeilVpnService.ACTION_CONNECT)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(svc)
        } else {
            context.startService(svc)
        }
    }
}
