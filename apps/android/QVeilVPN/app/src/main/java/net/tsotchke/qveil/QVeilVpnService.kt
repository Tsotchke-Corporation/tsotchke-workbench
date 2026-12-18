package net.tsotchke.qveil

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import mobile.Mobile

/**
 * QVeilVpnService embeds the zero-CGO Go Q-Veil Post-Quantum VPN engine (qveil.aar)
 * inside Android with Anti-DPI TLS 1.3 Stealth + Zero-Lattice-SPOF PQC (HQC-256 + SLH-DSA).
 */
class QVeilVpnService : VpnService() {
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        val guardAddr = intent?.getStringExtra("guardAddr") ?: "cdn-us1.tsotchke.net:443"
        val exitAddr = intent?.getStringExtra("exitAddr") ?: "exit-ch1.tsotchke.net:9102"
        val stealth = intent?.getBooleanExtra("stealthEnabled", true) ?: true
        val sni = intent?.getStringExtra("stealthSNI") ?: "cdn-us1.tsotchke.net"
        val secret = intent?.getStringExtra("bridgeSecret") ?: ""
        val voucherJson = intent?.getStringExtra("voucherJSON") ?: ""

        Thread {
            try {
                if (stealth) {
                    Mobile.startStealthVPN("127.0.0.1:1080", guardAddr, sni, exitAddr, secret, voucherJson, false)
                } else {
                    Mobile.startDirectVPN("127.0.0.1:1080", guardAddr, exitAddr, true)
                }
                val builder = Builder()
                    .setSession("Q-Veil Post-Quantum VPN")
                    .setMtu(1380)
                    .addAddress("10.99.0.2", 24)
                    .addDnsServer("1.1.1.1")
                    .addRoute("0.0.0.0", 0)
                tunInterface = builder.establish()
            } catch (_: Exception) {
                stopTunnel()
            }
        }.start()
        return START_STICKY
    }

    private fun stopTunnel() {
        try { Mobile.stopVPN() } catch (_: Exception) {}
        try { tunInterface?.close() } catch (_: Exception) {}
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
    }
}
