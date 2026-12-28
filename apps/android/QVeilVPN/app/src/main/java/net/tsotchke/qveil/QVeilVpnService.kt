package net.tsotchke.qveil

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * QVeilVpnService runs the bundled zero-CGO ARM64 Q-Veil Post-Quantum VPN engine
 * (libqveil_engine.so) natively in the foreground with RAM-only state. It monitors
 * http://127.0.0.1:9099/api/status and ONLY establishes the Android VpnService
 * interface (and OS VPN key icon) once an authenticated post-quantum circuit is live,
 * then pumps all-app IPv4 Layer-3 packets bidirectionally over /api/tun/stream.
 */
class QVeilVpnService : VpnService() {
    private var engineProcess: Process? = null
    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunSocket: Socket? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkId: String? = null
    private val monitoring = AtomicBoolean(false)
    private val pumping = AtomicBoolean(false)
    private var lastConnected = false
    private val tunSecret: String by lazy {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        bytes.joinToString("") { "%02x".format(it) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            monitoring.set(false)
            unregisterNetworkMigrationCallback()
            stopVpnInterface()
            stopEngine()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        startForegroundNotification(false)
        startEngineIfNeeded()
        startCircuitMonitor()
        registerNetworkMigrationCallback()
        return START_STICKY
    }

    override fun onRevoke() {
        monitoring.set(false)
        unregisterNetworkMigrationCallback()
        stopVpnInterface()
        super.onRevoke()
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
                            val conn = URL("http://127.0.0.1:9099/api/network/migrate").openConnection() as HttpURLConnection
                            conn.requestMethod = "POST"
                            conn.connectTimeout = 2000
                            conn.readTimeout = 4000
                            conn.setRequestProperty("X-QVeil-Tun-Secret", tunSecret)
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

    private fun startCircuitMonitor() {
        if (!monitoring.compareAndSet(false, true)) return
        Thread {
            while (monitoring.get()) {
                var connected = false
                var userDisconnected = false
                try {
                    val conn = URL("http://127.0.0.1:9099/api/status").openConnection() as HttpURLConnection
                    conn.connectTimeout = 800
                    conn.readTimeout = 800
                    if (conn.responseCode == 200) {
                        val body = conn.inputStream.bufferedReader().use { it.readText() }
                        connected = body.contains("\"connected\":true") || body.contains("\"connected\": true")
                        userDisconnected = body.contains("\"userDisconnected\":true") || body.contains("\"userDisconnected\": true")
                    }
                    conn.disconnect()
                } catch (_: Exception) {}

                if (connected) {
                    startVpnInterfaceIfConsented()
                    val pfd = vpnInterface
                    if (pfd != null && !pumping.get()) {
                        startL3TunPump(pfd)
                    }
                } else if (userDisconnected) {
                    // User explicitly tapped Disconnect: tear down tun0 immediately so normal
                    // Wi-Fi/5G internet is restored while keeping fail-closed kill switch on drops.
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
                .addAddress("10.77.0.2", 32) // Host /32 address (Mullvad TalpidVpnService pattern)
                .addRoute("0.0.0.0", 0)
                // Do NOT add fd77::2 / ::/0 while the tunnel is IPv4-only:
                // On Android VpnService, omitting IPv6 routes & allowFamily(AF_INET6) blocks IPv6
                // fail-closed (ZERO IPv6 leak) while returning instant ENETUNREACH so dual-stack
                // apps like Signal, WhatsApp, and browsers connect immediately over IPv4 without
                // hanging on blackholed AAAA/IPv6 SYNs!
                .setBlocking(true) // Blocking Java FileInputStream: 0 idle CPU wakeups + 0us packet latency!
                .setMtu(1280) // Fits 3x per 4008B Q-Veil cell + fits in RFC 9221 QUIC DATAGRAM
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // Prevent Android from falsely treating the VPN as a metered cellular network
                // (which otherwise throttles background sync, Play Store, and media apps).
                builder.setMetered(false)
            }
            // Google Issue #337961996: never establish a TUN with 0 valid DNS servers or apps
            // may leak DNS to the underlying network; fall back to TEST-NET-1 dummy if needed.
            var dnsAdded = 0
            for (dns in listOf("1.1.1.1", "1.0.0.1")) {
                try {
                    builder.addDnsServer(dns)
                    dnsAdded++
                } catch (_: Exception) {}
            }
            if (dnsAdded == 0) {
                try {
                    builder.addDnsServer("192.0.2.1")
                } catch (_: Exception) {}
            }
            try {
                // Exclude Q-Veil itself so libqveil_engine.so reaches relays directly without a routing loop
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {}
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                // Preserve local LAN, Bluetooth PAN (192.168.44.0/24), Android Auto & mDNS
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
            val pfd = builder.establish() ?: return
            vpnInterface = pfd
            startL3TunPump(pfd)
        } catch (_: Exception) {}
    }

    private fun startL3TunPump(pfd: ParcelFileDescriptor) {
        if (!pumping.compareAndSet(false, true)) return
        Thread {
            var sock: Socket? = null
            try {
                sock = Socket("127.0.0.1", 9099)
                sock.tcpNoDelay = true
                tunSocket = sock
                val rawOut = sock.getOutputStream()
                val req = "GET /api/tun/stream HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:9099\r\n" +
                    "X-QVeil-Tun-Secret: $tunSecret\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Upgrade: qveil-l3-tun\r\n\r\n"
                rawOut.write(req.toByteArray(Charsets.US_ASCII))
                rawOut.flush()

                val rawIn = sock.getInputStream()
                // Read HTTP/1.1 101 response header up to \r\n\r\n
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
                val sockIn = DataInputStream(BufferedInputStream(rawIn, 65536))

                // Downlink thread: /api/tun/stream -> Android TUN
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

                // Uplink loop: Android TUN -> /api/tun/stream
                // Coalesce 2-byte length prefix + IPv4 packet into ONE socket write() syscall.
                // IPv6 gets an instant RFC 4443 ICMPv6 Administratively Prohibited reply so
                // Play Services / FIDO2 Passkey caBLE falls back to IPv4 in <1ms with zero leak.
                val txFrame = ByteArray(2050)
                var emptyReads = 0
                while (pumping.get()) {
                    val n = tunIn.read(txFrame, 2, 2048)
                    if (n < 0) break
                    if (n == 0) {
                        emptyReads++
                        if (emptyReads < 32) {
                            Thread.yield()
                        } else {
                            Thread.sleep(1)
                        }
                        continue
                    }
                    emptyReads = 0
                    val ver = (txFrame[2].toInt() ushr 4) and 0x0F
                    if (ver == 6 && n >= 40) {
                        val v6Slice = txFrame.copyOfRange(2, 2 + n)
                        val reject = buildIcmpv6AdminProhibited(v6Slice, n)
                        if (reject != null) {
                            synchronized(tunOutLock) {
                                try { tunOut.write(reject) } catch (_: Exception) {}
                            }
                        }
                        continue
                    }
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

    @Synchronized
    private fun stopVpnInterface() {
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
        val title = if (connected) "Q-Veil VPN Protected (All-App L3)" else "Q-Veil Engine Ready"
        val text = if (connected) "Post-Quantum tunnel active (0.0.0.0/0 L3 + SOCKS5)" else "Disconnected — tap to connect Post-Quantum tunnel"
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
            pb.environment()["QVEIL_TUN_SECRET"] = tunSecret
            pb.environment()["SSL_CERT_DIR"] = "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts"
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

    /**
     * Builds an RFC 4443 ICMPv6 Destination Unreachable (Type 1, Code 1: Administratively Prohibited)
     * packet in response to an outbound IPv6 packet so Android apps (including Google Play Services
     * FIDO2/Passkey caBLE) immediately fall back to IPv4 over Q-Veil with zero IPv6 leak.
     */
    private fun buildIcmpv6AdminProhibited(orig: ByteArray, origLen: Int): ByteArray? {
        if (origLen < 40) return null
        // Never reply to multicast destinations (ff00::/8) or ICMPv6 error messages (RFC 4443 §2.4)
        if ((orig[24].toInt() and 0xFF) == 0xFF) return null
        val nextHdr = orig[6].toInt() and 0xFF
        if (nextHdr == 58 && origLen >= 41 && (orig[40].toInt() and 0xFF) < 128) return null

        val quotedLen = minOf(origLen, 1232) // 40 IPv6 + 8 ICMPv6 + 1232 = 1280 RFC 8200 min MTU
        val icmpLen = 8 + quotedLen
        val pkt = ByteArray(40 + icmpLen)

        // IPv6 header
        pkt[0] = 0x60.toByte()
        pkt[4] = ((icmpLen ushr 8) and 0xFF).toByte()
        pkt[5] = (icmpLen and 0xFF).toByte()
        pkt[6] = 58.toByte() // Next Header = ICMPv6
        pkt[7] = 64.toByte() // Hop Limit

        // Source = fd77::1 (local TUN gateway)
        pkt[8] = 0xFD.toByte()
        pkt[9] = 0x77.toByte()
        pkt[23] = 0x01.toByte()

        // Destination = original packet's source IPv6 address (bytes 8..23)
        System.arraycopy(orig, 8, pkt, 24, 16)

        // ICMPv6 header: Type 1 (Dest Unreachable), Code 1 (Admin Prohibited), checksum @ 42..43
        pkt[40] = 1.toByte()
        pkt[41] = 1.toByte()
        System.arraycopy(orig, 0, pkt, 48, quotedLen)

        // Compute RFC 4443 ICMPv6 checksum over IPv6 pseudo-header + ICMPv6 message
        var sum = 0L
        // Pseudo-header: src (8..23) + dst (24..39)
        var i = 8
        while (i < 40) {
            sum += (((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        // Pseudo-header: upper-layer packet length + next header (58)
        sum += icmpLen.toLong()
        sum += 58L
        // ICMPv6 payload (40 .. 40+icmpLen-1)
        i = 40
        val end = 40 + icmpLen
        while (i + 1 < end) {
            sum += (((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        val csum = (sum.inv() and 0xFFFFL).toInt()
        pkt[42] = ((csum ushr 8) and 0xFF).toByte()
        pkt[43] = (csum and 0xFF).toByte()
        return pkt
    }

    override fun onDestroy() {
        monitoring.set(false)
        unregisterNetworkMigrationCallback()
        stopVpnInterface()
        stopEngine()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "net.tsotchke.qveil.START"
        const val ACTION_STOP = "net.tsotchke.qveil.STOP"
    }
}
