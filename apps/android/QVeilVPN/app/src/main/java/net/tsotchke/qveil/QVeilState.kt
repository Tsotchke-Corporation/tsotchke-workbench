package net.tsotchke.qveil

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.URL
import java.security.SecureRandom

enum class CircuitPreset(
    val id: String,
    val label: String,
    val subtitle: String,
    val preferGuard: String,
    val preferExit: String,
    val guardCoord: Pair<Float, Float>,
    val exitCoord: Pair<Float, Float>
) {
    FASTEST_AUTO("auto", "Fastest Auto", "Parallel RTT-probed 2-hop", "", "", 0.28f to 0.33f, 0.28f to 0.36f),
    US_NY("us_ny", "New York (US East)", "Montreal Guard -> New York Exit", "CA", "US-NY", 0.28f to 0.33f, 0.28f to 0.36f),
    US_WEST("us_west", "San Jose (US West)", "Montreal Guard -> San Jose Exit", "CA", "US-WEST", 0.28f to 0.33f, 0.15f to 0.38f),
    SWEDEN_STOCKHOLM("se_sto", "Stockholm (Sweden)", "New York Guard -> Stockholm Exit", "US-NY", "SE", 0.28f to 0.36f, 0.53f to 0.23f),
    SWISS_PRIVACY("se_ch", "Zurich (Switzerland)", "Stockholm Guard -> Zurich Exit", "SE", "CH", 0.53f to 0.23f, 0.50f to 0.34f),
    NETHERLANDS("nl_ams", "Amsterdam (NL)", "New York Guard -> Amsterdam Exit", "US-NY", "NL", 0.28f to 0.36f, 0.49f to 0.30f),
    CANADA_MONTREAL("ca_ymq", "Montreal (Canada)", "New York Guard -> Montreal Exit", "US-NY", "CA", 0.28f to 0.36f, 0.28f to 0.33f),
    JAPAN_TOKYO("jp_tyo", "Tokyo (Japan)", "San Jose Guard -> Tokyo Exit", "US-WEST", "JP", 0.15f to 0.38f, 0.85f to 0.38f);

    companion object {
        fun fromId(id: String?): CircuitPreset =
            entries.firstOrNull { it.id == id } ?: FASTEST_AUTO
    }
}

enum class DnsProfile(
    val id: String,
    val label: String,
    val subtitle: String,
    val servers: List<String>
) {
    STANDARD("standard", "Standard Privacy DNS", "Cloudflare 1.1.1.1 / 1.0.0.1 (Fastest)", listOf("1.1.1.1", "1.0.0.1")),
    AD_TRACKER_BLOCK("adblock", "Block Ads & Trackers", "AdGuard + Mullvad DNS-level filtering", listOf("94.140.14.14", "194.242.2.3")),
    MALWARE_BLOCK("malware", "Block Malware & Phishing", "Cloudflare Security 1.1.1.2 / 1.0.0.2", listOf("1.1.1.2", "1.0.0.2")),
    CUSTOM("custom", "Custom DNS Server", "Specify your own IPv4 resolver", emptyList());

    companion object {
        fun fromId(id: String?): DnsProfile =
            entries.firstOrNull { it.id == id } ?: STANDARD
    }
}

data class PrivacyAuditResult(
    val running: Boolean = false,
    val exitIp: String? = null,
    val ipv6Blocked: Boolean? = null,
    val signalOk: Boolean? = null,
    val summary: String = "Tap to run live leak & reachability proof"
)

data class WalletSummary(
    val loaded: Boolean = false,
    val totalVouchers: Int = 0,
    val unusedVouchers: Int = 0,
    val creditsBalance: Long = 0L,
    val message: String? = null
)

data class QVeilUiState(
    val engineReady: Boolean = false,
    val whisperReady: Boolean = false,
    val whisperGeneration: Long = 0L,
    val whisperViaVpn: Boolean = false,
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val reconnecting: Boolean = false,
    val captivePausedUntilMs: Long = 0L,
    val preset: CircuitPreset = CircuitPreset.FASTEST_AUTO,
    val dnsProfile: DnsProfile = DnsProfile.STANDARD,
    val customDns: String = "",
    val daitaStealth: Boolean = false,
    val onion3Hop: Boolean = false,
    val autoConnectOnBoot: Boolean = false,
    val guardLabel: String = "",
    val exitLabel: String = "",
    val guardAsn: Long = 0L,
    val exitAsn: Long = 0L,
    val exitIp: String = "",
    val udpFastPathActive: Boolean = false,
    val protocol: String = "QIP-01/QVEIL-GO-V1",
    val tunActive: Boolean = false,
    val tunTxPkts: Long = 0L,
    val tunRxPkts: Long = 0L,
    val tunTxBytes: Long = 0L,
    val tunRxBytes: Long = 0L,
    val downMbps: Float = 0f,
    val upMbps: Float = 0f,
    val speedHistory: List<Float> = List(24) { 0f },
    val spqrRekeys: Long = 0L,
    val uptimeSeconds: Long = 0L,
    val lastError: String? = null,
    val excludedCount: Int = 0,
    val relayRttMs: Map<String, Long> = emptyMap(),
    val audit: PrivacyAuditResult = PrivacyAuditResult(),
    val wallet: WalletSummary = WalletSummary()
)

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val excluded: Boolean,
    val icon: Bitmap?
)

object QVeilStateBus {
    private val secureRandom = SecureRandom()

    fun generateRandomHexToken(byteCount: Int = 32): String {
        val bytes = ByteArray(byteCount)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    val authToken: String by lazy { generateRandomHexToken(32) }

    val tunSecret: String by lazy { generateRandomHexToken(32) }

    @Volatile
    var whisperToken: String = generateRandomHexToken(32)
        private set

    fun rotateWhisperToken(): String {
        val fresh = generateRandomHexToken(32)
        whisperToken = fresh
        return fresh
    }

    fun allSecrets(): List<String> = listOf(authToken, tunSecret, whisperToken)

    val engineLogBuffer = BoundedLogRingBuffer(maxLines = 200)
    val whisperLogBuffer = BoundedLogRingBuffer(maxLines = 200)

    private val _state = MutableStateFlow(QVeilUiState())
    val state: StateFlow<QVeilUiState> = _state.asStateFlow()

    fun update(transform: (QVeilUiState) -> QVeilUiState) {
        _state.value = transform(_state.value)
    }

    fun current(): QVeilUiState = _state.value
}

object SplitTunnelStore {
    private const val PREFS_NAME = "qveil_native_prefs"
    private const val KEY_EXCLUDED = "split_excluded_pkgs"
    private const val KEY_PRESET = "circuit_preset"
    private const val KEY_DNS_PROFILE = "dns_profile"
    private const val KEY_CUSTOM_DNS = "custom_dns"
    private const val KEY_DAITA_STEALTH = "daita_stealth"
    private const val KEY_ONION_3HOP = "onion_3hop"
    private const val KEY_STEALTH3HOP_GUARD = "stealth3hop_guard"
    private const val KEY_STEALTH3HOP_MIDDLE = "stealth3hop_middle"
    private const val KEY_STEALTH3HOP_EXIT = "stealth3hop_exit"
    private const val KEY_STEALTH3HOP_SNI = "stealth3hop_sni"
    private const val KEY_STEALTH3HOP_SECRET = "stealth3hop_secret"
    private const val KEY_AUTO_BOOT = "auto_connect_boot"
    private const val KEY_DESIRED_CONNECTED = "desired_connected"

    fun getExcludedPackages(context: Context): Set<String> =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getStringSet(KEY_EXCLUDED, emptySet())?.toSet() ?: emptySet()

    fun setPackageExcluded(context: Context, packageName: String, excluded: Boolean): Set<String> {
        val current = getExcludedPackages(context).toMutableSet()
        if (excluded) current.add(packageName) else current.remove(packageName)
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putStringSet(KEY_EXCLUDED, current).apply()
        QVeilStateBus.update { it.copy(excludedCount = current.size) }
        return current
    }

    fun getSelectedPreset(context: Context): CircuitPreset =
        CircuitPreset.fromId(
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_PRESET, CircuitPreset.FASTEST_AUTO.id)
        )

    fun setSelectedPreset(context: Context, preset: CircuitPreset) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_PRESET, preset.id).apply()
        QVeilStateBus.update { it.copy(preset = preset) }
    }

    fun getDnsProfile(context: Context): DnsProfile =
        DnsProfile.fromId(
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_DNS_PROFILE, DnsProfile.STANDARD.id)
        )

    fun setDnsProfile(context: Context, profile: DnsProfile) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_DNS_PROFILE, profile.id).apply()
        QVeilStateBus.update { it.copy(dnsProfile = profile) }
    }

    fun getCustomDns(context: Context): String =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_CUSTOM_DNS, "") ?: ""

    fun setCustomDns(context: Context, ip: String) {
        val clean = ip.trim()
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putString(KEY_CUSTOM_DNS, clean).apply()
        QVeilStateBus.update { it.copy(customDns = clean) }
    }

    fun isDaitaStealth(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_DAITA_STEALTH, false)

    fun setDaitaStealth(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_DAITA_STEALTH, enabled).apply()
        QVeilStateBus.update { it.copy(daitaStealth = enabled) }
    }

    fun isOnion3Hop(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_ONION_3HOP, false)

    fun setOnion3Hop(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_ONION_3HOP, enabled).apply()
        QVeilStateBus.update { it.copy(onion3Hop = enabled) }
    }

    data class Stealth3HopConfig(
        val guardAddr: String,
        val middleAddr: String,
        val exitAddr: String,
        val serverName: String,
        val bridgeSecret: String
    )

    fun getStealth3HopConfig(context: Context): Stealth3HopConfig? {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val guard = prefs.getString(KEY_STEALTH3HOP_GUARD, "")?.trim().orEmpty()
        val middle = prefs.getString(KEY_STEALTH3HOP_MIDDLE, "")?.trim().orEmpty()
        val exit = prefs.getString(KEY_STEALTH3HOP_EXIT, "")?.trim().orEmpty()
        if (guard.isEmpty() || middle.isEmpty() || exit.isEmpty()) return null
        val sni = prefs.getString(KEY_STEALTH3HOP_SNI, "cloudflare.com")?.trim().orEmpty().ifEmpty { "cloudflare.com" }
        val secret = prefs.getString(KEY_STEALTH3HOP_SECRET, "")?.trim().orEmpty()
        return Stealth3HopConfig(guard, middle, exit, sni, secret)
    }

    fun isAutoConnectOnBoot(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_AUTO_BOOT, false)

    fun setAutoConnectOnBoot(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_AUTO_BOOT, enabled).apply()
        QVeilStateBus.update { it.copy(autoConnectOnBoot = enabled) }
    }

    fun isDesiredConnected(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_DESIRED_CONNECTED, false)

    fun setDesiredConnected(context: Context, connected: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putBoolean(KEY_DESIRED_CONNECTED, connected).apply()
    }

    fun resolveActiveDnsServers(context: Context): List<String> {
        val profile = getDnsProfile(context)
        if (profile == DnsProfile.CUSTOM) {
            val custom = getCustomDns(context)
            if (isValidIPv4(custom)) return listOf(custom, "1.1.1.1")
            return DnsProfile.STANDARD.servers
        }
        return profile.servers
    }

    fun isValidIPv4(ip: String): Boolean {
        if (ip.isBlank()) return false
        return try {
            val parts = ip.split(".")
            parts.size == 4 && parts.all { it.toIntOrNull() in 0..255 }
        } catch (_: Exception) {
            false
        }
    }

    private fun drawableToBitmap(drawable: Drawable): Bitmap? {
        return try {
            if (drawable is BitmapDrawable && drawable.bitmap != null) {
                Bitmap.createScaledBitmap(drawable.bitmap, 72, 72, true)
            } else {
                val bmp = Bitmap.createBitmap(72, 72, Bitmap.Config.ARGB_8888)
                val canvas = Canvas(bmp)
                drawable.setBounds(0, 0, canvas.width, canvas.height)
                drawable.draw(canvas)
                bmp
            }
        } catch (_: Exception) {
            null
        }
    }

    fun loadLaunchableApps(context: Context): List<InstalledAppItem> {
        val pm = context.packageManager
        val excluded = getExcludedPackages(context)
        val intent = Intent(Intent.ACTION_MAIN, null).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
        val seen = HashSet<String>()
        val items = ArrayList<InstalledAppItem>(resolved.size)
        for (ri in resolved) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == context.packageName || !seen.add(pkg)) continue
            val label = ri.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
            val icon = try { drawableToBitmap(ri.loadIcon(pm)) } catch (_: Exception) { null }
            items.add(InstalledAppItem(pkg, label, excluded.contains(pkg), icon))
        }
        return items.sortedWith(compareByDescending<InstalledAppItem> { it.excluded }.thenBy { it.label.lowercase() })
    }
}

object QVeilEngineClient {
    const val ENGINE_PORT = BuildConfig.ENGINE_PORT
    const val WHISPER_PORT = BuildConfig.WHISPER_PORT
    const val SOCKS5_PORT = BuildConfig.SOCKS5_PORT
    private val BASE = "http://127.0.0.1:$ENGINE_PORT"
    val DEFAULT_ENGINE_SOCKS5 = "127.0.0.1:$SOCKS5_PORT"
    val WHISPER_URL = "http://127.0.0.1:$WHISPER_PORT/"
    const val MAINNET_AUTHORITY_ID = "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"

    fun whisperBootstrapUrl(token: String = QVeilStateBus.whisperToken): String =
        "http://127.0.0.1:$WHISPER_PORT/?token=$token"

    fun fetchStatus(): JSONObject? = getJson("$BASE/api/status", 900)

    fun isWhisperReady(): Boolean {
        val tok = QVeilStateBus.whisperToken
        val profileStatus = probeHttpStatus(
            url = "http://127.0.0.1:$WHISPER_PORT/api/whisper/profile",
            timeoutMs = 900,
            token = tok,
            followRedirects = false
        )
        if (profileStatus == 200) return true
        if (profileStatus == 401 || profileStatus == 403) {
            val bootstrapStatus = probeHttpStatus(
                url = whisperBootstrapUrl(tok),
                timeoutMs = 900,
                token = tok,
                followRedirects = false
            )
            return bootstrapStatus == 200 || bootstrapStatus == 302 || bootstrapStatus == 303 || bootstrapStatus == 307
        }
        return false
    }

    fun fetchRelayRttMs(): Map<String, Long> {
        val json = getJson("$BASE/api/directory/relays", 6000) ?: return emptyMap()
        val arr = json.optJSONArray("relays") ?: return emptyMap()
        val out = HashMap<String, Long>()
        for (i in 0 until arr.length()) {
            val item = arr.optJSONObject(i) ?: continue
            val j = item.optString("jurisdiction", "")
            val ms = item.optLong("rttMs", -1L)
            if (j.isNotBlank() && ms > 0L) {
                val prev = out[j]
                if (prev == null || ms < prev) out[j] = ms
            }
        }
        return out
    }

    fun fetchWalletStatus(): WalletSummary {
        val w = getJson("$BASE/api/wallet/status", 1500)
        val c = getJson("$BASE/api/credits/status", 1500)
        val avail = w?.optInt("available", 0) ?: 0
        return WalletSummary(
            loaded = w != null || c != null,
            totalVouchers = avail,
            unusedVouchers = avail,
            creditsBalance = c?.optLong("balanceMicrocredits", 0L) ?: 0L
        )
    }

    fun importVoucherJson(rawJson: String): Pair<Boolean, String> {
        return try {
            val trimmed = rawJson.trim()
            val bodyStr = when {
                trimmed.startsWith("[") -> "{\"vouchers\":$trimmed}"
                trimmed.contains("\"vouchers\"") -> trimmed
                else -> "{\"vouchers\":[$trimmed]}"
            }
            val conn = URL("$BASE/api/wallet/import").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 3000
            conn.readTimeout = 5000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(bodyStr.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            } catch (_: Exception) { "" }
            conn.disconnect()
            if (code in 200..299) true to "Anonymous pass imported to encrypted wallet"
            else false to (body.trim().ifEmpty { "Import failed (HTTP $code)" })
        } catch (e: Exception) {
            false to (e.message ?: "Import error")
        }
    }

    fun exportEncryptedVault(passphrase: String): Pair<String?, String> {
        if (passphrase.length < 8) return null to "Passphrase must be at least 8 characters"
        return try {
            val wJson = getJson("$BASE/api/wallet/vouchers", 3000)
                ?: return null to "Wallet unavailable"
            val vouchers = wJson.optJSONArray("vouchers")
            if (vouchers == null || vouchers.length() == 0) {
                return null to "No unused passes in wallet to back up"
            }
            val payload = JSONObject()
                .put("vouchers", vouchers)
                .put("passphrase", passphrase)
            val conn = URL("$BASE/api/vault/export").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4000
            conn.readTimeout = 8000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            conn.disconnect()
            if (code in 200..299) {
                val obj = JSONObject(body)
                val blob = obj.optString("blob", "")
                val count = obj.optInt("count", vouchers.length())
                if (blob.isNotBlank()) "QVEIL-VAULT-V1:$blob" to "Encrypted $count passes copied to clipboard!"
                else null to "Vault export returned empty blob"
            } else {
                null to (body.trim().ifEmpty { "Vault export failed (HTTP $code)" })
            }
        } catch (e: Exception) {
            null to (e.message ?: "Vault export error")
        }
    }

    fun importEncryptedVault(rawBlob: String, passphrase: String): Pair<Boolean, String> {
        val cleanBlob = rawBlob.trim().removePrefix("QVEIL-VAULT-V1:").trim()
        if (cleanBlob.isBlank()) return false to "Paste an encrypted vault backup first"
        if (passphrase.isBlank()) return false to "Enter the vault passphrase"
        return try {
            val payload = JSONObject()
                .put("blob", cleanBlob)
                .put("passphrase", passphrase)
            val conn = URL("$BASE/api/vault/import").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4000
            conn.readTimeout = 8000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            conn.disconnect()
            if (code !in 200..299) {
                return false to (body.trim().ifEmpty { "Wrong passphrase or corrupt vault (HTTP $code)" })
            }
            val obj = JSONObject(body)
            val vouchers = obj.optJSONArray("vouchers") ?: return false to "Vault contained no passes"
            val impPayload = JSONObject().put("vouchers", vouchers)
            val impConn = URL("$BASE/api/wallet/import").openConnection() as HttpURLConnection
            impConn.requestMethod = "POST"
            impConn.connectTimeout = 4000
            impConn.readTimeout = 8000
            impConn.doOutput = true
            impConn.setRequestProperty("Content-Type", "application/json")
            impConn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            impConn.outputStream.use { it.write(impPayload.toString().toByteArray(Charsets.UTF_8)) }
            val impCode = impConn.responseCode
            val impBody = (if (impCode in 200..299) impConn.inputStream else impConn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            impConn.disconnect()
            if (impCode in 200..299) {
                val impObj = JSONObject(impBody)
                val added = impObj.optInt("added", vouchers.length())
                true to "Restored $added anonymous passes from encrypted vault!"
            } else {
                false to (impBody.trim().ifEmpty { "Wallet import failed (HTTP $impCode)" })
            }
        } catch (e: Exception) {
            false to (e.message ?: "Vault import error")
        }
    }

    fun connect(preset: CircuitPreset, daitaStealth: Boolean, onion3Hop: Boolean = false): Pair<Boolean, String?> {
        return try {
            val payload = JSONObject().apply {
                put("mode", "auto")
                put("issuerUrl", "https://vpn.tsotchke.net")
                put("authorityId", MAINNET_AUTHORITY_ID)
                put("preferGuard", preset.preferGuard)
                put("preferExit", preset.preferExit)
                put("socksListen", DEFAULT_ENGINE_SOCKS5)
                put("padCells", true)
                put("daitaMs", if (daitaStealth) 120 else 0)
                put("onion3Hop", onion3Hop)
            }
            val conn = URL("$BASE/api/connect").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4000
            conn.readTimeout = 20000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            } catch (_: Exception) { "" }
            conn.disconnect()
            if (code in 200..299) true to null else false to (body.trim().ifEmpty { "HTTP $code" })
        } catch (e: Exception) {
            false to (e.message ?: "Connection failed")
        }
    }

    fun activateSubscription(uriOrKey: String): Pair<Boolean, String> {
        return try {
            val trimmed = uriOrKey.trim()
            val payload = if (trimmed.startsWith("qveil://", ignoreCase = true)) {
                JSONObject().put("uri", trimmed)
            } else {
                JSONObject().put("accessKey", trimmed)
            }
            val conn = URL("$BASE/api/activate").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4000
            conn.readTimeout = 20000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            } catch (_: Exception) { "" }
            conn.disconnect()
            if (code in 200..299) {
                val obj = JSONObject(body)
                val tier = obj.optString("tier", "active")
                val minted = obj.optInt("minted", 0)
                true to "Subscription activated ($tier) • $minted unlinkable passes minted"
            } else {
                false to (body.trim().ifEmpty { "Activation failed (HTTP $code)" })
            }
        } catch (e: Exception) {
            false to (e.message ?: "Activation error")
        }
    }

    fun addCustomServer(nodeUri: String): Pair<Boolean, String> {
        return try {
            val payload = JSONObject().put("uri", nodeUri.trim())
            val conn = URL("$BASE/api/custom-servers").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 4000
            conn.readTimeout = 8000
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = try {
                (if (code in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader()?.use { it.readText() } ?: ""
            } catch (_: Exception) { "" }
            conn.disconnect()
            if (code in 200..299) true to "BYO Q-Veil node saved and pinned"
            else false to (body.trim().ifEmpty { "Add server failed (HTTP $code)" })
        } catch (e: Exception) {
            false to (e.message ?: "Add server error")
        }
    }

    fun disconnect(): Boolean = postEmpty("$BASE/api/disconnect")
    fun rekey(): Boolean = postEmpty("$BASE/api/rekey")

    fun startStripeCheckout(planId: String = "vpn_monthly"): Pair<String?, String?> {
        return try {
            val payload = JSONObject().put("issuerUrl", "https://vpn.tsotchke.net").put("planId", planId)
            val conn = URL("$BASE/api/wallet/stripe-checkout").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.connectTimeout = 5000
            conn.readTimeout = 15000
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            conn.disconnect()
            if (code in 200..299) {
                val obj = JSONObject(body)
                obj.optString("sessionId", "").takeIf { it.isNotBlank() } to
                    obj.optString("url", "").takeIf { it.isNotBlank() }
            } else {
                null to null
            }
        } catch (_: Exception) {
            null to null
        }
    }

    fun mintStripeSession(sessionId: String): Pair<Boolean, Int> {
        return try {
            val payload = JSONObject()
                .put("issuerUrl", "https://vpn.tsotchke.net")
                .put("sessionId", sessionId)
            val conn = URL("$BASE/api/wallet/mint-stripe").openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.doOutput = true
            conn.connectTimeout = 5000
            conn.readTimeout = 25000
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            conn.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)
                ?.bufferedReader()?.use { it.readText() } ?: ""
            conn.disconnect()
            if (code in 200..299) {
                val obj = JSONObject(body)
                obj.optBoolean("paid", false) to obj.optInt("minted", 0)
            } else {
                false to 0
            }
        } catch (_: Exception) {
            false to 0
        }
    }

    fun fetchPublicExitIp(): String? {
        // Query Go engine's in-tunnel /api/audit (uses vpn.DialStream) so the excluded
        // Android app UID NEVER leaks or displays the raw ISP IP!
        val audit = getJson("$BASE/api/audit", 7000) ?: return null
        return audit.optString("exitIp", "").takeIf { it.isNotBlank() && it.length <= 45 }
    }

    fun runLivePrivacyAudit(): PrivacyAuditResult {
        val audit = getJson("$BASE/api/audit", 8000)
        if (audit == null || !audit.optBoolean("connected", false)) {
            return PrivacyAuditResult(
                running = false,
                summary = "Connect Q-Veil first to run live in-tunnel audit"
            )
        }
        val ip = audit.optString("exitIp", "").takeIf { it.isNotBlank() }
        val signalOk = audit.optBoolean("signalOk", false)
        val ipv6Blocked = !audit.optBoolean("ipv6Leak", false)
        val summary = when {
            ip != null && ipv6Blocked && signalOk -> "In-Tunnel Verified • Exit $ip • Zero IPv6 leak • Signal OK"
            ip != null && ipv6Blocked -> "In-Tunnel Verified • Exit $ip • Zero IPv6 leak"
            else -> "Tunnel active • Audit probe timed out"
        }
        return PrivacyAuditResult(
            running = false,
            exitIp = ip,
            ipv6Blocked = ipv6Blocked,
            signalOk = signalOk,
            summary = summary
        )
    }

    private fun probeHttpStatus(
        url: String,
        timeoutMs: Int,
        token: String? = null,
        followRedirects: Boolean = true
    ): Int {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = followRedirects
                if (!token.isNullOrBlank()) {
                    setRequestProperty("X-QVeil-Token", token)
                }
            }
            conn.responseCode
        } catch (_: Exception) {
            -1
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    private fun getJson(url: String, timeoutMs: Int): JSONObject? {
        return try {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            val body = if (conn.responseCode == 200) conn.inputStream.bufferedReader().use { it.readText() } else null
            conn.disconnect()
            if (body != null) JSONObject(body) else null
        } catch (_: Exception) {
            null
        }
    }

    private fun postEmpty(url: String): Boolean {
        return try {
            val conn = URL(url).openConnection() as HttpURLConnection
            conn.requestMethod = "POST"
            conn.connectTimeout = 2000
            conn.readTimeout = 4000
            conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            val ok = conn.responseCode in 200..299
            conn.disconnect()
            ok
        } catch (_: Exception) {
            false
        }
    }
}
