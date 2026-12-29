package net.tsotchke.qveil

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom

enum class CircuitPreset(
    val id: String,
    val label: String,
    val subtitle: String,
    val preferGuard: String,
    val preferExit: String
) {
    FASTEST_AUTO("auto", "Fastest Auto", "Parallel RTT-probed 2-hop", "", ""),
    US_EAST("us_east", "US -> US-EAST", "Lowest latency North America", "US", "US-EAST"),
    SWISS_PRIVACY("de_ch", "DE -> CH", "European privacy haven", "DE", "CH"),
    CROSS_ATLANTIC("us_ch", "US -> CH", "Cross-Atlantic multi-jurisdiction", "US", "CH");

    companion object {
        fun fromId(id: String?): CircuitPreset =
            entries.firstOrNull { it.id == id } ?: FASTEST_AUTO
    }
}

data class QVeilUiState(
    val engineReady: Boolean = false,
    val connected: Boolean = false,
    val connecting: Boolean = false,
    val reconnecting: Boolean = false,
    val captivePausedUntilMs: Long = 0L,
    val preset: CircuitPreset = CircuitPreset.FASTEST_AUTO,
    val guardLabel: String = "",
    val exitLabel: String = "",
    val transport: String = "QUIC + Raw-UDP L3",
    val protocol: String = "qveil/v1.6.0",
    val tunActive: Boolean = false,
    val tunTxPkts: Long = 0L,
    val tunRxPkts: Long = 0L,
    val spqrRekeys: Long = 0L,
    val uptimeSeconds: Long = 0L,
    val lastError: String? = null,
    val captiveDetected: Boolean = false,
    val excludedCount: Int = 0
)

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val excluded: Boolean
)

/**
 * In-process reactive state bus shared between QVeilVpnService, MainActivity (Jetpack Compose),
 * and QVeilTileService (Android Quick Settings Tile) with zero WebView overhead.
 */
object QVeilStateBus {
    val authToken: String by lazy {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        bytes.joinToString("") { "%02x".format(it) }
    }

    val tunSecret: String by lazy {
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        bytes.joinToString("") { "%02x".format(it) }
    }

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

    fun getExcludedPackages(context: Context): Set<String> {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getStringSet(KEY_EXCLUDED, emptySet())?.toSet() ?: emptySet()
    }

    fun setPackageExcluded(context: Context, packageName: String, excluded: Boolean): Set<String> {
        val current = getExcludedPackages(context).toMutableSet()
        if (excluded) current.add(packageName) else current.remove(packageName)
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putStringSet(KEY_EXCLUDED, current)
            .apply()
        QVeilStateBus.update { it.copy(excludedCount = current.size) }
        return current
    }

    fun getSelectedPreset(context: Context): CircuitPreset {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return CircuitPreset.fromId(prefs.getString(KEY_PRESET, CircuitPreset.FASTEST_AUTO.id))
    }

    fun setSelectedPreset(context: Context, preset: CircuitPreset) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_PRESET, preset.id)
            .apply()
        QVeilStateBus.update { it.copy(preset = preset) }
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
            items.add(InstalledAppItem(pkg, label, excluded.contains(pkg)))
        }
        return items.sortedWith(compareByDescending<InstalledAppItem> { it.excluded }.thenBy { it.label.lowercase() })
    }
}

object QVeilEngineClient {
    private const val BASE = "http://127.0.0.1:9099"

    fun fetchStatus(): JSONObject? {
        return try {
            val conn = URL("$BASE/api/status").openConnection() as HttpURLConnection
            conn.connectTimeout = 900
            conn.readTimeout = 900
            val code = conn.responseCode
            val body = if (code == 200) conn.inputStream.bufferedReader().use { it.readText() } else null
            conn.disconnect()
            if (body != null) JSONObject(body) else null
        } catch (_: Exception) {
            null
        }
    }

    fun connect(preset: CircuitPreset): Pair<Boolean, String?> {
        return try {
            val payload = JSONObject().apply {
                put("mode", "auto")
                put("issuerUrl", "https://vpn.tsotchke.net")
                put("authorityId", "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c")
                put("preferGuard", preset.preferGuard)
                put("preferExit", preset.preferExit)
                put("padCells", true)
                put("daitaMs", 0)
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

    fun disconnect(): Boolean {
        return try {
            val conn = URL("$BASE/api/disconnect").openConnection() as HttpURLConnection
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

    fun rekey(): Boolean {
        return try {
            val conn = URL("$BASE/api/rekey").openConnection() as HttpURLConnection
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

    fun captiveCheck(): Boolean {
        return try {
            val conn = URL("$BASE/api/captive-check").openConnection() as HttpURLConnection
            conn.connectTimeout = 2500
            conn.readTimeout = 2500
            val body = if (conn.responseCode == 200) conn.inputStream.bufferedReader().use { it.readText() } else ""
            conn.disconnect()
            body.contains("\"captive\":true") || body.contains("\"captive\": true")
        } catch (_: Exception) {
            false
        }
    }
}
