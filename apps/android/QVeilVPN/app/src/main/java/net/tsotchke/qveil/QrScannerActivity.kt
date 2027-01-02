package net.tsotchke.qveil

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.FlashOff
import androidx.compose.material.icons.filled.FlashOn
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import java.io.Closeable
import java.lang.ref.WeakReference
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.EnumMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

enum class QrPayloadKind {
    CONTACT_INVITE,
    DEVICE_LINK,
    SAFETY_NUMBER,
    FILE_DROP,
    SUBSCRIPTION_ACTIVATE,
    CUSTOM_NODE,
    UNKNOWN
}

enum class QrScanMode(val wireName: String, val title: String, val hint: String) {
    ANY(
        wireName = "any",
        title = "Scan Q-Veil QR",
        hint = "Contact invite, device link, 60-digit safety number, activation key, BYO server, or File Drop"
    ),
    CONTACT(
        wireName = "contact",
        title = "Scan Contact QR",
        hint = "Align a Q-Veil Whisper contact invite or PQ public key bundle QR"
    ),
    LINK(
        wireName = "link",
        title = "Link Device QR",
        hint = "Align a Q-Veil Whisper multi-device linking QR code"
    ),
    SAFETY_NUMBER(
        wireName = "safety_number",
        title = "Verify Safety Number",
        hint = "Align your contact's 60-digit post-quantum safety number QR"
    ),
    FILE_DROP(
        wireName = "file_drop",
        title = "Scan File Drop QR",
        hint = "Align a workbench.tsotchke.net/drop encrypted room QR"
    ),
    ACTIVATE(
        wireName = "activate",
        title = "Activate Subscription QR",
        hint = "Align your zero-account Q-Veil subscription activation QR"
    ),
    CUSTOM_NODE(
        wireName = "custom_node",
        title = "Add BYO Server QR",
        hint = "Align a pinned qveil-node:// BYO server QR code"
    );

    fun accepts(kind: QrPayloadKind): Boolean = when (this) {
        ANY -> kind != QrPayloadKind.UNKNOWN
        CONTACT -> kind == QrPayloadKind.CONTACT_INVITE
        LINK -> kind == QrPayloadKind.DEVICE_LINK
        SAFETY_NUMBER -> kind == QrPayloadKind.SAFETY_NUMBER
        FILE_DROP -> kind == QrPayloadKind.FILE_DROP
        ACTIVATE -> kind == QrPayloadKind.SUBSCRIPTION_ACTIVATE
        CUSTOM_NODE -> kind == QrPayloadKind.CUSTOM_NODE
    }

    companion object {
        fun fromWireName(raw: String?): QrScanMode {
            return when (raw?.trim()?.lowercase()) {
                "contact", "add_contact", "invite", "contact_invite" -> CONTACT
                "link", "device_link", "link_device", "devices" -> LINK
                "safety", "safety_number", "verify" -> SAFETY_NUMBER
                "drop", "file_drop", "filedrop" -> FILE_DROP
                "activate", "subscription", "subscription_activate" -> ACTIVATE
                "node", "custom_node", "custom_server", "server" -> CUSTOM_NODE
                else -> ANY
            }
        }
    }
}

data class ParsedQrPayload(
    val kind: QrPayloadKind,
    val raw: String,
    val normalized: String,
    val displayLabel: String,
    val metadata: Map<String, String> = emptyMap()
)

sealed class QrParseResult {
    data class Valid(val payload: ParsedQrPayload) : QrParseResult()
    data class Rejected(
        val reason: String,
        val detectedKind: QrPayloadKind = QrPayloadKind.UNKNOWN
    ) : QrParseResult()
}

/**
 * Pure Kotlin QR payload parser, origin gate, log redactor, and JS event serializer.
 * Zero Android runtime dependencies so every rule is exhaustively unit-testable on JVM.
 */
object QrPayloadParser {
    private const val MAX_PAYLOAD_LENGTH = 32_768
    private const val LINK_BUNDLE_PREFIX = "QVEIL-LINK-V1:"
    private const val DROP_HOST = "workbench.tsotchke.net"

    private val blockedSchemes = setOf(
        "javascript",
        "vbscript",
        "data",
        "file",
        "content",
        "intent",
        "tel",
        "sms",
        "mailto"
    )

    private val roomIdRegex = Regex("""^[a-zA-Z0-9_-]{4,64}$""")
    private val asyncDropIdRegex = Regex("""^qd-[0-9a-f]{24}$""")
    private val asyncDropKeyCharsRegex = Regex("""^[A-Za-z0-9_-]{43}=?$""")
    private val linkTokenBodyRegex = Regex("""^[A-Za-z0-9+/=_-]{16,}$""")
    private val base64CandidateRegex = Regex("""^[A-Za-z0-9+/=_-]{24,}$""")
    private val whisperJsonBundleKeys = listOf(
        "\"bundle\"",
        "\"pqBundle\"",
        "\"preKeyBundle\"",
        "\"kemPub\"",
        "\"hqcPub\"",
        "\"mlkemPub\"",
        "\"idHex\"",
        "\"signPub\"",
        "\"identity\"",
        "\"x25519Pub\""
    )
    private val sensitiveParamRegex = Regex(
        """([?&#](?:token|key|k|secret|passcode|pin|bk|ik|ak|bundle|payload|priv|seed|code|sig)=)[^&#\s"']+""",
        RegexOption.IGNORE_CASE
    )
    private val linkBundleRedactRegex = Regex("""QVEIL-LINK-V1:[A-Za-z0-9+/=_-]+""")
    private val fragmentRedactRegex = Regex("""#[^\s"']+""")

    fun parse(rawInput: String?, expectedMode: QrScanMode = QrScanMode.ANY): QrParseResult {
        val trimmed = rawInput?.trim() ?: ""
        if (trimmed.isEmpty()) {
            return QrParseResult.Rejected("Empty QR payload")
        }
        if (trimmed.length > MAX_PAYLOAD_LENGTH) {
            return QrParseResult.Rejected("QR payload exceeds safety limit")
        }
        if (trimmed.any { ch -> ch.code < 0x20 && ch != '\n' && ch != '\r' && ch != '\t' }) {
            return QrParseResult.Rejected("QR payload contains unsafe control characters")
        }

        val schemePrefix = trimmed.substringBefore(':', "").lowercase()
        if (trimmed.contains(':') && schemePrefix in blockedSchemes) {
            return QrParseResult.Rejected("Blocked unsafe QR URI scheme: $schemePrefix")
        }

        val detected = detectPayload(trimmed)
            ?: return QrParseResult.Rejected("Unrecognized Q-Veil QR payload")

        if (!expectedMode.accepts(detected.kind)) {
            return QrParseResult.Rejected(
                reason = "Expected ${expectedMode.wireName} QR, but scanned ${detected.kind.name.lowercase()}",
                detectedKind = detected.kind
            )
        }
        return QrParseResult.Valid(detected)
    }

    private fun detectPayload(trimmed: String): ParsedQrPayload? {
        parseSafetyNumber(trimmed)?.let { return it }
        parseSubscriptionActivate(trimmed)?.let { return it }
        parseCustomNodeUri(trimmed)?.let { return it }
        parseDeviceLink(trimmed)?.let { return it }
        parseContactUri(trimmed)?.let { return it }
        parseFileDropUrl(trimmed)?.let { return it }
        parseJsonContactBundle(trimmed)?.let { return it }
        parseBase64ContactBundle(trimmed)?.let { return it }
        return null
    }

    private fun parseSubscriptionActivate(trimmed: String): ParsedQrPayload? {
        val parsed = QVeilDeepLinkParser.parseActivateUri(trimmed) ?: return null
        return ParsedQrPayload(
            kind = QrPayloadKind.SUBSCRIPTION_ACTIVATE,
            raw = trimmed,
            normalized = parsed.rawUri,
            displayLabel = "Q-Veil Subscription Activation",
            metadata = linkedMapOf(
                "issuer" to parsed.issuerUrl,
                "hasKey" to "true"
            )
        )
    }

    private fun parseCustomNodeUri(trimmed: String): ParsedQrPayload? {
        val parsed = QVeilDeepLinkParser.parseNodeUri(trimmed) ?: return null
        val meta = linkedMapOf(
            "id" to parsed.id,
            "host" to parsed.host,
            "port" to parsed.port.toString(),
            "identityIdHex" to parsed.identityIdHex,
            "roles" to parsed.roles.joinToString(","),
            "label" to parsed.label
        )
        parsed.tlsFingerprintSha256?.let { meta["pin"] = it }
        parsed.whisperPort?.let { meta["whisperPort"] = it.toString() }
        return ParsedQrPayload(
            kind = QrPayloadKind.CUSTOM_NODE,
            raw = trimmed,
            normalized = parsed.rawUri,
            displayLabel = "BYO Server (${parsed.label})",
            metadata = meta
        )
    }

    private fun parseSafetyNumber(trimmed: String): ParsedQrPayload? {
        val lower = trimmed.lowercase()
        val candidateDigits = when {
            lower.startsWith("qveil://safety") || lower.startsWith("qveil-whisper://safety") -> {
                val uri = parseUriOrNull(trimmed) ?: return null
                val params = parseQueryParams(uri.rawQuery)
                params["digits"] ?: params["code"] ?: params["number"] ?: params["sn"] ?: ""
            }
            else -> trimmed
        }
        if (candidateDigits.isEmpty()) return null
        if (!candidateDigits.all { it.isDigit() || it.isWhitespace() || it == '-' || it == ':' }) {
            return null
        }
        val digitsOnly = candidateDigits.filter { it.isDigit() }
        if (digitsOnly.length != 60) return null
        val grouped = digitsOnly.chunked(5).joinToString(" ")
        return ParsedQrPayload(
            kind = QrPayloadKind.SAFETY_NUMBER,
            raw = trimmed,
            normalized = grouped,
            displayLabel = "60-Digit Safety Number",
            metadata = mapOf(
                "digits" to digitsOnly,
                "groups" to "12"
            )
        )
    }

    private fun parseDeviceLink(trimmed: String): ParsedQrPayload? {
        if (trimmed.startsWith(LINK_BUNDLE_PREFIX)) {
            val body = trimmed.removePrefix(LINK_BUNDLE_PREFIX).trim()
            if (!linkTokenBodyRegex.matches(body)) return null
            return ParsedQrPayload(
                kind = QrPayloadKind.DEVICE_LINK,
                raw = trimmed,
                normalized = LINK_BUNDLE_PREFIX + body,
                displayLabel = "Whisper Device Link Bundle",
                metadata = mapOf("format" to "qveil_link_v1")
            )
        }

        val lower = trimmed.lowercase()
        if (!lower.startsWith("qveil://link") && !lower.startsWith("qveil-whisper://link")) {
            return null
        }
        val uri = parseUriOrNull(trimmed) ?: return null
        val host = uri.host?.lowercase() ?: ""
        if (host != "link") return null
        val params = parseQueryParams(uri.rawQuery)
        val hasLinkField = params.keys.any {
            it in setOf("token", "bundle", "acc", "account", "mb", "epoch", "code", "key", "relay")
        }
        if (!hasLinkField) return null

        val meta = LinkedHashMap<String, String>()
        meta["format"] = "uri"
        params["acc"]?.takeIf { it.isNotBlank() }?.let { meta["accountId"] = it.take(64) }
        params["epoch"]?.takeIf { it.isNotBlank() }?.let { meta["epoch"] = it.take(16) }
        return ParsedQrPayload(
            kind = QrPayloadKind.DEVICE_LINK,
            raw = trimmed,
            normalized = trimmed,
            displayLabel = "Whisper Device Link QR",
            metadata = meta
        )
    }

    private fun parseContactUri(trimmed: String): ParsedQrPayload? {
        val lower = trimmed.lowercase()
        val isQveilContact = lower.startsWith("qveil://contact")
        val isWhisperContact = lower.startsWith("qveil-whisper://add") ||
            lower.startsWith("qveil-whisper://contact")
        if (!isQveilContact && !isWhisperContact) return null

        val uri = parseUriOrNull(trimmed) ?: return null
        val host = uri.host?.lowercase() ?: ""
        if (isQveilContact && host != "contact") return null
        if (isWhisperContact && host != "add" && host != "contact") return null

        val params = parseQueryParams(uri.rawQuery)
        val hasIdentity = params.keys.any {
            it in setOf("id", "idhex", "pub", "bundle", "key", "pq", "card")
        }
        if (!hasIdentity) return null

        val meta = LinkedHashMap<String, String>()
        meta["format"] = "uri"
        (params["id"] ?: params["idhex"])?.takeIf { it.isNotBlank() }?.let { meta["id"] = it.take(128) }
        params["name"]?.takeIf { it.isNotBlank() }?.let { meta["name"] = it.take(80) }
        params["relay"]?.takeIf { it.isNotBlank() }?.let { meta["relay"] = it.take(200) }
        val label = meta["name"]?.let { "Whisper Contact ($it)" } ?: "Whisper Contact Invite"
        return ParsedQrPayload(
            kind = QrPayloadKind.CONTACT_INVITE,
            raw = trimmed,
            normalized = trimmed,
            displayLabel = label,
            metadata = meta
        )
    }

    private fun isValidAsyncDropKey(ak: String): Boolean {
        if (!asyncDropKeyCharsRegex.matches(ak)) return false
        val unpadded = ak.trimEnd('=')
        if (unpadded.length != 43) return false
        return try {
            Base64.getUrlDecoder().decode("$unpadded=").size == 32
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    private fun parseFileDropUrl(trimmed: String): ParsedQrPayload? {
        val uri = parseUriOrNull(trimmed) ?: return null
        if (uri.scheme?.lowercase() != "https") return null
        if (uri.host?.lowercase() != DROP_HOST) return null
        if (uri.port != -1 && uri.port != 443) return null

        val path = uri.rawPath ?: ""
        if (path != "/drop" && path != "/filedrop") return null

        val fragParams = parseQueryParams(uri.rawFragment)
        val queryParams = parseQueryParams(uri.rawQuery)

        // Wave 125 Async Offline File Drop: #async=qd-<24hex>&ak=<32B-base64url>[&pin=1]
        val rawAsyncId = fragParams["async"]?.trim()
        if (rawAsyncId != null) {
            if (!asyncDropIdRegex.matches(rawAsyncId)) return null
            val ak = (fragParams["ak"] ?: "").trim()
            if (!isValidAsyncDropKey(ak)) return null
            val pinRequired = fragParams["pin"] == "1"
            val meta = linkedMapOf(
                "dropId" to rawAsyncId,
                "mode" to "async",
                "pinRequired" to pinRequired.toString()
            )
            return ParsedQrPayload(
                kind = QrPayloadKind.FILE_DROP,
                raw = trimmed,
                normalized = trimmed,
                displayLabel = "Q-Veil Async Drop ($rawAsyncId)",
                metadata = meta
            )
        }

        val roomId = (fragParams["r"] ?: queryParams["room"] ?: "").trim()
        if (!roomIdRegex.matches(roomId)) return null

        val mode = if (fragParams["m"]?.lowercase() == "broadcast") "broadcast" else "p2p"
        val pinRequired = fragParams["pin"] == "1"
        val hasKeyPin = !fragParams["ik"].isNullOrBlank()
        val meta = linkedMapOf(
            "roomId" to roomId,
            "mode" to mode,
            "pinRequired" to pinRequired.toString(),
            "hasInitiatorPin" to hasKeyPin.toString()
        )
        return ParsedQrPayload(
            kind = QrPayloadKind.FILE_DROP,
            raw = trimmed,
            normalized = trimmed,
            displayLabel = "Q-Veil File Drop ($roomId)",
            metadata = meta
        )
    }

    private fun parseJsonContactBundle(trimmed: String): ParsedQrPayload? {
        if (!looksLikeWhisperContactJson(trimmed)) return null
        return ParsedQrPayload(
            kind = QrPayloadKind.CONTACT_INVITE,
            raw = trimmed,
            normalized = trimmed,
            displayLabel = "Whisper PQ Contact Bundle",
            metadata = mapOf("format" to "json")
        )
    }

    private fun parseBase64ContactBundle(trimmed: String): ParsedQrPayload? {
        if (trimmed.contains(' ') || trimmed.contains('\n') || !base64CandidateRegex.matches(trimmed)) {
            return null
        }
        val decodedBytes = decodeBase64Flexible(trimmed) ?: return null
        if (decodedBytes.size < 16 || decodedBytes.size > MAX_PAYLOAD_LENGTH) return null
        val decodedText = String(decodedBytes, StandardCharsets.UTF_8).trim()
        if (!looksLikeWhisperContactJson(decodedText)) return null
        return ParsedQrPayload(
            kind = QrPayloadKind.CONTACT_INVITE,
            raw = trimmed,
            normalized = decodedText,
            displayLabel = "Whisper PQ Contact Bundle (Base64)",
            metadata = mapOf("format" to "base64_json")
        )
    }

    private fun looksLikeWhisperContactJson(text: String): Boolean {
        if (text.length < 16 || !text.startsWith("{") || !text.endsWith("}")) return false
        if (!hasBalancedJsonObjectBraces(text)) return false
        return whisperJsonBundleKeys.any { key -> text.contains(key, ignoreCase = false) }
    }

    private fun hasBalancedJsonObjectBraces(text: String): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (i in text.indices) {
            val ch = text[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                }
            } else {
                when (ch) {
                    '"' -> inString = true
                    '{' -> depth++
                    '}' -> {
                        depth--
                        if (depth < 0) return false
                        if (depth == 0 && i != text.lastIndex) return false
                    }
                }
            }
        }
        return !inString && depth == 0
    }

    private fun decodeBase64Flexible(candidate: String): ByteArray? {
        val padded = when (candidate.length % 4) {
            2 -> "$candidate=="
            3 -> "$candidate="
            1 -> return null
            else -> candidate
        }
        return try {
            if (candidate.contains('-') || candidate.contains('_')) {
                Base64.getUrlDecoder().decode(padded)
            } else {
                Base64.getDecoder().decode(padded)
            }
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun parseUriOrNull(raw: String): URI? = try {
        URI(raw)
    } catch (_: Exception) {
        null
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
            val key = urlDecodeSafe(rawKey).trim().lowercase()
            if (key.isEmpty()) continue
            out[key] = urlDecodeSafe(rawVal)
        }
        return out
    }

    private fun urlDecodeSafe(raw: String): String = try {
        URLDecoder.decode(raw, StandardCharsets.UTF_8.name())
    } catch (_: Exception) {
        raw
    }

    /**
     * Strictly allows the Whisper QR JS bridge ONLY when the WebView is loaded on
     * `http://127.0.0.1:<port>/...` (defaulting to Whisper's loopback port 9098).
     */
    fun isAllowedQrBridgeOrigin(
        rawUrl: String?,
        expectedPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        return try {
            val uri = URI(rawUrl)
            if (uri.scheme?.lowercase() != "http") return false
            if (uri.host?.lowercase() != "127.0.0.1") return false
            if (uri.port !in 1..65535) return false
            if (expectedPort > 0 && uri.port != expectedPort) return false
            true
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Redacts link keys, URL fragments, tokens, and bundle bodies through [LogRedactor]
     * before any scanner diagnostic string can ever reach Android Logcat.
     */
    fun redactForLog(raw: String, extraSecrets: Collection<String> = emptyList()): String {
        var out = LogRedactor.redact(raw, extraSecrets)
        out = linkBundleRedactRegex.replace(out, "${LINK_BUNDLE_PREFIX}[REDACTED]")
        out = fragmentRedactRegex.replace(out, "#[REDACTED]")
        out = sensitiveParamRegex.replace(out, "$1[REDACTED]")
        val trimmed = out.trim()
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return "{[REDACTED_JSON_BUNDLE]}"
        }
        if (base64CandidateRegex.matches(trimmed) && trimmed.length >= 32) {
            return "[REDACTED_BASE64_PAYLOAD]"
        }
        return out
    }

    /**
     * Pure JSON string literal escaper safe for embedding inside inline JavaScript
     * (`evaluateJavascript`) without script-tag or line-separator breakout.
     */
    fun jsonQuote(value: String): String {
        val sb = StringBuilder(value.length + 16)
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '<' -> sb.append("\\u003c")
                '>' -> sb.append("\\u003e")
                '&' -> sb.append("\\u0026")
                '\u2028' -> sb.append("\\u2028")
                '\u2029' -> sb.append("\\u2029")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append(String.format("\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    /**
     * Builds the JavaScript snippet delivered back into the localhost Whisper WebView
     * upon a successful native QR scan.
     */
    fun buildScannedEventJs(
        mode: String,
        payload: String,
        kind: QrPayloadKind? = null,
        normalized: String? = null
    ): String {
        val safeMode = QrScanMode.fromWireName(mode).wireName
        val detailFields = StringBuilder()
        detailFields.append("mode:").append(jsonQuote(safeMode))
        detailFields.append(",payload:").append(jsonQuote(payload))
        if (kind != null) {
            detailFields.append(",kind:").append(jsonQuote(kind.name.lowercase()))
        }
        if (normalized != null) {
            detailFields.append(",normalized:").append(jsonQuote(normalized))
        }
        return "(function(){window.dispatchEvent(new CustomEvent('qveil-qr-scanned',{detail:{$detailFields}}));})();"
    }

    /**
     * Compacts a YUV_420_888 Y-plane buffer with arbitrary `rowStride` and `pixelStride`
     * into a contiguous `width * height` luminance array for ZXing [PlanarYUVLuminanceSource].
     */
    fun extractTightYPlane(
        yPlaneBytes: ByteArray,
        width: Int,
        height: Int,
        rowStride: Int,
        pixelStride: Int
    ): ByteArray {
        require(width > 0 && height > 0) { "Invalid frame dimensions ${width}x${height}" }
        require(rowStride >= width && pixelStride >= 1) {
            "Invalid strides rowStride=$rowStride pixelStride=$pixelStride for width=$width"
        }
        val expected = width * height
        if (pixelStride == 1 && rowStride == width && yPlaneBytes.size >= expected) {
            return if (yPlaneBytes.size == expected) yPlaneBytes else yPlaneBytes.copyOf(expected)
        }
        val tight = ByteArray(expected)
        var dst = 0
        for (row in 0 until height) {
            val rowStart = row * rowStride
            if (pixelStride == 1) {
                val available = (yPlaneBytes.size - rowStart).coerceIn(0, width)
                if (available > 0) {
                    System.arraycopy(yPlaneBytes, rowStart, tight, dst, available)
                }
                dst += width
            } else {
                var src = rowStart
                for (col in 0 until width) {
                    tight[dst++] = if (src < yPlaneBytes.size) yPlaneBytes[src] else 0
                    src += pixelStride
                }
            }
        }
        return tight
    }
}

/**
 * Localhost-gated `@JavascriptInterface` bridge exposing `WhisperQrBridge.openQrScanner(mode)`
 * ONLY when the Whisper WebView is on `http://127.0.0.1:<port>/...`.
 */
class WhisperQrBridge(
    webView: WebView,
    private val onLaunchScanner: (String) -> Unit
) : Closeable {
    private val webViewRef = WeakReference(webView)
    private val mainHandler = Handler(Looper.getMainLooper())
    private val lastVerifiedPageUrl = AtomicReference<String?>(null)

    fun updateVerifiedPageUrl(url: String?) {
        if (QrPayloadParser.isAllowedQrBridgeOrigin(url)) {
            lastVerifiedPageUrl.set(url)
        } else {
            lastVerifiedPageUrl.set(null)
        }
    }

    private fun isVerifiedLoopbackOrigin(): Boolean {
        val cached = lastVerifiedPageUrl.get()
        if (!QrPayloadParser.isAllowedQrBridgeOrigin(cached)) return false
        val wv = webViewRef.get() ?: return false
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return QrPayloadParser.isAllowedQrBridgeOrigin(wv.url)
        }
        val latch = CountDownLatch(1)
        var liveUrl: String? = null
        mainHandler.post {
            try {
                liveUrl = wv.url
            } finally {
                latch.countDown()
            }
        }
        if (!latch.await(1500, TimeUnit.MILLISECONDS)) return false
        return QrPayloadParser.isAllowedQrBridgeOrigin(liveUrl)
    }

    @JavascriptInterface
    fun openQrScanner(mode: String?): Boolean {
        if (!isVerifiedLoopbackOrigin()) {
            Log.w(TAG, "Blocked WhisperQrBridge.openQrScanner from non-127.0.0.1 origin")
            return false
        }
        val safeMode = QrScanMode.fromWireName(mode).wireName
        mainHandler.post {
            onLaunchScanner(safeMode)
        }
        return true
    }

    override fun close() {
        lastVerifiedPageUrl.set(null)
    }

    companion object {
        private const val TAG = "QVeilQrBridge"
        const val JS_INTERFACE_NAME = "WhisperQrBridge"
    }
}

/**
 * Full-screen open-source AndroidX CameraX + ZXing Core QR Scanner Activity.
 * Zero Google Play Services / MLKit dependency (runs on GrapheneOS, CalyxOS, stock Android).
 */
class QrScannerActivity : ComponentActivity() {
    companion object {
        private const val TAG = "QVeilQrScanner"
        const val EXTRA_SCAN_MODE = "extra_scan_mode"
        const val EXTRA_SCANNED_PAYLOAD = "extra_scanned_payload"
        const val EXTRA_SCANNED_KIND = "extra_scanned_kind"
        const val EXTRA_SCANNED_NORMALIZED = "extra_scanned_normalized"
        const val EXTRA_SCANNED_LABEL = "extra_scanned_label"
    }

    private lateinit var analysisExecutor: ExecutorService
    private val decodedOnce = AtomicBoolean(false)
    private var scanMode: QrScanMode = QrScanMode.ANY
    private var cameraPermissionGranted by mutableStateOf(false)
    private var permissionDenied by mutableStateOf(false)
    private var scannerFeedback by mutableStateOf<String?>(null)
    private var boundCameraProvider: ProcessCameraProvider? = null

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        cameraPermissionGranted = granted
        permissionDenied = !granted
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        scanMode = QrScanMode.fromWireName(intent?.getStringExtra(EXTRA_SCAN_MODE))
        analysisExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "qveil-qr-analyzer").apply { isDaemon = true }
        }

        val hasPerm = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.CAMERA
        ) == PackageManager.PERMISSION_GRANTED
        cameraPermissionGranted = hasPerm
        if (!hasPerm) {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF00E5FF),
                    secondary = Color(0xFF10B981),
                    background = Color(0xFF070B12),
                    surface = Color(0xFF0F172A),
                    onBackground = Color(0xFFF8FAFC),
                    onSurface = Color(0xFFF8FAFC)
                )
            ) {
                QrScannerScreen(
                    scanMode = scanMode,
                    hasCameraPermission = cameraPermissionGranted,
                    permissionDenied = permissionDenied,
                    feedbackMessage = scannerFeedback,
                    analysisExecutor = analysisExecutor,
                    onRequestPermission = {
                        cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                    },
                    onCameraProviderReady = { provider ->
                        boundCameraProvider = provider
                    },
                    onQrCandidateDecoded = { rawText ->
                        handleDecodedQr(rawText)
                    },
                    onCancel = {
                        setResult(RESULT_CANCELED)
                        finish()
                    }
                )
            }
        }
    }

    private fun handleDecodedQr(rawText: String) {
        if (decodedOnce.get()) return
        when (val parsed = QrPayloadParser.parse(rawText, scanMode)) {
            is QrParseResult.Valid -> {
                if (!decodedOnce.compareAndSet(false, true)) return
                val payload = parsed.payload
                val redactedSummary = QrPayloadParser.redactForLog(
                    raw = "kind=${payload.kind.name} mode=${scanMode.wireName} len=${payload.raw.length}",
                    extraSecrets = listOf(payload.raw, payload.normalized)
                )
                Log.i(TAG, "Decoded valid Q-Veil QR: $redactedSummary")
                runOnUiThread {
                    try {
                        boundCameraProvider?.unbindAll()
                    } catch (_: Exception) {
                    }
                    val out = Intent().apply {
                        putExtra(EXTRA_SCAN_MODE, scanMode.wireName)
                        putExtra(EXTRA_SCANNED_PAYLOAD, payload.raw)
                        putExtra(EXTRA_SCANNED_KIND, payload.kind.name)
                        putExtra(EXTRA_SCANNED_NORMALIZED, payload.normalized)
                        putExtra(EXTRA_SCANNED_LABEL, payload.displayLabel)
                    }
                    setResult(RESULT_OK, out)
                    finish()
                }
            }
            is QrParseResult.Rejected -> {
                val safeLog = QrPayloadParser.redactForLog(
                    raw = "Rejected QR (${parsed.reason})",
                    extraSecrets = listOf(rawText)
                )
                Log.d(TAG, safeLog)
                runOnUiThread {
                    scannerFeedback = parsed.reason
                }
            }
        }
    }

    override fun onDestroy() {
        try {
            boundCameraProvider?.unbindAll()
        } catch (_: Exception) {
        }
        boundCameraProvider = null
        if (::analysisExecutor.isInitialized) {
            analysisExecutor.shutdownNow()
        }
        super.onDestroy()
    }
}

private class ZxingQrAnalyzer(
    private val onDecoded: (String) -> Unit
) : ImageAnalysis.Analyzer {
    private val reader = MultiFormatReader().apply {
        val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java)
        hints[DecodeHintType.POSSIBLE_FORMATS] = listOf(BarcodeFormat.QR_CODE)
        hints[DecodeHintType.TRY_HARDER] = true
        setHints(hints)
    }

    override fun analyze(imageProxy: ImageProxy) {
        try {
            if (imageProxy.planes.isEmpty()) return
            val yPlane = imageProxy.planes[0]
            val buffer = yPlane.buffer
            val rawBytes = ByteArray(buffer.remaining())
            buffer.get(rawBytes)
            val width = imageProxy.width
            val height = imageProxy.height
            val tightY = QrPayloadParser.extractTightYPlane(
                yPlaneBytes = rawBytes,
                width = width,
                height = height,
                rowStride = yPlane.rowStride,
                pixelStride = yPlane.pixelStride
            )

            val source = PlanarYUVLuminanceSource(
                tightY,
                width,
                height,
                0,
                0,
                width,
                height,
                false
            )

            val decoded = tryDecode(BinaryBitmap(HybridBinarizer(source)))
                ?: tryDecode(BinaryBitmap(GlobalHistogramBinarizer(source)))
                ?: tryDecode(BinaryBitmap(HybridBinarizer(source.invert())))

            if (!decoded.isNullOrBlank()) {
                onDecoded(decoded)
            }
        } catch (_: Exception) {
            // Ignore transient frame decode exceptions and continue streaming.
        } finally {
            imageProxy.close()
        }
    }

    private fun tryDecode(bitmap: BinaryBitmap): String? {
        return try {
            reader.decodeWithState(bitmap).text
        } catch (_: NotFoundException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            reader.reset()
        }
    }
}

@Composable
private fun QrScannerScreen(
    scanMode: QrScanMode,
    hasCameraPermission: Boolean,
    permissionDenied: Boolean,
    feedbackMessage: String?,
    analysisExecutor: ExecutorService,
    onRequestPermission: () -> Unit,
    onCameraProviderReady: (ProcessCameraProvider) -> Unit,
    onQrCandidateDecoded: (String) -> Unit,
    onCancel: () -> Unit
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var cameraRef by remember { mutableStateOf<Camera?>(null) }
    var torchEnabled by remember { mutableStateOf(false) }
    var hasFlashUnit by remember { mutableStateOf(false) }
    var cameraBindError by remember { mutableStateOf<String?>(null) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0xFF070B12))
    ) {
        if (hasCameraPermission) {
            val previewView = remember {
                PreviewView(context).apply {
                    implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                    scaleType = PreviewView.ScaleType.FILL_CENTER
                }
            }

            DisposableEffect(lifecycleOwner, previewView) {
                val providerFuture = ProcessCameraProvider.getInstance(context)
                val listener = Runnable {
                    try {
                        val cameraProvider = providerFuture.get()
                        onCameraProviderReady(cameraProvider)
                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val analysis = ImageAnalysis.Builder()
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_YUV_420_888)
                            .build()
                            .also {
                                it.setAnalyzer(
                                    analysisExecutor,
                                    ZxingQrAnalyzer(onQrCandidateDecoded)
                                )
                            }
                        cameraProvider.unbindAll()
                        val camera = cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis
                        )
                        cameraRef = camera
                        hasFlashUnit = camera.cameraInfo.hasFlashUnit()
                        cameraBindError = null
                    } catch (e: Exception) {
                        cameraBindError = "Camera unavailable: ${e.message ?: "init failed"}"
                    }
                }
                providerFuture.addListener(listener, ContextCompat.getMainExecutor(context))
                onDispose {
                    try {
                        cameraRef?.cameraControl?.enableTorch(false)
                    } catch (_: Exception) {
                    }
                    try {
                        if (providerFuture.isDone) {
                            providerFuture.get().unbindAll()
                        }
                    } catch (_: Exception) {
                    }
                }
            }

            AndroidView(
                factory = { previewView },
                modifier = Modifier.fillMaxSize()
            )

            ScannerReticleOverlay(modifier = Modifier.fillMaxSize())
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(28.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Icon(
                    imageVector = Icons.Default.QrCodeScanner,
                    contentDescription = null,
                    tint = Color(0xFF00E5FF),
                    modifier = Modifier.size(56.dp)
                )
                Spacer(Modifier.height(16.dp))
                Text(
                    text = "Camera Permission Required",
                    color = Color.White,
                    fontSize = 19.sp,
                    fontWeight = FontWeight.Bold
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = if (permissionDenied) {
                        "Grant Camera permission to scan Whisper contacts, device links, and 60-digit safety numbers locally on-device."
                    } else {
                        "Requesting Camera access for offline QR decoding (zero cloud services)."
                    },
                    color = Color(0xFF94A3B8),
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(20.dp))
                Button(
                    onClick = onRequestPermission,
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF00E5FF)),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Allow Camera", color = Color(0xFF070B12), fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onCancel,
                    border = BorderStroke(1.dp, Color(0xFF334155)),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text("Cancel", color = Color.White)
                }
            }
        }

        // Top bar with mode title, Torch toggle, and Cancel button
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.TopCenter)
                .statusBarsPadding()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                color = Color(0xCC0F172A),
                shape = CircleShape,
                border = BorderStroke(1.dp, Color(0xFF1E293B))
            ) {
                IconButton(onClick = onCancel) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = "Cancel QR scan",
                        tint = Color.White
                    )
                }
            }

            Surface(
                color = Color(0xCC0F172A),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, Color(0xFF00E5FF).copy(alpha = 0.45f))
            ) {
                Text(
                    text = scanMode.title,
                    color = Color.White,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                )
            }

            Surface(
                color = if (torchEnabled) Color(0xCC00E5FF) else Color(0xCC0F172A),
                shape = CircleShape,
                border = BorderStroke(1.dp, Color(0xFF1E293B))
            ) {
                IconButton(
                    enabled = hasCameraPermission && hasFlashUnit,
                    onClick = {
                        val next = !torchEnabled
                        torchEnabled = next
                        try {
                            cameraRef?.cameraControl?.enableTorch(next)
                        } catch (_: Exception) {
                            torchEnabled = false
                        }
                    }
                ) {
                    Icon(
                        imageVector = if (torchEnabled) Icons.Default.FlashOn else Icons.Default.FlashOff,
                        contentDescription = if (torchEnabled) "Disable torch" else "Enable torch",
                        tint = when {
                            !hasCameraPermission || !hasFlashUnit -> Color(0xFF475569)
                            torchEnabled -> Color(0xFF070B12)
                            else -> Color(0xFF00E5FF)
                        }
                    )
                }
            }
        }

        // Bottom hint & feedback panel
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            val statusBanner = cameraBindError ?: feedbackMessage
            if (!statusBanner.isNullOrBlank()) {
                Surface(
                    color = Color(0xE67F1D1D),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, Color(0xFFF87171))
                ) {
                    Text(
                        text = statusBanner,
                        color = Color(0xFFFECACA),
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp)
                    )
                }
            }

            Surface(
                color = Color(0xCC0F172A),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, Color(0xFF1E293B))
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = scanMode.hint,
                        color = Color(0xFFE2E8F0),
                        fontSize = 12.sp,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "100% Offline CameraX + ZXing • Zero Telemetry",
                        color = Color(0xFF10B981),
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

@Composable
private fun ScannerReticleOverlay(modifier: Modifier = Modifier) {
    Canvas(
        modifier = modifier.graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
    ) {
        val frameSize = (minOf(size.width, size.height) * 0.68f).coerceIn(220f, 760f)
        val left = (size.width - frameSize) / 2f
        val top = (size.height - frameSize) / 2f
        val right = left + frameSize
        val bottom = top + frameSize
        val cornerLen = frameSize * 0.14f
        val strokeWidth = 8f
        val accent = Color(0xFF00E5FF)

        drawRect(color = Color(0x99070B12))
        drawRoundRect(
            color = Color.Transparent,
            topLeft = Offset(left, top),
            size = Size(frameSize, frameSize),
            cornerRadius = CornerRadius(24f, 24f),
            blendMode = BlendMode.Clear
        )
        drawRoundRect(
            color = accent.copy(alpha = 0.25f),
            topLeft = Offset(left, top),
            size = Size(frameSize, frameSize),
            cornerRadius = CornerRadius(24f, 24f),
            style = Stroke(width = 2f)
        )

        // Top-left bracket
        drawLine(accent, Offset(left, top + cornerLen), Offset(left, top), strokeWidth, StrokeCap.Round)
        drawLine(accent, Offset(left, top), Offset(left + cornerLen, top), strokeWidth, StrokeCap.Round)
        // Top-right bracket
        drawLine(accent, Offset(right - cornerLen, top), Offset(right, top), strokeWidth, StrokeCap.Round)
        drawLine(accent, Offset(right, top), Offset(right, top + cornerLen), strokeWidth, StrokeCap.Round)
        // Bottom-left bracket
        drawLine(accent, Offset(left, bottom - cornerLen), Offset(left, bottom), strokeWidth, StrokeCap.Round)
        drawLine(accent, Offset(left, bottom), Offset(left + cornerLen, bottom), strokeWidth, StrokeCap.Round)
        // Bottom-right bracket
        drawLine(accent, Offset(right - cornerLen, bottom), Offset(right, bottom), strokeWidth, StrokeCap.Round)
        drawLine(accent, Offset(right, bottom), Offset(right, bottom - cornerLen), strokeWidth, StrokeCap.Round)
    }
}
