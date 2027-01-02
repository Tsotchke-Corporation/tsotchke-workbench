package net.tsotchke.qveil

import android.net.Uri
import android.webkit.MimeTypeMap
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI

/**
 * Redacts tokens, cookies, and shared secrets before any native process output reaches
 * Android Logcat or the in-memory diagnostic ring buffer.
 */
object LogRedactor {
    private val patternRedactions = listOf(
        Regex("""([?&](?:token|k)=)[^&\s"']+""", RegexOption.IGNORE_CASE) to "$1[REDACTED]",
        Regex("""\bQV-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3,7}\b""", RegexOption.IGNORE_CASE) to "QV-[REDACTED]",
        Regex("""(X-QVeil-(?:Token|Tun-Secret)\s*[:=]\s*)\S+""", RegexOption.IGNORE_CASE) to "$1[REDACTED]",
        Regex("""(qveil(?:_whisper)?_(?:token|session)=)[^;\s"']+""", RegexOption.IGNORE_CASE) to "$1[REDACTED]",
        Regex("""(QVEIL_(?:WHISPER_TOKEN|AUTH_TOKEN|TUN_SECRET)\s*=\s*)\S+""") to "$1[REDACTED]",
        Regex("""(Authorization\s*:\s*Bearer\s+)\S+""", RegexOption.IGNORE_CASE) to "$1[REDACTED]"
    )

    fun redact(rawLine: String, secrets: Collection<String> = emptyList()): String {
        var out = rawLine
        for (secret in secrets) {
            if (secret.length >= 8 && out.contains(secret)) {
                out = out.replace(secret, "[REDACTED]")
            }
        }
        for ((regex, replacement) in patternRedactions) {
            out = regex.replace(out, replacement)
        }
        return out
    }
}

/**
 * Thread-safe bounded ring buffer for native child-process stdout/stderr lines.
 * Prevents unbounded memory growth while retaining recent diagnostics.
 */
class BoundedLogRingBuffer(
    private val maxLines: Int = 200,
    private val maxLineLength: Int = 512
) {
    init {
        require(maxLines > 0) { "maxLines must be positive" }
        require(maxLineLength > 0) { "maxLineLength must be positive" }
    }

    private val lock = Any()
    private val lines = ArrayDeque<String>(maxLines)

    fun append(rawLine: String, secrets: Collection<String> = emptyList()): String {
        val redacted = LogRedactor.redact(rawLine, secrets)
        val bounded = if (redacted.length > maxLineLength) {
            redacted.substring(0, maxLineLength) + "..."
        } else {
            redacted
        }
        synchronized(lock) {
            if (lines.size >= maxLines) {
                lines.removeFirst()
            }
            lines.addLast(bounded)
        }
        return bounded
    }

    fun snapshot(): List<String> = synchronized(lock) { lines.toList() }

    fun size(): Int = synchronized(lock) { lines.size }

    fun clear() = synchronized(lock) { lines.clear() }
}

/**
 * Launches daemon reader thread(s) to continuously drain native child process pipes so the
 * 64 KB Linux kernel pipe buffer can NEVER fill and deadlock `libqveil_engine.so` or
 * `libqveil_whisper.so` during sustained traffic.
 */
object ProcessOutputDrainer {
    fun drainMergedStream(
        process: Process,
        tag: String,
        ringBuffer: BoundedLogRingBuffer,
        secretsProvider: () -> Collection<String> = { emptyList() },
        logger: ((String, String) -> Unit)? = null
    ): Thread {
        try {
            process.outputStream.close()
        } catch (_: Exception) {
        }
        return drainInputStream(
            stream = process.inputStream,
            threadName = "qveil-drain-$tag",
            tag = tag,
            ringBuffer = ringBuffer,
            secretsProvider = secretsProvider,
            logger = logger
        )
    }

    fun drainSeparateStreams(
        process: Process,
        tag: String,
        ringBuffer: BoundedLogRingBuffer,
        secretsProvider: () -> Collection<String> = { emptyList() },
        logger: ((String, String) -> Unit)? = null
    ): Pair<Thread, Thread> {
        try {
            process.outputStream.close()
        } catch (_: Exception) {
        }
        val stdoutThread = drainInputStream(
            stream = process.inputStream,
            threadName = "qveil-stdout-$tag",
            tag = tag,
            ringBuffer = ringBuffer,
            secretsProvider = secretsProvider,
            logger = logger
        )
        val stderrThread = drainInputStream(
            stream = process.errorStream,
            threadName = "qveil-stderr-$tag",
            tag = "$tag-err",
            ringBuffer = ringBuffer,
            secretsProvider = secretsProvider,
            logger = logger
        )
        return stdoutThread to stderrThread
    }

    fun drainInputStream(
        stream: InputStream,
        threadName: String,
        tag: String,
        ringBuffer: BoundedLogRingBuffer,
        secretsProvider: () -> Collection<String> = { emptyList() },
        logger: ((String, String) -> Unit)? = null
    ): Thread {
        return Thread({
            try {
                BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { reader ->
                    while (true) {
                        val line = reader.readLine() ?: break
                        val safe = ringBuffer.append(line, secretsProvider())
                        if (logger != null && safe.isNotBlank()) {
                            try {
                                logger(tag, safe)
                            } catch (_: Exception) {
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // Process exited or pipe closed cleanly.
            }
        }, threadName).apply {
            isDaemon = true
            start()
        }
    }
}

/**
 * Pure intent-routing, exponential backoff, and loopback SOCKS5 validation policy for
 * [QVeilVpnService] (Android Always-On VPN + sticky OOM restart + Whisper watchdog).
 */
object VpnStartPolicy {
    const val VPN_SERVICE_INTERFACE = "android.net.VpnService"

    enum class StartAction {
        STOP,
        CONNECT_EXPLICIT,
        CONNECT_AUTO_RECOVERY,
        DISCONNECT,
        PAUSE_CAPTIVE,
        RESUME_CAPTIVE,
        REBUILD_TUN,
        RESTART_WHISPER,
        STANDBY
    }

    fun resolveStartAction(intentAction: String?): StartAction = when (intentAction) {
        null, VPN_SERVICE_INTERFACE -> StartAction.CONNECT_AUTO_RECOVERY
        QVeilVpnService.ACTION_STOP -> StartAction.STOP
        QVeilVpnService.ACTION_CONNECT -> StartAction.CONNECT_EXPLICIT
        QVeilVpnService.ACTION_DISCONNECT -> StartAction.DISCONNECT
        QVeilVpnService.ACTION_PAUSE_CAPTIVE -> StartAction.PAUSE_CAPTIVE
        QVeilVpnService.ACTION_RESUME_CAPTIVE -> StartAction.RESUME_CAPTIVE
        QVeilVpnService.ACTION_REBUILD_TUN -> StartAction.REBUILD_TUN
        QVeilVpnService.ACTION_RESTART_WHISPER -> StartAction.RESTART_WHISPER
        else -> StartAction.STANDBY
    }

    fun computeBackoffMs(attempt: Int, baseMs: Long = 1000L, maxMs: Long = 30_000L): Long {
        if (attempt <= 1) return baseMs.coerceAtMost(maxMs)
        val shift = (attempt - 1).coerceAtMost(15)
        val scaled = try {
            Math.multiplyExact(baseMs, 1L shl shift)
        } catch (_: ArithmeticException) {
            maxMs
        }
        return scaled.coerceAtMost(maxMs)
    }

    /**
     * Validates that an engine-reported SOCKS5 address is strictly loopback `127.0.0.1:<port>`
     * (or `localhost:<port>`, normalized to `127.0.0.1:<port>`) with a valid TCP port.
     */
    fun sanitizeLoopbackSocks5Addr(raw: String?): String? {
        val trimmed = raw?.trim()?.removePrefix("socks5://")?.removePrefix("socks5h://")
            ?: return null
        if (trimmed.isEmpty()) return null
        val colon = trimmed.lastIndexOf(':')
        if (colon <= 0 || colon >= trimmed.length - 1) return null
        val host = trimmed.substring(0, colon).lowercase()
        if (host != "127.0.0.1" && host != "localhost") return null
        val port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        return "127.0.0.1:$port"
    }
}

/**
 * Origin, navigation, WebRTC audio permission, MIME type, and download filename security rules
 * for the embedded Whisper v3 WebView.
 */
object WhisperWebSecurity {
    enum class NavigationAction {
        ALLOW_IN_WEBVIEW,
        OPEN_EXTERNAL_BROWSER,
        BLOCK
    }

    private val fallbackExtensionMimes = mapOf(
        "png" to "image/png",
        "jpg" to "image/jpeg",
        "jpeg" to "image/jpeg",
        "webp" to "image/webp",
        "gif" to "image/gif",
        "pdf" to "application/pdf",
        "txt" to "text/plain",
        "json" to "application/json",
        "webm" to "audio/webm",
        "ogg" to "audio/ogg",
        "mp3" to "audio/mpeg",
        "wav" to "audio/wav",
        "m4a" to "audio/mp4",
        "mp4" to "video/mp4",
        "zip" to "application/zip"
    )

    fun isLoopbackHost(host: String?): Boolean {
        val h = host?.trim()?.lowercase() ?: return false
        return h == "127.0.0.1" || h == "localhost"
    }

    fun isAllowedWhisperNavigation(
        scheme: String?,
        host: String?,
        port: Int,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (scheme?.lowercase() != "http") return false
        return isLoopbackHost(host) && port == whisperPort
    }

    fun isAllowedWhisperNavigationUri(
        uri: Uri?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (uri == null) return false
        return isAllowedWhisperNavigation(uri.scheme, uri.host, uri.port, whisperPort)
    }

    fun isAllowedWhisperNavigationUrl(
        rawUrl: String?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        return try {
            val parsed = URI(rawUrl)
            isAllowedWhisperNavigation(parsed.scheme, parsed.host, parsed.port, whisperPort)
        } catch (_: Exception) {
            false
        }
    }

    fun isAllowedBlobUrl(
        rawUrl: String?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        val lower = rawUrl.lowercase()
        if (!lower.startsWith("blob:")) return false
        val inner = lower.removePrefix("blob:")
        return inner.startsWith("http://127.0.0.1:$whisperPort/") ||
            inner.startsWith("http://localhost:$whisperPort/")
    }

    fun isAllowedWhisperSubresource(
        scheme: String?,
        host: String?,
        port: Int,
        schemeSpecificPart: String?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (isAllowedWhisperNavigation(scheme, host, port, whisperPort)) return true
        val lowerScheme = scheme?.lowercase() ?: return false
        if (lowerScheme == "data") return true
        if (lowerScheme == "blob") {
            val ssp = schemeSpecificPart?.lowercase() ?: return false
            return ssp.startsWith("http://127.0.0.1:$whisperPort/") ||
                ssp.startsWith("http://localhost:$whisperPort/")
        }
        return false
    }

    fun isAllowedWhisperSubresourceUri(
        uri: Uri?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (uri == null) return false
        return isAllowedWhisperSubresource(
            scheme = uri.scheme,
            host = uri.host,
            port = uri.port,
            schemeSpecificPart = uri.schemeSpecificPart,
            whisperPort = whisperPort
        )
    }

    /**
     * Strictly grants WebView audio capture permission requests ONLY for loopback Whisper origins.
     */
    fun isAllowedPermissionOrigin(
        scheme: String?,
        host: String?,
        port: Int,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        val s = scheme?.lowercase() ?: return false
        if (s != "http") return false
        if (!isLoopbackHost(host)) return false
        return port == whisperPort || port == -1
    }

    fun isAllowedPermissionOriginUri(
        origin: Uri?,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): Boolean {
        if (origin == null) return false
        return isAllowedPermissionOrigin(origin.scheme, origin.host, origin.port, whisperPort)
    }

    /**
     * Classifies WebView link navigations:
     * - Loopback Whisper URLs stay inside the WebView.
     * - Main-frame external `https://` links open in the system browser.
     * - All other schemes (plaintext external HTTP, file://, content://, javascript:, intent://) are blocked.
     */
    fun classifyNavigation(
        scheme: String?,
        host: String?,
        port: Int,
        isForMainFrame: Boolean,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): NavigationAction {
        if (isAllowedWhisperNavigation(scheme, host, port, whisperPort)) {
            return NavigationAction.ALLOW_IN_WEBVIEW
        }
        if (isForMainFrame && scheme?.lowercase() == "https" && !host.isNullOrBlank()) {
            return NavigationAction.OPEN_EXTERNAL_BROWSER
        }
        return NavigationAction.BLOCK
    }

    fun classifyNavigationUri(
        uri: Uri?,
        isForMainFrame: Boolean,
        whisperPort: Int = QVeilEngineClient.WHISPER_PORT
    ): NavigationAction {
        if (uri == null) return NavigationAction.BLOCK
        return classifyNavigation(uri.scheme, uri.host, uri.port, isForMainFrame, whisperPort)
    }

    /**
     * Normalizes HTML `<input type="file" accept="...">` entries into Android `OpenDocument`
     * MIME types, converting file extensions (e.g. `.png`) and always falling back to wildcard MIME.
     */
    fun normalizeAcceptMimeTypes(
        acceptTypes: Array<String>?,
        extensionResolver: (String) -> String? = { ext ->
            try {
                MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)
            } catch (_: Throwable) {
                null
            } ?: fallbackExtensionMimes[ext]
        }
    ): Array<String> {
        if (acceptTypes == null || acceptTypes.isEmpty()) return arrayOf("*/*")
        val resolved = LinkedHashSet<String>()
        for (entry in acceptTypes) {
            for (token in entry.split(",")) {
                val clean = token.trim().lowercase()
                if (clean.isEmpty()) continue
                if (clean == "*/*") return arrayOf("*/*")
                if (clean.startsWith(".")) {
                    val ext = clean.removePrefix(".")
                    val mapped = extensionResolver(ext)
                    if (mapped != null && mapped.contains('/')) {
                        resolved.add(mapped)
                    } else {
                        return arrayOf("*/*")
                    }
                } else if (clean.contains('/')) {
                    resolved.add(clean)
                }
            }
        }
        return if (resolved.isEmpty()) arrayOf("*/*") else resolved.toTypedArray()
    }

    fun sanitizeDownloadFileName(rawName: String?, fallback: String = "whisper-download"): String {
        val base = (rawName ?: "")
            .replace('\\', '/')
            .substringAfterLast('/')
            .trim()
        if (base.isBlank() || base == "." || base == "..") return fallback
        val cleaned = base
            .replace('\u0000', '_')
            .replace(Regex("""[\r\n\t]"""), " ")
            .replace("..", "_")
            .trim()
            .trimStart('.')
            .take(120)
            .trim()
        return if (cleaned.isBlank() || cleaned.all { it == '_' || it == '.' }) fallback else cleaned
    }
}

/**
 * Validated subscription activation deep link (`qveil://activate?k=QV-...[&issuer=...]`).
 */
data class ParsedActivateUri(
    val accessKey: String,
    val issuerUrl: String,
    val rawUri: String
)

/**
 * Validated BYO Q-Veil custom server URI (`qveil-node://<host>:<port>?id=<64-hex>&roles=...`).
 */
data class ParsedNodeUri(
    val id: String,
    val host: String,
    val port: Int,
    val identityIdHex: String,
    val roles: List<String>,
    val label: String,
    val tlsFingerprintSha256: String? = null,
    val whisperPort: Int? = null,
    val rawUri: String
)

/**
 * Pure Kotlin parser & fail-closed SSRF/injection validator for Wave 132D deep links:
 *  - `qveil://activate?k=QV-XXXX-XXXX-XXXX-XXXX[&issuer=https://vpn.tsotchke.net]`
 *  - `qveil-node://<host>:<port>?id=<64-hex>&roles=exit,whisper,drop&label=<name>&pin=<sha256>`
 *
 * Zero Android runtime dependencies so every rule is exhaustively JVM unit-testable.
 */
object QVeilDeepLinkParser {
    const val DEFAULT_ISSUER_URL = "https://vpn.tsotchke.net"
    private const val MAX_URI_LENGTH = 2048

    private val accessKeyRegex = Regex("""^QV-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){3,7}$""")
    private val hex64Regex = Regex("""^[0-9a-f]{64}$""")
    private val dnsLabelRegex = Regex("""^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$""")
    private val allowedNodeRoles = setOf("exit", "guard", "overlay", "whisper", "drop", "rendezvous")

    private fun hasControlChars(s: String): Boolean =
        s.any { ch -> ch.code < 0x20 || ch.code == 0x7f }

    fun validateAccessKey(raw: String?): String? {
        if (raw == null || hasControlChars(raw)) return null
        val normalized = raw.trim().uppercase()
        return if (accessKeyRegex.matches(normalized)) normalized else null
    }

    private val canonicalIpv4OctetRegex = Regex("""^(?:0|[1-9]\d{0,2})$""")
    private val nonCanonicalNumericIpRegex = Regex("""^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$""")

    private fun isPrivateOrMetadataIPv4Bytes(bytes: ByteArray): Boolean {
        if (bytes.size != 4) return true
        val a = bytes[0].toInt() and 0xff
        val b = bytes[1].toInt() and 0xff
        return a == 0 ||
            a == 10 ||
            a == 127 ||
            (a == 100 && b in 64..127) || // CGNAT 100.64.0.0/10
            (a == 169 && b == 254) ||     // Link-local & cloud metadata 169.254.0.0/16
            (a == 172 && b in 16..31) ||  // RFC 1918
            (a == 192 && b == 168) ||     // RFC 1918
            (a == 198 && b in 18..19) ||  // Benchmarking 198.18.0.0/15
            a >= 224                      // Multicast / reserved / broadcast
    }

    private fun parseCanonicalIPv4Literal(host: String): Inet4Address? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0 until 4) {
            if (!canonicalIpv4OctetRegex.matches(parts[i])) return null
            val octet = parts[i].toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            bytes[i] = octet.toByte()
        }
        return try {
            InetAddress.getByAddress(bytes) as? Inet4Address
        } catch (_: Exception) {
            null
        }
    }

    private fun parseIPv6LiteralNoDns(unbracketed: String): InetAddress? {
        if (!unbracketed.contains(':') || unbracketed.contains('%')) return null
        if (!unbracketed.all { it in "0123456789abcdef:." }) return null
        return try {
            InetAddress.getByName("[$unbracketed]")
        } catch (_: Exception) {
            null
        }
    }

    private fun isBlockedIPv6Address(addr: Inet6Address, allowLoopback: Boolean): Boolean {
        if (addr.isLoopbackAddress) return !allowLoopback
        if (addr.isAnyLocalAddress || addr.isLinkLocalAddress || addr.isSiteLocalAddress || addr.isMulticastAddress) {
            return true
        }
        val b = addr.address
        if (b.size != 16) return true
        val b0 = b[0].toInt() and 0xff
        val b1 = b[1].toInt() and 0xff
        val b2 = b[2].toInt() and 0xff
        val b3 = b[3].toInt() and 0xff

        // IPv4-compatible IPv6 ::/96 (bytes 0..11 == 0; ::1 already handled above)
        if ((0..11).all { b[it].toInt() == 0 }) return true
        // IPv4-mapped IPv6 ::ffff:0:0/96
        if ((0..9).all { b[it].toInt() == 0 } && (b[10].toInt() and 0xff) == 0xff && (b[11].toInt() and 0xff) == 0xff) {
            return true
        }
        // IPv4-translated ::ffff:0:0:0/96
        if ((0..7).all { b[it].toInt() == 0 } &&
            (b[8].toInt() and 0xff) == 0xff && (b[9].toInt() and 0xff) == 0xff &&
            b[10].toInt() == 0 && b[11].toInt() == 0
        ) {
            return true
        }
        // NAT64 64:ff9b::/96 & local-use 64:ff9b:1::/48
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xff && b3 == 0x9b) return true
        // 6to4 2002::/16
        if (b0 == 0x20 && b1 == 0x02) return true
        // Teredo 2001:0000::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) return true
        // ULA fc00::/7
        if ((b0 and 0xfe) == 0xfc) return true
        // Link-local fe80::/10 and site-local fec0::/10
        if (b0 == 0xfe && (b1 and 0xc0) == 0x80) return true
        if (b0 == 0xfe && (b1 and 0xc0) == 0xc0) return true
        // Multicast ff00::/8
        if (b0 == 0xff) return true
        // Documentation 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0d && b3 == 0xb8) return true
        // Discard-only 0100::/64
        if (b0 == 0x01 && b1 == 0x00 && (2..7).all { b[it].toInt() == 0 }) return true

        return false
    }

    private fun isLoopbackHost(host: String): Boolean {
        val h = host.trim().lowercase().trim('[', ']').trimEnd('.')
        if (h == "localhost" || h.endsWith(".localhost")) return true
        if (h.contains(':')) {
            val addr = parseIPv6LiteralNoDns(h) ?: return false
            // Never treat IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1) as an allowed loopback host
            if (addr !is Inet6Address) return false
            return addr.isLoopbackAddress
        }
        val v4 = parseCanonicalIPv4Literal(h) ?: return false
        return v4.isLoopbackAddress
    }

    fun isSafeHost(rawHost: String, allowLoopback: Boolean): Boolean {
        val host = rawHost.trim()
        if (host.isEmpty() || host.length > 253 || host != rawHost) return false
        if (hasControlChars(host) || host.any { it in " \t\r\n/\\@<>\"'`;?&#%" }) return false
        val unbracketed = if (host.startsWith("[") && host.endsWith("]") && host.contains(':')) {
            host.substring(1, host.length - 1)
        } else {
            if (host.contains('[') || host.contains(']')) return false
            host
        }
        val lower = unbracketed.lowercase().trimEnd('.')
        if (lower.isEmpty()) return false
        if (lower == "metadata.google.internal" ||
            lower == "metadata.goog" ||
            lower == "metadata" ||
            lower.endsWith(".internal") ||
            lower.endsWith(".local")
        ) {
            return false
        }
        if (lower == "localhost" || lower.endsWith(".localhost")) {
            return allowLoopback
        }
        if (lower.contains(':')) {
            val parsed = parseIPv6LiteralNoDns(lower) ?: return false
            // Any IPv6 literal that InetAddress converts to Inet4Address is IPv4-mapped (::ffff:0:0/96): always block!
            if (parsed !is Inet6Address) return false
            return !isBlockedIPv6Address(parsed, allowLoopback)
        }
        val v4 = parseCanonicalIPv4Literal(lower)
        if (v4 != null) {
            if (v4.isLoopbackAddress) return allowLoopback
            if (v4.isAnyLocalAddress || v4.isLinkLocalAddress || v4.isSiteLocalAddress || v4.isMulticastAddress) {
                return false
            }
            return !isPrivateOrMetadataIPv4Bytes(v4.address)
        }
        if (nonCanonicalNumericIpRegex.matches(lower)) {
            return false
        }
        val labels = lower.split('.')
        if (labels.isEmpty() || labels.last().all { it.isDigit() }) {
            return false
        }
        return labels.all { dnsLabelRegex.matches(it) }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawK = if (eq >= 0) pair.substring(0, eq) else pair
            val rawV = if (eq >= 0) pair.substring(eq + 1) else ""
            val k = decodeUrlPart(rawK).trim().lowercase()
            if (k.isEmpty()) continue
            out[k] = decodeUrlPart(rawV)
        }
        return out
    }

    private fun decodeUrlPart(s: String): String = try {
        java.net.URLDecoder.decode(s, Charsets.UTF_8.name())
    } catch (_: Exception) {
        s
    }

    fun isSafeIssuerUrl(rawUrl: String, allowLoopbackForTest: Boolean = false): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.length > 512 || hasControlChars(trimmed)) return false
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return false
        }
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host ?: return false
        if (uri.userInfo != null || uri.rawFragment != null) return false
        val port = uri.port
        if (port != -1 && (port !in 1..65535 || port == 25)) return false
        if (isLoopbackHost(host)) {
            if (!allowLoopbackForTest) return false
            return scheme == "http" || scheme == "https"
        }
        if (scheme != "https") return false
        return isSafeHost(host, allowLoopback = false)
    }

    fun parseActivateUri(raw: String?, allowLoopbackForTest: Boolean = false): ParsedActivateUri? {
        if (raw == null || raw.isEmpty() || raw.length > MAX_URI_LENGTH) return null
        if (hasControlChars(raw)) return null
        val trimmed = raw.trim()
        if (trimmed != raw || trimmed.any { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) return null
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }
        if (uri.scheme?.lowercase() != "qveil") return null
        if (uri.host?.lowercase() != "activate") return null
        if (uri.userInfo != null || uri.rawFragment != null) return null
        val path = uri.rawPath ?: ""
        if (path.isNotEmpty() && path != "/") return null

        val params = parseQueryParams(uri.rawQuery)
        val accessKey = validateAccessKey(params["k"]) ?: return null
        val rawIssuer = params["issuer"]?.trim()?.trimEnd('/')
        val issuerUrl = if (rawIssuer.isNullOrEmpty()) {
            DEFAULT_ISSUER_URL
        } else {
            if (!isSafeIssuerUrl(rawIssuer, allowLoopbackForTest = allowLoopbackForTest)) return null
            rawIssuer
        }
        return ParsedActivateUri(
            accessKey = accessKey,
            issuerUrl = issuerUrl,
            rawUri = trimmed
        )
    }

    fun parseNodeUri(raw: String?, allowLoopback: Boolean = false): ParsedNodeUri? {
        if (raw == null || raw.isEmpty() || raw.length > MAX_URI_LENGTH) return null
        if (hasControlChars(raw)) return null
        val trimmed = raw.trim()
        if (trimmed != raw || trimmed.any { it == ' ' || it == '\t' || it == '\r' || it == '\n' }) return null
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }
        if (uri.scheme?.lowercase() != "qveil-node") return null
        if (uri.userInfo != null || uri.rawFragment != null) return null
        val path = uri.rawPath ?: ""
        if (path.isNotEmpty() && path != "/") return null
        val host = uri.host ?: return null
        if (!isSafeHost(host, allowLoopback)) return null
        val port = uri.port
        if (port !in 1..65535 || port == 25) return null

        val params = parseQueryParams(uri.rawQuery)
        val idHex = params["id"]?.trim()?.lowercase() ?: return null
        if (!hex64Regex.matches(idHex)) return null

        val rolesRaw = params["roles"]?.trim()
        val roles = if (rolesRaw.isNullOrEmpty()) {
            listOf("exit", "whisper")
        } else {
            if (hasControlChars(rolesRaw)) return null
            val parsed = LinkedHashSet<String>()
            for (tok in rolesRaw.split(',')) {
                val r = tok.trim().lowercase()
                if (r.isEmpty()) continue
                if (r !in allowedNodeRoles) return null
                parsed.add(r)
            }
            if (parsed.isEmpty()) return null
            parsed.toList()
        }

        val pinRaw = params["pin"]?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (pinRaw != null && !hex64Regex.matches(pinRaw)) return null

        val rawLabel = params["label"]?.trim().orEmpty()
        if (hasControlChars(rawLabel) || rawLabel.any { it in "<>\"'`" }) return null
        val label = rawLabel.ifEmpty { host }.take(64)

        val wpStr = params["whisper_port"]?.trim()?.takeIf { it.isNotEmpty() }
        val whisperPort = if (wpStr != null) {
            val p = wpStr.toIntOrNull() ?: return null
            if (p !in 1..65535 || p == 25) return null
            p
        } else {
            null
        }

        return ParsedNodeUri(
            id = "node-${idHex.substring(0, 16)}",
            host = host,
            port = port,
            identityIdHex = idHex,
            roles = roles,
            label = label,
            tlsFingerprintSha256 = pinRaw,
            whisperPort = whisperPort,
            rawUri = trimmed
        )
    }
}
