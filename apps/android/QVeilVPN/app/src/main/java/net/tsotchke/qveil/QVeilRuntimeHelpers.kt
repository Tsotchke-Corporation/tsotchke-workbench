package net.tsotchke.qveil

import android.net.Uri
import android.webkit.MimeTypeMap
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.net.URI

/**
 * Redacts tokens, cookies, and shared secrets before any native process output reaches
 * Android Logcat or the in-memory diagnostic ring buffer.
 */
object LogRedactor {
    private val patternRedactions = listOf(
        Regex("""([?&]token=)[^&\s"']+""", RegexOption.IGNORE_CASE) to "$1[REDACTED]",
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
