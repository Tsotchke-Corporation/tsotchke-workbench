package net.tsotchke.qveil

import java.io.BufferedInputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Calendar
import java.util.Date
import java.util.Locale

data class WhisperProfile(
    val idHex: String = "",
    val displayName: String = "",
    val p2pAddr: String = "",
    val relayUrl: String = "",
    val bundleRawJson: String = "",
    val mailboxTag: String = "",
    val vpnConnected: Boolean = false,
    val requireVpn: Boolean = false,
    val showMessagePreviews: Boolean = false
)

data class WhisperContact(
    val idHex: String,
    val displayName: String,
    val p2pAddr: String = "",
    val safetyNumber: String = "",
    val verified: Boolean = false,
    val addedAtUnix: Long = 0L,
    val p2pStatus: String = "relay"
)

data class WhisperGroup(
    val groupId: String,
    val name: String,
    val members: List<String> = emptyList(),
    val createdAt: Long = 0L,
    val epoch: Long = 1L
)

data class WhisperAttachment(
    val fileId: String,
    val name: String,
    val mimeType: String = "application/octet-stream",
    val size: Long = 0L,
    val merkleRootHex: String = ""
) {
    val isImage: Boolean
        get() = mimeType.lowercase(Locale.US).startsWith("image/")
    val isAudio: Boolean
        get() = mimeType.lowercase(Locale.US).startsWith("audio/")
}

data class WhisperMessage(
    val id: String,
    val peerIdHex: String,
    val senderIdHex: String = "",
    val direction: String = "in", // "in" | "out"
    val body: String = "",
    val replyToId: String = "",
    val attachmentRootHex: String = "",
    val attachmentName: String = "",
    val epoch: Long = 0L,
    val msgNum: Long = 0L,
    val timestampUnix: Long = 0L,
    val expiresAtUnix: Long = 0L,
    val reactions: Map<String, List<String>> = emptyMap(),
    val editedAt: Long = 0L,
    val deleted: Boolean = false,
    val deliveryState: String = "",
    val transport: String = "",
    val attachment: WhisperAttachment? = null
) {
    val isOutgoing: Boolean get() = direction.equals("out", ignoreCase = true)
}

data class WhisperDevice(
    val deviceId: String,
    val name: String,
    val platform: String,
    val addedAt: Long = 0L,
    val lastSyncAt: Long = 0L,
    val revoked: Boolean = false
)

data class WhisperDevicesState(
    val accountId: String = "",
    val deviceId: String = "",
    val syncEpoch: Long = 0L,
    val syncMailboxId: String = "",
    val devices: List<WhisperDevice> = emptyList()
)

data class WhisperLinkBundleResult(
    val linkBundle: String,
    val qrLinkBundle: String,
    val accountId: String = "",
    val syncEpoch: Long = 0L,
    val syncMailboxId: String = "",
    val expiresInSeconds: Long = 300L
)

data class WhisperDropJob(
    val id: String,
    val dropId: String,
    val status: String, // "running" | "completed" | "failed"
    val filename: String = "",
    val doneChunks: Int = 0,
    val totalChunks: Int = 0,
    val bytesDone: Long = 0L,
    val totalBytes: Long = 0L,
    val savedPath: String = "",
    val sha256: String = "",
    val error: String = "",
    val startedAt: Long = 0L,
    val completedAt: Long = 0L
)

data class WhisperIncomingCall(
    val callId: String,
    val peerIdHex: String,
    val mediaMode: String, // "audio" | "video"
    val timestampUnix: Long
)

data class WhisperSseEvent(
    val type: String,
    val peerIdHex: String = "",
    val groupId: String = "",
    val msgId: String = "",
    val emoji: String = "",
    val receiptKind: String = "",
    val message: WhisperMessage? = null,
    val contact: WhisperContact? = null,
    val group: WhisperGroup? = null,
    val callId: String = "",
    val callKind: String = "",
    val callMediaMode: String = "audio",
    val senderName: String = "",
    val preview: String = "",
    val vpnConnected: Boolean? = null,
    val timestampUnix: Long = 0L
)

data class WhisperApiResult<T>(
    val ok: Boolean,
    val value: T? = null,
    val error: String? = null,
    val queuedOffline: Boolean = false,
    val statusCode: Int = 0
)

/**
 * Pure-Kotlin RFC 8259 JSON parser & serializer with zero Android runtime dependencies
 * so all Whisper models, invites, and API responses are 100% unit-testable on the JVM.
 */
object WhisperJson {
    private class Parser(private val src: String) {
        var idx = 0

        fun parseValue(): Any? {
            skipWs()
            if (idx >= src.length) return null
            return when (src[idx]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> if (src.startsWith("true", idx)) { idx += 4; true } else null
                'f' -> if (src.startsWith("false", idx)) { idx += 5; false } else null
                'n' -> if (src.startsWith("null", idx)) { idx += 4; null } else null
                else -> parseNumber()
            }
        }

        fun parseObject(): Map<String, Any?>? {
            skipWs()
            if (idx >= src.length || src[idx] != '{') return null
            idx++
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (idx < src.length && src[idx] == '}') {
                idx++
                return map
            }
            while (idx < src.length) {
                skipWs()
                val key = parseString() ?: return null
                skipWs()
                if (idx >= src.length || src[idx] != ':') return null
                idx++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (idx >= src.length) return null
                when (src[idx]) {
                    ',' -> idx++
                    '}' -> {
                        idx++
                        return map
                    }
                    else -> return null
                }
            }
            return null
        }

        fun parseArray(): List<Any?>? {
            skipWs()
            if (idx >= src.length || src[idx] != '[') return null
            idx++
            val list = ArrayList<Any?>()
            skipWs()
            if (idx < src.length && src[idx] == ']') {
                idx++
                return list
            }
            while (idx < src.length) {
                list.add(parseValue())
                skipWs()
                if (idx >= src.length) return null
                when (src[idx]) {
                    ',' -> idx++
                    ']' -> {
                        idx++
                        return list
                    }
                    else -> return null
                }
            }
            return null
        }

        fun parseString(): String? {
            if (idx >= src.length || src[idx] != '"') return null
            idx++
            val sb = StringBuilder()
            while (idx < src.length) {
                val c = src[idx++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (idx >= src.length) return null
                        when (val esc = src[idx++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (idx + 4 > src.length) return null
                                val code = src.substring(idx, idx + 4).toIntOrNull(16) ?: return null
                                sb.append(code.toChar())
                                idx += 4
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            return null
        }

        fun parseNumber(): Number? {
            val start = idx
            var isFloat = false
            if (idx < src.length && src[idx] == '-') idx++
            while (idx < src.length && src[idx].isDigit()) idx++
            if (idx < src.length && src[idx] == '.') {
                isFloat = true
                idx++
                while (idx < src.length && src[idx].isDigit()) idx++
            }
            if (idx < src.length && (src[idx] == 'e' || src[idx] == 'E')) {
                isFloat = true
                idx++
                if (idx < src.length && (src[idx] == '+' || src[idx] == '-')) idx++
                while (idx < src.length && src[idx].isDigit()) idx++
            }
            if (idx == start) return null
            val raw = src.substring(start, idx)
            return if (isFloat) raw.toDoubleOrNull() else raw.toLongOrNull() ?: raw.toDoubleOrNull()
        }

        fun skipWs() {
            while (idx < src.length && src[idx].isWhitespace()) idx++
        }

        fun skipRawValue(): String? {
            skipWs()
            if (idx >= src.length) return null
            val start = idx
            when (src[idx]) {
                '{' -> {
                    var depth = 0
                    var inStr = false
                    var esc = false
                    while (idx < src.length) {
                        val c = src[idx++]
                        if (inStr) {
                            if (esc) esc = false
                            else if (c == '\\') esc = true
                            else if (c == '"') inStr = false
                        } else {
                            when (c) {
                                '"' -> inStr = true
                                '{' -> depth++
                                '}' -> {
                                    depth--
                                    if (depth == 0) return src.substring(start, idx)
                                }
                            }
                        }
                    }
                    return null
                }
                '[' -> {
                    var depth = 0
                    var inStr = false
                    var esc = false
                    while (idx < src.length) {
                        val c = src[idx++]
                        if (inStr) {
                            if (esc) esc = false
                            else if (c == '\\') esc = true
                            else if (c == '"') inStr = false
                        } else {
                            when (c) {
                                '"' -> inStr = true
                                '[' -> depth++
                                ']' -> {
                                    depth--
                                    if (depth == 0) return src.substring(start, idx)
                                }
                            }
                        }
                    }
                    return null
                }
                '"' -> {
                    parseString() ?: return null
                    return src.substring(start, idx)
                }
                else -> {
                    parseValue()
                    return src.substring(start, idx)
                }
            }
        }
    }

    fun parseObject(src: String): Map<String, Any?>? {
        if (src.isBlank()) return null
        val p = Parser(src)
        return p.parseObject()
    }

    /**
     * Extracts the exact verbatim JSON substring for a top-level field of a JSON object
     * (critical for preserving signed PreKeyBundle JSON byte-for-byte without reordering).
     */
    fun extractTopLevelRawField(src: String, targetKey: String): String? {
        val p = Parser(src)
        p.skipWs()
        if (p.idx >= src.length || src[p.idx] != '{') return null
        p.idx++
        p.skipWs()
        if (p.idx < src.length && src[p.idx] == '}') return null
        while (p.idx < src.length) {
            p.skipWs()
            val key = p.parseString() ?: return null
            p.skipWs()
            if (p.idx >= src.length || src[p.idx] != ':') return null
            p.idx++
            val rawVal = p.skipRawValue() ?: return null
            if (key == targetKey) return rawVal
            p.skipWs()
            if (p.idx >= src.length) return null
            when (src[p.idx]) {
                ',' -> p.idx++
                '}' -> return null
                else -> return null
            }
        }
        return null
    }

    fun escapeString(raw: String): String {
        val sb = StringBuilder(raw.length + 8)
        sb.append('"')
        for (c in raw) {
            when (c) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (c.code < 0x20) {
                        sb.append("\\u%04x".format(c.code))
                    } else {
                        sb.append(c)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    fun encodeObject(fields: List<Pair<String, Any?>>): String {
        val sb = StringBuilder("{")
        var first = true
        for ((k, v) in fields) {
            if (!first) sb.append(',')
            first = false
            sb.append(escapeString(k)).append(':')
            appendValue(sb, v)
        }
        sb.append('}')
        return sb.toString()
    }

    data class RawJson(val json: String)

    private fun appendValue(sb: StringBuilder, v: Any?) {
        when (v) {
            null -> sb.append("null")
            is RawJson -> sb.append(v.json)
            is String -> sb.append(escapeString(v))
            is Boolean -> sb.append(if (v) "true" else "false")
            is Number -> sb.append(v.toString())
            is List<*> -> {
                sb.append('[')
                v.forEachIndexed { idx, item ->
                    if (idx > 0) sb.append(',')
                    appendValue(sb, item)
                }
                sb.append(']')
            }
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, mv) in v) {
                    if (!first) sb.append(',')
                    first = false
                    sb.append(escapeString(k.toString())).append(':')
                    appendValue(sb, mv)
                }
                sb.append('}')
            }
            else -> sb.append(escapeString(v.toString()))
        }
    }

    fun str(map: Map<String, Any?>?, key: String, default: String = ""): String =
        (map?.get(key) as? String) ?: default

    fun longVal(map: Map<String, Any?>?, key: String, default: Long = 0L): Long =
        when (val v = map?.get(key)) {
            is Number -> v.toLong()
            is String -> v.toLongOrNull() ?: default
            else -> default
        }

    fun intVal(map: Map<String, Any?>?, key: String, default: Int = 0): Int =
        longVal(map, key, default.toLong()).toInt()

    fun boolVal(map: Map<String, Any?>?, key: String, default: Boolean = false): Boolean =
        (map?.get(key) as? Boolean) ?: default

    @Suppress("UNCHECKED_CAST")
    fun obj(map: Map<String, Any?>?, key: String): Map<String, Any?>? =
        map?.get(key) as? Map<String, Any?>

    @Suppress("UNCHECKED_CAST")
    fun arr(map: Map<String, Any?>?, key: String): List<Any?> =
        (map?.get(key) as? List<Any?>) ?: emptyList()
}

/**
 * Pure-Kotlin parsing & formatting helpers for Whisper Invite Cards, Safety Numbers,
 * messages, attachments, and SSE events.
 */
object WhisperModelParser {
    fun parseProfile(rawJson: String): WhisperProfile? {
        val obj = WhisperJson.parseObject(rawJson) ?: return null
        val bundleRaw = WhisperJson.extractTopLevelRawField(rawJson, "bundle") ?: ""
        return WhisperProfile(
            idHex = WhisperJson.str(obj, "idHex").lowercase(Locale.US),
            displayName = WhisperJson.str(obj, "displayName"),
            p2pAddr = WhisperJson.str(obj, "p2pAddr"),
            relayUrl = WhisperJson.str(obj, "relayUrl"),
            bundleRawJson = bundleRaw,
            mailboxTag = WhisperJson.str(obj, "mailboxTag"),
            vpnConnected = WhisperJson.boolVal(obj, "vpnConnected"),
            requireVpn = WhisperJson.boolVal(obj, "requireVpn"),
            showMessagePreviews = WhisperJson.boolVal(obj, "showMessagePreviews")
        )
    }

    fun parseContact(map: Map<String, Any?>, p2pMap: Map<String, String> = emptyMap()): WhisperContact? {
        val id = WhisperJson.str(map, "idHex").trim().lowercase(Locale.US)
        if (id.isEmpty()) return null
        val name = WhisperJson.str(map, "displayName").ifBlank { "peer-${id.take(8)}" }
        return WhisperContact(
            idHex = id,
            displayName = name,
            p2pAddr = WhisperJson.str(map, "p2pAddr"),
            safetyNumber = WhisperJson.str(map, "safetyNumber"),
            verified = WhisperJson.boolVal(map, "verified"),
            addedAtUnix = WhisperJson.longVal(map, "addedAtUnix"),
            p2pStatus = p2pMap[id] ?: "relay"
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseContactsList(rawJson: String, p2pMap: Map<String, String> = emptyMap()): List<WhisperContact> {
        val root = WhisperJson.parseObject(rawJson) ?: return emptyList()
        val list = WhisperJson.arr(root, "contacts")
        return list.mapNotNull { (it as? Map<String, Any?>)?.let { m -> parseContact(m, p2pMap) } }
    }

    @Suppress("UNCHECKED_CAST")
    fun parseGroup(map: Map<String, Any?>): WhisperGroup? {
        val gid = WhisperJson.str(map, "groupId").trim()
        if (gid.isEmpty()) return null
        val members = WhisperJson.arr(map, "members").mapNotNull { (it as? String)?.trim()?.lowercase(Locale.US) }
        return WhisperGroup(
            groupId = gid,
            name = WhisperJson.str(map, "name").ifBlank { gid },
            members = members,
            createdAt = WhisperJson.longVal(map, "createdAt"),
            epoch = WhisperJson.longVal(map, "epoch", 1L)
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseGroupsList(rawJson: String): List<WhisperGroup> {
        val root = WhisperJson.parseObject(rawJson) ?: return emptyList()
        return WhisperJson.arr(root, "groups").mapNotNull { (it as? Map<String, Any?>)?.let(::parseGroup) }
    }

    @Suppress("UNCHECKED_CAST")
    fun parseMessage(map: Map<String, Any?>): WhisperMessage? {
        val id = WhisperJson.str(map, "id").trim()
        if (id.isEmpty()) return null
        val peer = WhisperJson.str(map, "peerIdHex").trim().lowercase(Locale.US)
        val reactionsRaw = WhisperJson.obj(map, "reactions")
        val reactions = LinkedHashMap<String, List<String>>()
        if (reactionsRaw != null) {
            for ((emoji, sendersAny) in reactionsRaw) {
                val senders = (sendersAny as? List<Any?>)?.mapNotNull { it as? String } ?: emptyList()
                if (senders.isNotEmpty()) reactions[emoji] = senders
            }
        }
        val attObj = WhisperJson.obj(map, "attachment")
        val att = attObj?.let {
            val fid = WhisperJson.str(it, "fileId")
            if (fid.isNotEmpty()) {
                WhisperAttachment(
                    fileId = fid,
                    name = WhisperJson.str(it, "name", "attachment"),
                    mimeType = WhisperJson.str(it, "mimeType", "application/octet-stream"),
                    size = WhisperJson.longVal(it, "size"),
                    merkleRootHex = WhisperJson.str(it, "merkleRootHex")
                )
            } else null
        }
        return WhisperMessage(
            id = id,
            peerIdHex = peer,
            senderIdHex = WhisperJson.str(map, "senderIdHex").trim().lowercase(Locale.US),
            direction = WhisperJson.str(map, "direction", "in"),
            body = WhisperJson.str(map, "body"),
            replyToId = WhisperJson.str(map, "replyToId"),
            attachmentRootHex = WhisperJson.str(map, "attachmentRootHex"),
            attachmentName = WhisperJson.str(map, "attachmentName"),
            epoch = WhisperJson.longVal(map, "epoch"),
            msgNum = WhisperJson.longVal(map, "msgNum"),
            timestampUnix = normalizeUnixSec(WhisperJson.longVal(map, "timestampUnix")),
            expiresAtUnix = normalizeUnixSec(WhisperJson.longVal(map, "expiresAtUnix")),
            reactions = reactions,
            editedAt = normalizeUnixSec(WhisperJson.longVal(map, "editedAt")),
            deleted = WhisperJson.boolVal(map, "deleted"),
            deliveryState = WhisperJson.str(map, "deliveryState"),
            transport = WhisperJson.str(map, "transport"),
            attachment = att
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseMessagesList(rawJson: String): List<WhisperMessage> {
        val root = WhisperJson.parseObject(rawJson) ?: return emptyList()
        return WhisperJson.arr(root, "messages").mapNotNull { (it as? Map<String, Any?>)?.let(::parseMessage) }
    }

    @Suppress("UNCHECKED_CAST")
    fun parseP2PStatus(rawJson: String): Map<String, String> {
        val root = WhisperJson.parseObject(rawJson) ?: return emptyMap()
        val contacts = WhisperJson.obj(root, "contacts") ?: return emptyMap()
        val out = LinkedHashMap<String, String>()
        for ((k, v) in contacts) {
            val m = v as? Map<String, Any?> ?: continue
            val st = WhisperJson.str(m, "status", "relay")
            out[k.trim().lowercase(Locale.US)] = st
        }
        return out
    }

    @Suppress("UNCHECKED_CAST")
    fun parseDevicesState(rawJson: String): WhisperDevicesState? {
        val root = WhisperJson.parseObject(rawJson) ?: return null
        val devs = WhisperJson.arr(root, "devices").mapNotNull { item ->
            val m = item as? Map<String, Any?> ?: return@mapNotNull null
            val devId = WhisperJson.str(m, "deviceId")
            if (devId.isEmpty()) return@mapNotNull null
            WhisperDevice(
                deviceId = devId,
                name = WhisperJson.str(m, "name").ifBlank { WhisperJson.str(m, "deviceName", devId) },
                platform = WhisperJson.str(m, "platform", "unknown"),
                addedAt = normalizeUnixSec(WhisperJson.longVal(m, "addedAt")),
                lastSyncAt = normalizeUnixSec(WhisperJson.longVal(m, "lastSyncAt")),
                revoked = WhisperJson.boolVal(m, "revoked")
            )
        }
        return WhisperDevicesState(
            accountId = WhisperJson.str(root, "accountId"),
            deviceId = WhisperJson.str(root, "deviceId"),
            syncEpoch = WhisperJson.longVal(root, "syncEpoch"),
            syncMailboxId = WhisperJson.str(root, "syncMailboxId"),
            devices = devs
        )
    }

    fun parseLinkBundleResult(rawJson: String): WhisperLinkBundleResult? {
        val root = WhisperJson.parseObject(rawJson) ?: return null
        val bundle = WhisperJson.str(root, "linkBundle")
        if (bundle.isBlank()) return null
        return WhisperLinkBundleResult(
            linkBundle = bundle,
            qrLinkBundle = WhisperJson.str(root, "qrLinkBundle").ifBlank { bundle },
            accountId = WhisperJson.str(root, "accountId"),
            syncEpoch = WhisperJson.longVal(root, "syncEpoch"),
            syncMailboxId = WhisperJson.str(root, "syncMailboxId"),
            expiresInSeconds = WhisperJson.longVal(root, "expiresInSeconds", 300L)
        )
    }

    @Suppress("UNCHECKED_CAST")
    fun parseDropJobs(rawJson: String): List<WhisperDropJob> {
        val root = WhisperJson.parseObject(rawJson) ?: return emptyList()
        return WhisperJson.arr(root, "jobs").mapNotNull { item ->
            val m = item as? Map<String, Any?> ?: return@mapNotNull null
            val id = WhisperJson.str(m, "id")
            if (id.isEmpty()) return@mapNotNull null
            WhisperDropJob(
                id = id,
                dropId = WhisperJson.str(m, "dropId"),
                status = WhisperJson.str(m, "status", "running"),
                filename = WhisperJson.str(m, "filename"),
                doneChunks = WhisperJson.intVal(m, "doneChunks"),
                totalChunks = WhisperJson.intVal(m, "totalChunks"),
                bytesDone = WhisperJson.longVal(m, "bytesDone"),
                totalBytes = WhisperJson.longVal(m, "totalBytes"),
                savedPath = WhisperJson.str(m, "savedPath"),
                sha256 = WhisperJson.str(m, "sha256"),
                error = WhisperJson.str(m, "error"),
                startedAt = normalizeUnixSec(WhisperJson.longVal(m, "startedAt")),
                completedAt = normalizeUnixSec(WhisperJson.longVal(m, "completedAt"))
            )
        }
    }

    fun parseSseEvent(eventName: String?, dataJson: String): WhisperSseEvent? {
        val obj = WhisperJson.parseObject(dataJson) ?: return null
        val type = (eventName?.takeIf { it.isNotBlank() } ?: WhisperJson.str(obj, "type")).lowercase(Locale.US)
        if (type.isBlank()) return null
        val msg = WhisperJson.obj(obj, "message")?.let(::parseMessage)
        val contact = WhisperJson.obj(obj, "contact")?.let { parseContact(it) }
        val group = WhisperJson.obj(obj, "group")?.let(::parseGroup)
        val callSig = WhisperJson.obj(obj, "callSignal")
        val vpnConn = obj["vpnConnected"] as? Boolean
        return WhisperSseEvent(
            type = type,
            peerIdHex = WhisperJson.str(obj, "peerIdHex").trim().lowercase(Locale.US),
            groupId = WhisperJson.str(obj, "groupId").trim(),
            msgId = WhisperJson.str(obj, "msgId").trim(),
            emoji = WhisperJson.str(obj, "emoji"),
            receiptKind = WhisperJson.str(obj, "receiptKind"),
            message = msg,
            contact = contact,
            group = group,
            callId = WhisperJson.str(callSig, "callId"),
            callKind = WhisperJson.str(callSig, "kind"),
            callMediaMode = WhisperJson.str(callSig, "mediaMode", "audio"),
            senderName = WhisperJson.str(obj, "senderName"),
            preview = WhisperJson.str(obj, "preview"),
            vpnConnected = vpnConn,
            timestampUnix = normalizeUnixSec(WhisperJson.longVal(obj, "timestampUnix"))
        )
    }

    fun normalizeUnixSec(ts: Long): Long = if (ts > 1_000_000_000_000L) ts / 1000L else ts
}

/**
 * Pure-Kotlin Whisper Invite Card encoder/decoder, 60-digit Safety Number matcher,
 * and mobile formatting helpers.
 */
object WhisperInviteCodec {
    sealed class ContactInputParse {
        data class Ready(
            val displayName: String,
            val p2pAddr: String,
            val bundleRawJson: String
        ) : ContactInputParse()

        data class UriNeedsFullBundle(
            val suggestedName: String,
            val peerIdHex: String,
            val message: String
        ) : ContactInputParse()

        data class Error(val reason: String) : ContactInputParse()
    }

    fun buildInviteUri(profile: WhisperProfile): String {
        if (profile.idHex.isBlank()) return ""
        val name = profile.displayName.ifBlank { "Q-Veil User" }
        val sb = StringBuilder("qveil-whisper://add?id=")
            .append(URLEncoder.encode(profile.idHex, "UTF-8"))
            .append("&name=")
            .append(URLEncoder.encode(name, "UTF-8"))
        if (profile.relayUrl.isNotBlank()) {
            sb.append("&relay=").append(URLEncoder.encode(profile.relayUrl, "UTF-8"))
        }
        return sb.toString()
    }

    fun buildInviteCardJson(profile: WhisperProfile): String {
        if (profile.bundleRawJson.isBlank()) return ""
        val fields = ArrayList<Pair<String, Any?>>(3)
        fields.add("displayName" to profile.displayName.ifBlank { "Q-Veil User" })
        if (profile.p2pAddr.isNotBlank()) {
            fields.add("p2pAddr" to profile.p2pAddr)
        }
        fields.add("bundle" to WhisperJson.RawJson(profile.bundleRawJson))
        return WhisperJson.encodeObject(fields)
    }

    fun parseContactInput(rawInput: String, typedDisplayName: String = ""): ContactInputParse {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) {
            return ContactInputParse.Error("Paste a PQ Invite Card JSON or scan a contact QR.")
        }

        val lower = trimmed.lowercase(Locale.US)
        if (lower.startsWith("qveil-whisper://add") || lower.startsWith("qveil://contact")) {
            val query = trimmed.substringAfter('?', "")
            val params = LinkedHashMap<String, String>()
            for (pair in query.split('&')) {
                val eq = pair.indexOf('=')
                if (eq > 0) {
                    val k = try { URLDecoder.decode(pair.substring(0, eq), "UTF-8") } catch (_: Exception) { pair.substring(0, eq) }
                    val v = try { URLDecoder.decode(pair.substring(eq + 1), "UTF-8") } catch (_: Exception) { pair.substring(eq + 1) }
                    params[k.lowercase(Locale.US)] = v
                }
            }
            val suggestedName = typedDisplayName.trim().ifBlank { params["name"]?.trim().orEmpty() }
            val peerId = (params["id"] ?: params["idhex"] ?: "").trim().lowercase(Locale.US)
            return ContactInputParse.UriNeedsFullBundle(
                suggestedName = suggestedName,
                peerIdHex = peerId,
                message = "Contact QR scanned! Now paste their full signed PQ Invite Card JSON (from 'Share Invite Card') to verify ML-KEM-1024 + HQC-256 + SLH-DSA keys."
            )
        }

        val jsonCandidate = if (!trimmed.startsWith("{")) {
            decodeBase64JsonIfValid(trimmed)
                ?: return ContactInputParse.Error("Invalid Invite Card format — expected JSON or Base64 PQ bundle.")
        } else {
            trimmed
        }

        val parsed = WhisperJson.parseObject(jsonCandidate)
            ?: return ContactInputParse.Error("Invalid JSON — please copy the complete PQ Invite Card.")

        val nestedBundle = WhisperJson.extractTopLevelRawField(jsonCandidate, "bundle")
        val bundleRaw = if (!nestedBundle.isNullOrBlank() && nestedBundle.trim().startsWith("{")) {
            nestedBundle.trim()
        } else {
            jsonCandidate
        }

        val bundleObj = WhisperJson.parseObject(bundleRaw)
            ?: return ContactInputParse.Error("Bundle object inside Invite Card is malformed.")
        val hasIdentityOrKeys = bundleObj.containsKey("identity") ||
            bundleObj.containsKey("kemPub") ||
            bundleObj.containsKey("idHex")
        if (!hasIdentityOrKeys) {
            return ContactInputParse.Error("JSON is missing Whisper PQ PreKey bundle fields.")
        }

        val cardName = WhisperJson.str(parsed, "displayName").trim()
        val finalName = typedDisplayName.trim().ifBlank { cardName }
        if (finalName.isBlank()) {
            return ContactInputParse.Error("Enter a display name for this contact.")
        }
        val p2pAddr = WhisperJson.str(parsed, "p2pAddr").trim()
        return ContactInputParse.Ready(
            displayName = finalName,
            p2pAddr = p2pAddr,
            bundleRawJson = bundleRaw
        )
    }

    private fun decodeBase64JsonIfValid(candidate: String): String? {
        val clean = candidate.replace("\\s+".toRegex(), "")
        if (clean.length < 24) return null
        val padded = when (clean.length % 4) {
            2 -> "$clean=="
            3 -> "$clean="
            1 -> return null
            else -> clean
        }
        return try {
            val bytes = if (clean.contains('-') || clean.contains('_')) {
                Base64.getUrlDecoder().decode(padded)
            } else {
                Base64.getDecoder().decode(padded)
            }
            val text = String(bytes, StandardCharsets.UTF_8).trim()
            if (text.startsWith("{") && text.endsWith("}")) text else null
        } catch (_: Exception) {
            null
        }
    }

    fun normalizeSafetyNumberDigits(raw: String): String = raw.filter { it.isDigit() }

    fun formatSafetyNumberGroups(raw: String): List<String> {
        val digits = normalizeSafetyNumberDigits(raw)
        if (digits.isEmpty()) return emptyList()
        return digits.chunked(5)
    }

    /**
     * Constant-time 60-digit safety number comparison.
     */
    fun matchesSafetyNumber(expected: String, scanned: String): Boolean {
        val a = normalizeSafetyNumberDigits(expected)
        val b = normalizeSafetyNumberDigits(scanned)
        if (a.length != 60 || b.length != 60) return false
        var diff = 0
        for (i in 0 until 60) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }

    fun formatRelativeTime(unixSec: Long, nowSec: Long = System.currentTimeMillis() / 1000L): String {
        if (unixSec <= 0L) return ""
        val delta = (nowSec - unixSec).coerceAtLeast(0L)
        if (delta < 60L) return "now"
        if (delta < 3600L) return "${delta / 60L}m"
        val msgCal = Calendar.getInstance().apply { timeInMillis = unixSec * 1000L }
        val nowCal = Calendar.getInstance().apply { timeInMillis = nowSec * 1000L }
        if (msgCal.get(Calendar.YEAR) == nowCal.get(Calendar.YEAR) &&
            msgCal.get(Calendar.DAY_OF_YEAR) == nowCal.get(Calendar.DAY_OF_YEAR)
        ) {
            return SimpleDateFormat("HH:mm", Locale.US).format(Date(unixSec * 1000L))
        }
        if (delta < 7 * 86400L) {
            return SimpleDateFormat("EEE", Locale.US).format(Date(unixSec * 1000L))
        }
        return SimpleDateFormat("MMM d", Locale.US).format(Date(unixSec * 1000L))
    }

    fun formatClockTime(unixSec: Long): String {
        if (unixSec <= 0L) return ""
        return SimpleDateFormat("HH:mm", Locale.US).format(Date(unixSec * 1000L))
    }

    fun formatFileSize(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }

    fun formatTtlLabel(seconds: Long): String = when (seconds) {
        0L -> "Off"
        30L -> "30s"
        300L -> "5m"
        3600L -> "1h"
        86400L -> "24h"
        604800L -> "7d"
        else -> if (seconds < 60L) "${seconds}s"
        else if (seconds < 3600L) "${seconds / 60L}m"
        else if (seconds < 86400L) "${seconds / 3600L}h"
        else "${seconds / 86400L}d"
    }
}

/**
 * Strictly loopback HTTP + SSE client talking directly to `libqveil_whisper.so` on
 * `http://127.0.0.1:<WHISPER_PORT>` with `X-QVeil-Token` authentication and zero external network access.
 */
object WhisperApiClient {
    private const val MAX_JSON_RESP_BYTES = 16 * 1024 * 1024
    private const val MAX_MEDIA_FETCH_BYTES = 26 * 1024 * 1024
    private val boundaryRand = SecureRandom()

    private fun baseUrl(): String = "http://127.0.0.1:${QVeilEngineClient.WHISPER_PORT}"

    private fun openLoopback(
        path: String,
        method: String,
        connectTimeoutMs: Int = 4000,
        readTimeoutMs: Int = 12000
    ): HttpURLConnection {
        require(path.startsWith("/")) { "Whisper API path must be relative" }
        val conn = URL("${baseUrl()}$path").openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = connectTimeoutMs
        conn.readTimeout = readTimeoutMs
        conn.instanceFollowRedirects = false
        conn.setRequestProperty("X-QVeil-Token", QVeilStateBus.whisperToken)
        return conn
    }

    private fun readBoundedText(conn: HttpURLConnection, code: Int): String {
        val stream = try {
            if (code in 200..299) conn.inputStream else conn.errorStream
        } catch (_: Exception) {
            null
        } ?: return ""
        val buf = ByteArrayOutputStream()
        BufferedInputStream(stream, 16384).use { input ->
            val chunk = ByteArray(16384)
            var total = 0
            while (true) {
                val n = input.read(chunk)
                if (n < 0) break
                if (total + n > MAX_JSON_RESP_BYTES) break
                buf.write(chunk, 0, n)
                total += n
            }
        }
        return buf.toString(StandardCharsets.UTF_8.name())
    }

    private fun requestJson(
        method: String,
        path: String,
        bodyJson: String? = null,
        readTimeoutMs: Int = 15000
    ): Pair<Int, String> {
        var conn: HttpURLConnection? = null
        return try {
            conn = openLoopback(path, method, readTimeoutMs = readTimeoutMs)
            if (bodyJson != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(bodyJson.toByteArray(StandardCharsets.UTF_8)) }
            }
            val code = conn.responseCode
            val text = readBoundedText(conn, code)
            code to text
        } catch (e: Exception) {
            -1 to (e.message ?: "Loopback Whisper connection error")
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun fetchProfile(): WhisperApiResult<WhisperProfile> {
        val (code, body) = requestJson("GET", "/api/whisper/profile")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        val parsed = WhisperModelParser.parseProfile(body)
            ?: return WhisperApiResult(false, error = "Invalid profile JSON", statusCode = code)
        return WhisperApiResult(true, value = parsed, statusCode = code)
    }

    fun fetchP2PStatus(): Map<String, String> {
        val (code, body) = requestJson("GET", "/api/whisper/p2p/status", readTimeoutMs = 5000)
        return if (code == 200) WhisperModelParser.parseP2PStatus(body) else emptyMap()
    }

    fun fetchContacts(p2pStatus: Map<String, String> = emptyMap()): WhisperApiResult<List<WhisperContact>> {
        val (code, body) = requestJson("GET", "/api/whisper/contacts")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseContactsList(body, p2pStatus), statusCode = code)
    }

    fun addContact(displayName: String, p2pAddr: String, bundleRawJson: String): WhisperApiResult<WhisperContact> {
        val payload = WhisperJson.encodeObject(
            listOf(
                "displayName" to displayName,
                "p2pAddr" to p2pAddr,
                "bundle" to WhisperJson.RawJson(bundleRawJson)
            )
        )
        val (code, body) = requestJson("POST", "/api/whisper/contacts", payload)
        if (code !in 200..299) {
            return WhisperApiResult(false, error = body.trim().ifEmpty { "Add contact failed (HTTP $code)" }, statusCode = code)
        }
        val obj = WhisperJson.parseObject(body)
        val contact = obj?.let { WhisperModelParser.parseContact(it) }
        return WhisperApiResult(contact != null, value = contact, error = if (contact == null) "Invalid contact response" else null, statusCode = code)
    }

    fun setContactVerified(peerIdHex: String, verified: Boolean): WhisperApiResult<WhisperContact> {
        val payload = WhisperJson.encodeObject(
            listOf("peerIdHex" to peerIdHex, "verified" to verified)
        )
        val (code, body) = requestJson("POST", "/api/whisper/contacts/verify", payload)
        if (code !in 200..299) {
            return WhisperApiResult(false, error = body.trim().ifEmpty { "Verify failed (HTTP $code)" }, statusCode = code)
        }
        val contact = WhisperJson.parseObject(body)?.let { WhisperModelParser.parseContact(it) }
        return WhisperApiResult(true, value = contact, statusCode = code)
    }

    fun fetchGroups(): WhisperApiResult<List<WhisperGroup>> {
        val (code, body) = requestJson("GET", "/api/whisper/groups")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseGroupsList(body), statusCode = code)
    }

    fun createGroup(name: String, members: List<String>): WhisperApiResult<WhisperGroup> {
        val payload = WhisperJson.encodeObject(listOf("name" to name, "members" to members))
        val (code, body) = requestJson("POST", "/api/whisper/groups", payload, readTimeoutMs = 20000)
        val root = WhisperJson.parseObject(body)
        val grp = WhisperJson.obj(root, "group")?.let(WhisperModelParser::parseGroup)
        if (grp != null && (code in 200..299 || code == 503)) {
            return WhisperApiResult(
                ok = true,
                value = grp,
                queuedOffline = code == 503,
                statusCode = code
            )
        }
        return WhisperApiResult(false, error = body.trim().ifEmpty { "Create group failed (HTTP $code)" }, statusCode = code)
    }

    fun fetchMessages(threadId: String): WhisperApiResult<List<WhisperMessage>> {
        val enc = URLEncoder.encode(threadId, "UTF-8")
        val (code, body) = requestJson("GET", "/api/whisper/messages?peer=$enc")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseMessagesList(body), statusCode = code)
    }

    fun sendMessage(
        peerIdHex: String,
        bodyText: String,
        replyToId: String = "",
        expiresInSeconds: Long = 0L
    ): WhisperApiResult<WhisperMessage> {
        val fields = ArrayList<Pair<String, Any?>>(5).apply {
            add("peerIdHex" to peerIdHex)
            add("body" to bodyText)
            if (replyToId.isNotBlank()) add("replyToId" to replyToId)
            if (expiresInSeconds > 0L) add("expiresInSeconds" to expiresInSeconds)
        }
        val (code, body) = requestJson("POST", "/api/whisper/send", WhisperJson.encodeObject(fields), readTimeoutMs = 25000)
        val root = WhisperJson.parseObject(body)
        val msg = WhisperJson.obj(root, "message")?.let(WhisperModelParser::parseMessage)
        if (msg != null && (code in 200..299 || code == 503)) {
            return WhisperApiResult(
                ok = true,
                value = msg,
                queuedOffline = code == 503 || WhisperJson.boolVal(root, "queued"),
                error = if (code == 503) WhisperJson.str(root, "error", "Queued offline") else null,
                statusCode = code
            )
        }
        return WhisperApiResult(false, error = body.trim().ifEmpty { "Send failed (HTTP $code)" }, statusCode = code)
    }

    fun sendGroupMessage(
        groupId: String,
        bodyText: String,
        replyToId: String = ""
    ): WhisperApiResult<WhisperMessage> {
        val fields = ArrayList<Pair<String, Any?>>(3).apply {
            add("groupId" to groupId)
            add("body" to bodyText)
            if (replyToId.isNotBlank()) add("replyToId" to replyToId)
        }
        val (code, body) = requestJson("POST", "/api/whisper/groups/send", WhisperJson.encodeObject(fields), readTimeoutMs = 25000)
        val root = WhisperJson.parseObject(body)
        val msg = WhisperJson.obj(root, "message")?.let(WhisperModelParser::parseMessage)
        if (msg != null && (code in 200..299 || code == 503)) {
            return WhisperApiResult(ok = true, value = msg, queuedOffline = code == 503, statusCode = code)
        }
        return WhisperApiResult(false, error = body.trim().ifEmpty { "Group send failed (HTTP $code)" }, statusCode = code)
    }

    fun toggleReaction(threadId: String, isGroup: Boolean, msgId: String, emoji: String): WhisperApiResult<WhisperMessage> {
        val fields = listOf(
            (if (isGroup) "groupId" else "peerIdHex") to threadId,
            "msgId" to msgId,
            "emoji" to emoji
        )
        val (code, body) = requestJson("POST", "/api/whisper/react", WhisperJson.encodeObject(fields))
        val msg = WhisperJson.obj(WhisperJson.parseObject(body), "message")?.let(WhisperModelParser::parseMessage)
        return if (msg != null && (code in 200..299 || code == 503)) {
            WhisperApiResult(true, value = msg, queuedOffline = code == 503, statusCode = code)
        } else {
            WhisperApiResult(false, error = body.trim().ifEmpty { "Reaction failed (HTTP $code)" }, statusCode = code)
        }
    }

    fun editMessage(threadId: String, isGroup: Boolean, msgId: String, newBody: String): WhisperApiResult<WhisperMessage> {
        val fields = listOf(
            (if (isGroup) "groupId" else "peerIdHex") to threadId,
            "msgId" to msgId,
            "body" to newBody
        )
        val (code, body) = requestJson("POST", "/api/whisper/edit", WhisperJson.encodeObject(fields))
        val msg = WhisperJson.obj(WhisperJson.parseObject(body), "message")?.let(WhisperModelParser::parseMessage)
        return if (msg != null && (code in 200..299 || code == 503)) {
            WhisperApiResult(true, value = msg, queuedOffline = code == 503, statusCode = code)
        } else {
            WhisperApiResult(false, error = body.trim().ifEmpty { "Edit failed (HTTP $code)" }, statusCode = code)
        }
    }

    fun deleteMessage(threadId: String, isGroup: Boolean, msgId: String): WhisperApiResult<WhisperMessage> {
        val fields = listOf(
            (if (isGroup) "groupId" else "peerIdHex") to threadId,
            "msgId" to msgId
        )
        val (code, body) = requestJson("POST", "/api/whisper/delete", WhisperJson.encodeObject(fields))
        val msg = WhisperJson.obj(WhisperJson.parseObject(body), "message")?.let(WhisperModelParser::parseMessage)
        return if (msg != null && (code in 200..299 || code == 503)) {
            WhisperApiResult(true, value = msg, queuedOffline = code == 503, statusCode = code)
        } else {
            WhisperApiResult(false, error = body.trim().ifEmpty { "Delete failed (HTTP $code)" }, statusCode = code)
        }
    }

    fun sendTyping(threadId: String, isGroup: Boolean) {
        val key = if (isGroup) "groupId" else "peerIdHex"
        requestJson("POST", "/api/whisper/typing", WhisperJson.encodeObject(listOf(key to threadId)), readTimeoutMs = 3000)
    }

    fun markRead(peerIdHex: String, msgId: String = "") {
        val fields = ArrayList<Pair<String, Any?>>(2).apply {
            add("peerIdHex" to peerIdHex)
            if (msgId.isNotBlank()) add("msgId" to msgId)
        }
        requestJson("POST", "/api/whisper/read", WhisperJson.encodeObject(fields), readTimeoutMs = 4000)
    }

    fun pollInbox(): WhisperApiResult<Int> {
        val (code, body) = requestJson("POST", "/api/whisper/poll", "{}", readTimeoutMs = 20000)
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        val count = WhisperJson.intVal(WhisperJson.parseObject(body), "count", 0)
        return WhisperApiResult(true, value = count, statusCode = code)
    }

    fun searchMessages(query: String): WhisperApiResult<List<WhisperMessage>> {
        val enc = URLEncoder.encode(query, "UTF-8")
        val (code, body) = requestJson("GET", "/api/whisper/search?q=$enc")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseMessagesList(body), statusCode = code)
    }

    fun uploadAttachment(
        threadId: String,
        isGroup: Boolean,
        fileName: String,
        mimeType: String,
        bytes: ByteArray,
        caption: String = "",
        replyToId: String = ""
    ): WhisperApiResult<WhisperMessage> {
        var conn: HttpURLConnection? = null
        return try {
            val randBytes = ByteArray(12)
            boundaryRand.nextBytes(randBytes)
            val boundary = "----QVeilBoundary" + randBytes.joinToString("") { "%02x".format(it) }
            val safeName = WhisperWebSecurity.sanitizeDownloadFileName(fileName, "attachment.bin")
            val safeMime = mimeType.substringBefore(';').trim().ifBlank { "application/octet-stream" }

            conn = openLoopback("/api/whisper/upload", "POST", connectTimeoutMs = 5000, readTimeoutMs = 60000)
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")

            conn.outputStream.use { out ->
                fun writeField(name: String, value: String) {
                    if (value.isBlank()) return
                    val part = "--$boundary\r\n" +
                        "Content-Disposition: form-data; name=\"$name\"\r\n\r\n" +
                        "$value\r\n"
                    out.write(part.toByteArray(StandardCharsets.UTF_8))
                }
                writeField(if (isGroup) "groupId" else "peerIdHex", threadId)
                writeField("caption", caption)
                writeField("replyToId", replyToId)
                writeField("mimeType", safeMime)

                val fileHeader = "--$boundary\r\n" +
                    "Content-Disposition: form-data; name=\"file\"; filename=\"$safeName\"\r\n" +
                    "Content-Type: $safeMime\r\n\r\n"
                out.write(fileHeader.toByteArray(StandardCharsets.UTF_8))
                out.write(bytes)
                out.write("\r\n--$boundary--\r\n".toByteArray(StandardCharsets.UTF_8))
                out.flush()
            }

            val code = conn.responseCode
            val respBody = readBoundedText(conn, code)
            val root = WhisperJson.parseObject(respBody)
            val msg = WhisperJson.obj(root, "message")?.let(WhisperModelParser::parseMessage)
            if (msg != null && (code in 200..299 || code == 503)) {
                WhisperApiResult(true, value = msg, queuedOffline = code == 503, statusCode = code)
            } else {
                WhisperApiResult(false, error = respBody.trim().ifEmpty { "Upload failed (HTTP $code)" }, statusCode = code)
            }
        } catch (e: Exception) {
            WhisperApiResult(false, error = e.message ?: "Upload failed")
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun fetchMediaBytes(fileId: String, maxBytes: Int = MAX_MEDIA_FETCH_BYTES): ByteArray? {
        if (fileId.isBlank() || fileId.contains('/') || fileId.contains("..")) return null
        var conn: HttpURLConnection? = null
        return try {
            val enc = URLEncoder.encode(fileId, "UTF-8")
            conn = openLoopback("/api/whisper/media/$enc", "GET", readTimeoutMs = 20000)
            if (conn.responseCode != 200) return null
            val out = ByteArrayOutputStream()
            BufferedInputStream(conn.inputStream, 32768).use { input ->
                val buf = ByteArray(32768)
                var total = 0
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (total + n > maxBytes) return null
                    out.write(buf, 0, n)
                    total += n
                }
            }
            out.toByteArray()
        } catch (_: Exception) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun mediaLoopbackUrl(fileId: String): String =
        "${baseUrl()}/api/whisper/media/${URLEncoder.encode(fileId, "UTF-8")}"

    fun fetchDevices(): WhisperApiResult<WhisperDevicesState> {
        val (code, body) = requestJson("GET", "/api/whisper/devices")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        val parsed = WhisperModelParser.parseDevicesState(body)
            ?: return WhisperApiResult(false, error = "Invalid devices response", statusCode = code)
        return WhisperApiResult(true, value = parsed, statusCode = code)
    }

    fun createDeviceLinkBundle(passcode: String): WhisperApiResult<WhisperLinkBundleResult> {
        val payload = WhisperJson.encodeObject(listOf("passcode" to passcode))
        val (code, body) = requestJson("POST", "/api/whisper/devices/link", payload, readTimeoutMs = 20000)
        if (code !in 200..299) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        val parsed = WhisperModelParser.parseLinkBundleResult(body)
            ?: return WhisperApiResult(false, error = "Invalid link bundle response", statusCode = code)
        return WhisperApiResult(true, value = parsed, statusCode = code)
    }

    fun redeemDeviceLinkBundle(linkBundle: String, passcode: String, deviceName: String): WhisperApiResult<WhisperDevicesState> {
        val payload = WhisperJson.encodeObject(
            listOf(
                "linkBundle" to linkBundle,
                "passcode" to passcode,
                "deviceName" to deviceName,
                "platform" to "android"
            )
        )
        val (code, body) = requestJson("POST", "/api/whisper/devices/redeem", payload, readTimeoutMs = 25000)
        if (code !in 200..299) return WhisperApiResult(false, error = body.trim().ifEmpty { "Redeem failed (HTTP $code)" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseDevicesState(body), statusCode = code)
    }

    fun revokeDevice(deviceId: String): WhisperApiResult<Boolean> {
        val payload = WhisperJson.encodeObject(listOf("deviceId" to deviceId))
        val (code, body) = requestJson("POST", "/api/whisper/devices/revoke", payload)
        return if (code in 200..299) WhisperApiResult(true, value = true, statusCode = code)
        else WhisperApiResult(false, error = body.trim().ifEmpty { "Revoke failed (HTTP $code)" }, statusCode = code)
    }

    fun fetchDropJobs(): WhisperApiResult<List<WhisperDropJob>> {
        val (code, body) = requestJson("GET", "/api/whisper/drop/jobs")
        if (code != 200) return WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
        return WhisperApiResult(true, value = WhisperModelParser.parseDropJobs(body), statusCode = code)
    }

    fun startDropReceive(url: String, pin: String = ""): WhisperApiResult<String> {
        val fields = ArrayList<Pair<String, Any?>>(2).apply {
            add("url" to url.trim())
            if (pin.isNotBlank()) add("pin" to pin.trim())
        }
        val (code, body) = requestJson("POST", "/api/whisper/drop/receive", WhisperJson.encodeObject(fields))
        return if (code in 200..299) {
            val id = WhisperJson.str(WhisperJson.parseObject(body), "id")
            WhisperApiResult(true, value = id, statusCode = code)
        } else {
            WhisperApiResult(false, error = body.trim().ifEmpty { "Drop receive failed (HTTP $code)" }, statusCode = code)
        }
    }

    fun rejectCall(peerIdHex: String, callId: String) {
        val payload = WhisperJson.encodeObject(
            listOf(
                "peerIdHex" to peerIdHex,
                "kind" to "call_reject",
                "callId" to callId
            )
        )
        requestJson("POST", "/api/whisper/call/signal", payload, readTimeoutMs = 5000)
    }

    fun setShowMessagePreviews(enabled: Boolean): WhisperApiResult<Boolean> {
        val payload = WhisperJson.encodeObject(listOf("showMessagePreviews" to enabled))
        val (code, body) = requestJson("POST", "/api/whisper/preferences", payload)
        return if (code == 200) WhisperApiResult(true, value = enabled, statusCode = code)
        else WhisperApiResult(false, error = body.trim().ifEmpty { "HTTP $code" }, statusCode = code)
    }

    /**
     * Blocking SSE loop that streams live Whisper events until `shouldContinue()` returns false
     * or the stream closes. Call from a dedicated IO coroutine/thread.
     */
    fun streamEventsOnce(
        shouldContinue: () -> Boolean,
        onConnectionOpened: (HttpURLConnection) -> Unit,
        onEvent: (WhisperSseEvent) -> Unit
    ) {
        var conn: HttpURLConnection? = null
        try {
            conn = openLoopback("/api/whisper/events", "GET", connectTimeoutMs = 5000, readTimeoutMs = 35000)
            conn.setRequestProperty("Accept", "text/event-stream")
            onConnectionOpened(conn)
            if (conn.responseCode != 200) return
            BufferedReader(InputStreamReader(conn.inputStream, StandardCharsets.UTF_8)).use { reader ->
                var curEvent: String? = null
                val dataBuf = StringBuilder()
                while (shouldContinue()) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) {
                        if (dataBuf.isNotEmpty()) {
                            WhisperModelParser.parseSseEvent(curEvent, dataBuf.toString())?.let(onEvent)
                            dataBuf.setLength(0)
                        }
                        curEvent = null
                    } else if (line.startsWith(":")) {
                        // Keepalive comment
                    } else if (line.startsWith("event:")) {
                        curEvent = line.substring(6).trim()
                    } else if (line.startsWith("data:")) {
                        if (dataBuf.isNotEmpty()) dataBuf.append('\n')
                        dataBuf.append(line.substring(5).trimStart())
                    }
                }
            }
        } catch (_: Exception) {
            // Caller handles reconnect with backoff.
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }
}
