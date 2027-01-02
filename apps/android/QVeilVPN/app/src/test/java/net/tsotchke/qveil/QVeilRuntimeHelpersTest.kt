package net.tsotchke.qveil

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.concurrent.TimeUnit

class QVeilRuntimeHelpersTest {

    @Test
    fun alwaysOnAndStickyNullIntentsTriggerAutoRecoveryConnect() {
        assertEquals(
            VpnStartPolicy.StartAction.CONNECT_AUTO_RECOVERY,
            VpnStartPolicy.resolveStartAction(null)
        )
        assertEquals(
            VpnStartPolicy.StartAction.CONNECT_AUTO_RECOVERY,
            VpnStartPolicy.resolveStartAction(VpnStartPolicy.VPN_SERVICE_INTERFACE)
        )
        assertEquals(
            VpnStartPolicy.StartAction.CONNECT_EXPLICIT,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_CONNECT)
        )
        assertEquals(
            VpnStartPolicy.StartAction.DISCONNECT,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_DISCONNECT)
        )
        assertEquals(
            VpnStartPolicy.StartAction.STOP,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_STOP)
        )
        assertEquals(
            VpnStartPolicy.StartAction.PAUSE_CAPTIVE,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_PAUSE_CAPTIVE)
        )
        assertEquals(
            VpnStartPolicy.StartAction.RESUME_CAPTIVE,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_RESUME_CAPTIVE)
        )
        assertEquals(
            VpnStartPolicy.StartAction.REBUILD_TUN,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_REBUILD_TUN)
        )
        assertEquals(
            VpnStartPolicy.StartAction.RESTART_WHISPER,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_RESTART_WHISPER)
        )
        assertEquals(
            VpnStartPolicy.StartAction.STANDBY,
            VpnStartPolicy.resolveStartAction(QVeilVpnService.ACTION_START)
        )
    }

    @Test
    fun exponentialBackoffIsBoundedAndOverflowSafe() {
        assertEquals(1000L, VpnStartPolicy.computeBackoffMs(0, 1000L, 30_000L))
        assertEquals(1000L, VpnStartPolicy.computeBackoffMs(1, 1000L, 30_000L))
        assertEquals(2000L, VpnStartPolicy.computeBackoffMs(2, 1000L, 30_000L))
        assertEquals(4000L, VpnStartPolicy.computeBackoffMs(3, 1000L, 30_000L))
        assertEquals(8000L, VpnStartPolicy.computeBackoffMs(4, 1000L, 30_000L))
        assertEquals(16_000L, VpnStartPolicy.computeBackoffMs(5, 1000L, 30_000L))
        assertEquals(30_000L, VpnStartPolicy.computeBackoffMs(6, 1000L, 30_000L))
        assertEquals(30_000L, VpnStartPolicy.computeBackoffMs(50, 1000L, 30_000L))
    }

    @Test
    fun loopbackSocks5SanitizerAcceptsOnlyLoopbackEndpoints() {
        assertEquals("127.0.0.1:1080", VpnStartPolicy.sanitizeLoopbackSocks5Addr("127.0.0.1:1080"))
        assertEquals("127.0.0.1:1080", VpnStartPolicy.sanitizeLoopbackSocks5Addr("localhost:1080"))
        assertEquals("127.0.0.1:9150", VpnStartPolicy.sanitizeLoopbackSocks5Addr("socks5h://127.0.0.1:9150"))

        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr(null))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr(""))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr("0.0.0.0:1080"))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr("192.168.1.10:1080"))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr("evil.example:1080"))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr("127.0.0.1:0"))
        assertNull(VpnStartPolicy.sanitizeLoopbackSocks5Addr("127.0.0.1:70000"))
    }

    @Test
    fun boundedLogRingBufferEvictsOldestTruncatesAndRedactsSecrets() {
        val secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val ring = BoundedLogRingBuffer(maxLines = 3, maxLineLength = 80)

        ring.append("GET /?token=supersecrettoken123 HTTP/1.1", listOf(secret))
        ring.append("Header X-QVeil-Token: $secret", listOf(secret))
        ring.append("Cookie qveil_whisper_session=abc987654321; Path=/", listOf(secret))
        ring.append("Long line: " + "A".repeat(120), listOf(secret))

        val snap = ring.snapshot()
        assertEquals(3, snap.size)
        assertFalse(snap.any { it.contains(secret) })
        assertFalse(snap.any { it.contains("abc987654321") })
        assertTrue(snap[0].contains("[REDACTED]"))
        assertTrue(snap[1].contains("qveil_whisper_session=[REDACTED]"))
        assertTrue(snap[2].endsWith("..."))
        assertTrue(snap[2].length <= 83)
    }

    @Test
    fun processOutputDrainerNeverDeadlocksOver64KbPipe() {
        val ring = BoundedLogRingBuffer(maxLines = 25, maxLineLength = 256)
        val pipeIn = PipedInputStream(4096)
        val pipeOut = PipedOutputStream(pipeIn)
        val secret = "deadbeefdeadbeefdeadbeefdeadbeef"

        val drainThread = ProcessOutputDrainer.drainInputStream(
            stream = pipeIn,
            threadName = "test-drain",
            tag = "TestTag",
            ringBuffer = ring,
            secretsProvider = { listOf(secret) }
        )

        // Write > 160 KB (2.5x the 64 KB Linux pipe buffer) through the pipe.
        val payloadLine = "traffic-log QVEIL_WHISPER_TOKEN=$secret " + "x".repeat(120) + "\n"
        val bytes = payloadLine.toByteArray(Charsets.UTF_8)
        repeat(1000) {
            pipeOut.write(bytes)
        }
        pipeOut.flush()
        pipeOut.close()

        drainThread.join(TimeUnit.SECONDS.toMillis(5))
        assertFalse("Drain thread must terminate cleanly on EOF", drainThread.isAlive)
        assertEquals(25, ring.size())
        assertTrue(ring.snapshot().all { !it.contains(secret) && it.contains("[REDACTED]") })
    }

    @Test
    fun whisperAudioPermissionOriginIsStrictlyLocalhost() {
        assertTrue(WhisperWebSecurity.isAllowedPermissionOrigin("http", "127.0.0.1", QVeilEngineClient.WHISPER_PORT))
        assertTrue(WhisperWebSecurity.isAllowedPermissionOrigin("http", "localhost", QVeilEngineClient.WHISPER_PORT))
        assertTrue(WhisperWebSecurity.isAllowedPermissionOrigin("http", "LOCALHOST", -1))

        assertFalse(WhisperWebSecurity.isAllowedPermissionOrigin("https", "evil.example", 443))
        assertFalse(WhisperWebSecurity.isAllowedPermissionOrigin("http", "127.0.0.1", 8080))
        assertFalse(WhisperWebSecurity.isAllowedPermissionOrigin("http", "127.0.0.1.evil.com", QVeilEngineClient.WHISPER_PORT))
        assertFalse(WhisperWebSecurity.isAllowedPermissionOrigin("https", "127.0.0.1", QVeilEngineClient.WHISPER_PORT))
        assertFalse(WhisperWebSecurity.isAllowedPermissionOrigin("file", "", -1))
    }

    @Test
    fun whisperNavigationClassifiesLoopbackExternalHttpsAndBlocksUnsafeSchemes() {
        assertEquals(
            WhisperWebSecurity.NavigationAction.ALLOW_IN_WEBVIEW,
            WhisperWebSecurity.classifyNavigation("http", "127.0.0.1", QVeilEngineClient.WHISPER_PORT, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.ALLOW_IN_WEBVIEW,
            WhisperWebSecurity.classifyNavigation("http", "localhost", QVeilEngineClient.WHISPER_PORT, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.OPEN_EXTERNAL_BROWSER,
            WhisperWebSecurity.classifyNavigation("https", "tsotchke.net", -1, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.BLOCK,
            WhisperWebSecurity.classifyNavigation("https", "tsotchke.net", -1, isForMainFrame = false)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.BLOCK,
            WhisperWebSecurity.classifyNavigation("http", "example.com", 80, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.BLOCK,
            WhisperWebSecurity.classifyNavigation("file", "", -1, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.BLOCK,
            WhisperWebSecurity.classifyNavigation("javascript", "", -1, isForMainFrame = true)
        )
        assertEquals(
            WhisperWebSecurity.NavigationAction.BLOCK,
            WhisperWebSecurity.classifyNavigation("intent", "scan", -1, isForMainFrame = true)
        )
    }

    @Test
    fun whisperSubresourceAndBlobChecksRestrictToLocalOrigin() {
        val wp = QVeilEngineClient.WHISPER_PORT
        assertTrue(WhisperWebSecurity.isAllowedBlobUrl("blob:http://127.0.0.1:$wp/550e8400-e29b"))
        assertTrue(WhisperWebSecurity.isAllowedBlobUrl("blob:http://localhost:$wp/abc"))
        assertFalse(WhisperWebSecurity.isAllowedBlobUrl("blob:https://evil.com/abc"))
        assertFalse(WhisperWebSecurity.isAllowedBlobUrl("blob:http://127.0.0.1:8080/abc"))

        assertTrue(
            WhisperWebSecurity.isAllowedWhisperSubresource(
                "blob", null, -1, "http://127.0.0.1:$wp/uuid"
            )
        )
        assertTrue(
            WhisperWebSecurity.isAllowedWhisperSubresource(
                "data", null, -1, "image/png;base64,AAAA"
            )
        )
        assertFalse(
            WhisperWebSecurity.isAllowedWhisperSubresource(
                "https", "tracker.example", 443, "//tracker.example/px.gif"
            )
        )
    }

    @Test
    fun fileChooserMimeNormalizationAndDownloadFilenameSanitization() {
        assertArrayEquals(
            arrayOf("*/*"),
            WhisperWebSecurity.normalizeAcceptMimeTypes(null) { null }
        )
        assertArrayEquals(
            arrayOf("*/*"),
            WhisperWebSecurity.normalizeAcceptMimeTypes(arrayOf("")) { null }
        )
        assertArrayEquals(
            arrayOf("image/png", "audio/*"),
            WhisperWebSecurity.normalizeAcceptMimeTypes(arrayOf(".png", "audio/*")) { ext ->
                if (ext == "png") "image/png" else null
            }
        )
        assertArrayEquals(
            arrayOf("*/*"),
            WhisperWebSecurity.normalizeAcceptMimeTypes(arrayOf(".unknownext")) { null }
        )

        assertEquals(
            "passwd",
            WhisperWebSecurity.sanitizeDownloadFileName("../../../etc/passwd")
        )
        assertEquals(
            "report.pdf",
            WhisperWebSecurity.sanitizeDownloadFileName("C:\\Users\\alice\\report.pdf")
        )
        assertEquals(
            "whisper-download",
            WhisperWebSecurity.sanitizeDownloadFileName("..")
        )
        assertEquals(
            "voice-note.webm",
            WhisperWebSecurity.sanitizeDownloadFileName("voice-note.webm\r\n")
        )
    }

    @Test
    fun whisperTokenGenerationAndBootstrapUrlFormat() {
        val tok1 = QVeilStateBus.rotateWhisperToken()
        val tok2 = QVeilStateBus.rotateWhisperToken()
        assertEquals(64, tok1.length)
        assertEquals(64, tok2.length)
        assertTrue(tok1.matches(Regex("^[0-9a-f]{64}$")))
        assertNotEquals(tok1, tok2)
        assertNotEquals(tok2, QVeilStateBus.authToken)
        assertEquals(
            "http://127.0.0.1:${QVeilEngineClient.WHISPER_PORT}/?token=$tok2",
            QVeilEngineClient.whisperBootstrapUrl(tok2)
        )
    }

    @Test
    fun whisperSseNotificationParserHandlesIncomingMessagesAndCallOffersOnly() {
        val incomingMsg = WhisperSseNotificationParser.parse(
            "message",
            """{"type":"message","peerIdHex":"abcd1234","message":{"id":"m1","direction":"in","body":"secret plaintext"}}"""
        )
        assertTrue(incomingMsg != null)
        assertEquals("msg:m1", incomingMsg!!.dedupeKey)
        assertEquals("abcd1234", incomingMsg.peerIdHex)
        assertFalse(incomingMsg.isCall)
        assertFalse("Notification must not leak plaintext body", incomingMsg.text.contains("secret plaintext"))
        assertEquals("New encrypted Whisper message", incomingMsg.text)

        val outgoingMsg = WhisperSseNotificationParser.parse(
            "message",
            """{"type":"message","peerIdHex":"abcd1234","message":{"id":"m2","direction":"out","body":"hi"}}"""
        )
        assertNull("Outgoing messages must not fire notifications", outgoingMsg)

        val voiceOffer = WhisperSseNotificationParser.parse(
            "call_signal",
            """{"type":"call_signal","peerIdHex":"abcd1234","callSignal":{"kind":"call_offer","callId":"c1","mediaMode":"audio"}}"""
        )
        assertTrue(voiceOffer != null)
        assertTrue(voiceOffer!!.isCall)
        assertEquals("call:c1", voiceOffer.dedupeKey)
        assertTrue(voiceOffer.text.contains("voice"))

        val videoOffer = WhisperSseNotificationParser.parse(
            "call_signal",
            """{"type":"call_signal","peerIdHex":"abcd1234","callSignal":{"kind":"call_offer","callId":"c2","mediaMode":"video"}}"""
        )
        assertTrue(videoOffer != null)
        assertTrue(videoOffer!!.isCall)
        assertTrue(videoOffer.text.contains("video"))

        assertNull(
            WhisperSseNotificationParser.parse(
                "call_signal",
                """{"type":"call_signal","peerIdHex":"abcd1234","callSignal":{"kind":"call_ice","callId":"c2"}}"""
            )
        )
        assertNull(
            WhisperSseNotificationParser.parse(
                "vpn_status",
                """{"type":"vpn_status","vpnConnected":true}"""
            )
        )
        assertEquals("extra_open_tab", MainActivity.EXTRA_OPEN_TAB)
        assertEquals("whisper", MainActivity.TAB_WHISPER)
        assertEquals("qveil_whisper_messages", QVeilVpnService.WHISPER_NOTIF_CHANNEL_ID)
    }

    @Test
    fun deepLinkParserValidatesActivateAndCustomNodeUrisFailClosed() {
        val act1 = QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=qv-1234-abcd-5678-efgh")
        assertTrue(act1 != null)
        assertEquals("QV-1234-ABCD-5678-EFGH", act1!!.accessKey)
        assertEquals(QVeilDeepLinkParser.DEFAULT_ISSUER_URL, act1.issuerUrl)

        // Production default MUST reject loopback issuer URLs (anti-SSRF H8)
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444&issuer=http%3A%2F%2F127.0.0.1%3A9443"))
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444&issuer=http%3A%2F%2Flocalhost%3A9443"))
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444&issuer=https%3A%2F%2F%5B%3A%3A1%5D%3A9443"))
        assertFalse(QVeilDeepLinkParser.isSafeIssuerUrl("http://127.0.0.1:9443"))
        assertFalse(QVeilDeepLinkParser.isSafeIssuerUrl("http://localhost:9443"))

        // Explicit test opt-in permits loopback issuer URLs
        val actLoop = QVeilDeepLinkParser.parseActivateUri(
            "qveil://activate?k=QV-1111-2222-3333-4444&issuer=http%3A%2F%2F127.0.0.1%3A9443",
            allowLoopbackForTest = true
        )
        assertTrue(actLoop != null)
        assertEquals("http://127.0.0.1:9443", actLoop!!.issuerUrl)
        assertTrue(QVeilDeepLinkParser.isSafeIssuerUrl("http://127.0.0.1:9443", allowLoopbackForTest = true))

        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=BAD"))
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444&issuer=http://evil.example.com"))
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444&issuer=https://169.254.169.254"))
        assertNull(QVeilDeepLinkParser.parseActivateUri("qveil://activate?k=QV-1111-2222-3333-4444\r\nX: 1"))

        val validId = "0123456789abcdef".repeat(4)
        val validPin = "fedcba9876543210".repeat(4)
        val node = QVeilDeepLinkParser.parseNodeUri(
            "qveil-node://node.example.net:9102?id=$validId&roles=exit,whisper,drop&label=Zurich&pin=$validPin&whisper_port=8444"
        )
        assertTrue(node != null)
        assertEquals("node.example.net", node!!.host)
        assertEquals(9102, node.port)
        assertEquals(8444, node.whisperPort)
        assertEquals(validId, node.identityIdHex)
        assertEquals(validPin, node.tlsFingerprintSha256)
        assertEquals(listOf("exit", "whisper", "drop"), node.roles)
        assertEquals("Zurich", node.label)

        // Reject SSRF, loopback (when allowLoopback=false), malformed ID, port 25, unknown roles, control chars
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://127.0.0.1:9102?id=$validId"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://169.254.169.254:80?id=$validId"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://10.0.0.1:9102?id=$validId"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://metadata.google.internal:80?id=$validId"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://node.example.net:25?id=$validId"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://node.example.net:9102?id=short"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://node.example.net:9102?id=$validId&roles=exit,admin"))
        assertNull(QVeilDeepLinkParser.parseNodeUri("qveil-node://node.example.net:9102?id=$validId\nInjected"))

        // Wave 133 H8: Reject IPv4-mapped IPv6, non-canonical IPv6 loopback, NAT64, 6to4, ULA, CGNAT, IPv4-compatible
        val blockedIpv6AndSsrfHosts = listOf(
            "::ffff:169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "0:0:0:0:0:ffff:a9fe:a9fe",
            "0::1",
            "0000::1",
            "0:0:0:0:0:0:0:1",
            "::127.0.0.1",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "2002:a9fe:a9fe::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100.64.0.1",
            "100.127.255.254",
            "0177.0.0.1",
            "2130706433",
            "0x7f000001"
        )
        for (badHost in blockedIpv6AndSsrfHosts) {
            assertFalse(
                "Expected isSafeHost to reject $badHost",
                QVeilDeepLinkParser.isSafeHost(badHost, allowLoopback = false)
            )
            val bracketed = if (badHost.contains(':')) "[$badHost]" else badHost
            assertNull(
                "Expected parseNodeUri to reject $badHost",
                QVeilDeepLinkParser.parseNodeUri("qveil-node://$bracketed:9102?id=$validId")
            )
            assertFalse(
                "Expected isSafeIssuerUrl to reject $badHost",
                QVeilDeepLinkParser.isSafeIssuerUrl("https://$bracketed:8443")
            )
        }
        // IPv4-mapped IPv6 MUST remain blocked even when allowLoopbackForTest=true!
        assertFalse(QVeilDeepLinkParser.isSafeHost("::ffff:127.0.0.1", allowLoopback = true))
        assertFalse(QVeilDeepLinkParser.isSafeIssuerUrl("https://[::ffff:127.0.0.1]:8443", allowLoopbackForTest = true))
        assertFalse(QVeilDeepLinkParser.isSafeIssuerUrl("https://[::ffff:169.254.169.254]:8443", allowLoopbackForTest = true))

        // Public global IPv6 and public IPv4 remain allowed
        assertTrue(QVeilDeepLinkParser.isSafeHost("2606:4700:4700::1111", allowLoopback = false))
        assertTrue(QVeilDeepLinkParser.isSafeHost("1.1.1.1", allowLoopback = false))

        // LogRedactor MUST redact activation keys
        val redacted = LogRedactor.redact("URI qveil://activate?k=QV-1234-ABCD-5678-EFGH")
        assertFalse(redacted.contains("QV-1234-ABCD-5678-EFGH"))
        assertTrue(redacted.contains("[REDACTED]"))
    }
}
