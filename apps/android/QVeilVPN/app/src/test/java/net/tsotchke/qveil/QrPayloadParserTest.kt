package net.tsotchke.qveil

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class QrPayloadParserTest {

    @Test
    fun parsesQveilAndWhisperContactInviteUris() {
        val uri1 = "qveil://contact?id=abcdef0123456789&name=Alice%20PQ&relay=https%3A%2F%2Fvpn.tsotchke.net"
        val res1 = QrPayloadParser.parse(uri1, QrScanMode.CONTACT)
        assertTrue(res1 is QrParseResult.Valid)
        val p1 = (res1 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.CONTACT_INVITE, p1.kind)
        assertEquals("abcdef0123456789", p1.metadata["id"])
        assertEquals("Alice PQ", p1.metadata["name"])
        assertEquals("https://vpn.tsotchke.net", p1.metadata["relay"])

        val uri2 = "qveil-whisper://add?id=deadbeefcafebabe&name=Bob"
        val res2 = QrPayloadParser.parse(uri2, QrScanMode.ANY)
        assertTrue(res2 is QrParseResult.Valid)
        val p2 = (res2 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.CONTACT_INVITE, p2.kind)
        assertEquals("deadbeefcafebabe", p2.metadata["id"])
        assertEquals("Bob", p2.metadata["name"])
    }

    @Test
    fun parsesJsonAndBase64WhisperContactBundles() {
        val jsonBundle = """{"displayName":"Alice","bundle":{"idHex":"0123456789abcdef","kemPub":{"hqcPub":"AAAA","mlkemPub":"BBBB"}}}"""
        val resJson = QrPayloadParser.parse(jsonBundle, QrScanMode.CONTACT)
        assertTrue(resJson is QrParseResult.Valid)
        val pJson = (resJson as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.CONTACT_INVITE, pJson.kind)
        assertEquals("json", pJson.metadata["format"])

        val b64Bundle = Base64.getEncoder().encodeToString(jsonBundle.toByteArray(StandardCharsets.UTF_8))
        val resB64 = QrPayloadParser.parse(b64Bundle, QrScanMode.CONTACT)
        assertTrue(resB64 is QrParseResult.Valid)
        val pB64 = (resB64 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.CONTACT_INVITE, pB64.kind)
        assertEquals("base64_json", pB64.metadata["format"])
        assertEquals(jsonBundle, pB64.normalized)

        val b64UrlBundle = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(jsonBundle.toByteArray(StandardCharsets.UTF_8))
        val resB64Url = QrPayloadParser.parse(b64UrlBundle, QrScanMode.ANY)
        assertTrue(resB64Url is QrParseResult.Valid)
        assertEquals(QrPayloadKind.CONTACT_INVITE, (resB64Url as QrParseResult.Valid).payload.kind)
    }

    @Test
    fun parsesDeviceLinkPayloadsAndRejectsMalformedLinkTokens() {
        val linkUri = "qveil://link?token=secretTokenValue12345&acc=acc-99&epoch=4"
        val res1 = QrPayloadParser.parse(linkUri, QrScanMode.LINK)
        assertTrue(res1 is QrParseResult.Valid)
        val p1 = (res1 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.DEVICE_LINK, p1.kind)
        assertEquals("acc-99", p1.metadata["accountId"])
        assertEquals("4", p1.metadata["epoch"])

        val whisperLinkUri = "qveil-whisper://link?acc=acct42&epoch=7&mb=mailbox77"
        val res2 = QrPayloadParser.parse(whisperLinkUri, QrScanMode.LINK)
        assertTrue(res2 is QrParseResult.Valid)
        assertEquals(QrPayloadKind.DEVICE_LINK, (res2 as QrParseResult.Valid).payload.kind)

        val v1Bundle = "QVEIL-LINK-V1:eyJ2IjoxLCJrZXkiOiJzdXBlcnNlY3JldGtleSJ9"
        val res3 = QrPayloadParser.parse(v1Bundle, QrScanMode.LINK)
        assertTrue(res3 is QrParseResult.Valid)
        assertEquals(QrPayloadKind.DEVICE_LINK, (res3 as QrParseResult.Valid).payload.kind)
        assertEquals("qveil_link_v1", res3.payload.metadata["format"])

        assertTrue(QrPayloadParser.parse("QVEIL-LINK-V1:short", QrScanMode.LINK) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("qveil://link?foo=bar", QrScanMode.LINK) is QrParseResult.Rejected)
    }

    @Test
    fun parses60DigitSafetyNumbersAndRejectsWrongLengths() {
        val digits60 = "012345678901234567890123456789012345678901234567890123456789"
        val grouped = digits60.chunked(5).joinToString(" ")
        val hyphenated = digits60.chunked(5).joinToString("-")

        val r1 = QrPayloadParser.parse(digits60, QrScanMode.SAFETY_NUMBER)
        assertTrue(r1 is QrParseResult.Valid)
        assertEquals(QrPayloadKind.SAFETY_NUMBER, (r1 as QrParseResult.Valid).payload.kind)
        assertEquals(grouped, r1.payload.normalized)
        assertEquals(digits60, r1.payload.metadata["digits"])

        val r2 = QrPayloadParser.parse(grouped, QrScanMode.ANY)
        assertTrue(r2 is QrParseResult.Valid)
        assertEquals(grouped, (r2 as QrParseResult.Valid).payload.normalized)

        val r3 = QrPayloadParser.parse(hyphenated, QrScanMode.SAFETY_NUMBER)
        assertTrue(r3 is QrParseResult.Valid)
        assertEquals(grouped, (r3 as QrParseResult.Valid).payload.normalized)

        val r4 = QrPayloadParser.parse("qveil://safety?digits=$digits60", QrScanMode.SAFETY_NUMBER)
        assertTrue(r4 is QrParseResult.Valid)
        assertEquals(grouped, (r4 as QrParseResult.Valid).payload.normalized)

        // 59 digits and 61 digits MUST fail
        assertTrue(QrPayloadParser.parse(digits60.dropLast(1), QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse(digits60 + "0", QrScanMode.ANY) is QrParseResult.Rejected)
    }

    @Test
    fun parsesTrustedFileDropLinksAndRejectsUntrustedHostsOrSchemes() {
        val dropUrl = "https://workbench.tsotchke.net/drop#r=qv-aabbccdd11223344&ik=deadbeef12345678&pin=1"
        val r1 = QrPayloadParser.parse(dropUrl, QrScanMode.FILE_DROP)
        assertTrue(r1 is QrParseResult.Valid)
        val p1 = (r1 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.FILE_DROP, p1.kind)
        assertEquals("qv-aabbccdd11223344", p1.metadata["roomId"])
        assertEquals("p2p", p1.metadata["mode"])
        assertEquals("true", p1.metadata["pinRequired"])
        assertEquals("true", p1.metadata["hasInitiatorPin"])

        val broadcastDrop = "https://workbench.tsotchke.net/filedrop#r=qv-112233445566&m=broadcast&bk=001122"
        val r2 = QrPayloadParser.parse(broadcastDrop, QrScanMode.ANY)
        assertTrue(r2 is QrParseResult.Valid)
        assertEquals("broadcast", (r2 as QrParseResult.Valid).payload.metadata["mode"])

        // Must reject plaintext HTTP, spoofed host, or missing room ID
        assertTrue(
            QrPayloadParser.parse("http://workbench.tsotchke.net/drop#r=qv-aabbccdd", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("https://workbench.tsotchke.net.evil.example/drop#r=qv-aabbccdd", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("https://workbench.tsotchke.net/drop#ik=onlypin", QrScanMode.ANY) is QrParseResult.Rejected
        )
    }

    @Test
    fun parsesWave125AsyncDropLinksAndRejectsMalformedAsyncPayloads() {
        val rawKey32 = ByteArray(32) { i -> (i + 1).toByte() }
        val akUnpadded = Base64.getUrlEncoder().withoutPadding().encodeToString(rawKey32)
        val akPadded = Base64.getUrlEncoder().encodeToString(rawKey32)

        // 1. Valid async drop URL without PIN
        val asyncUrl = "https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=$akUnpadded"
        val r1 = QrPayloadParser.parse(asyncUrl, QrScanMode.FILE_DROP)
        assertTrue(r1 is QrParseResult.Valid)
        val p1 = (r1 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.FILE_DROP, p1.kind)
        assertEquals("async", p1.metadata["mode"])
        assertEquals("qd-0123456789abcdef01234567", p1.metadata["dropId"])
        assertEquals("false", p1.metadata["pinRequired"])

        // 2. Valid async drop URL with &pin=1 and /filedrop + padded base64url key
        val asyncPinUrl = "https://workbench.tsotchke.net/filedrop#async=qd-fedcba9876543210fedcba98&ak=$akPadded&pin=1"
        val r2 = QrPayloadParser.parse(asyncPinUrl, QrScanMode.ANY)
        assertTrue(r2 is QrParseResult.Valid)
        val p2 = (r2 as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.FILE_DROP, p2.kind)
        assertEquals("async", p2.metadata["mode"])
        assertEquals("qd-fedcba9876543210fedcba98", p2.metadata["dropId"])
        assertEquals("true", p2.metadata["pinRequired"])

        // 3. Reject malformed async drop IDs, missing ak, short ak, non-base64url ak, or http://
        val invalidAsyncUrls = listOf(
            "https://workbench.tsotchke.net/drop#async=qd-short&ak=$akUnpadded",
            "https://workbench.tsotchke.net/drop#async=qd-0123456789ABCDEF01234567&ak=$akUnpadded",
            "https://workbench.tsotchke.net/drop#async=../evil&ak=$akUnpadded",
            "https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567",
            "https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=tooShortKey",
            "https://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=${"A".repeat(42)}+",
            "http://workbench.tsotchke.net/drop#async=qd-0123456789abcdef01234567&ak=$akUnpadded",
            "https://evil.example/drop#async=qd-0123456789abcdef01234567&ak=$akUnpadded"
        )
        for (bad in invalidAsyncUrls) {
            assertTrue("Expected rejection for $bad", QrPayloadParser.parse(bad, QrScanMode.ANY) is QrParseResult.Rejected)
        }

        // 4. Verify ak= decryption key is ALWAYS redacted by redactForLog (both fragment and query forms)
        val redactedFrag = QrPayloadParser.redactForLog(asyncUrl)
        assertFalse(redactedFrag.contains(akUnpadded))
        assertTrue(redactedFrag.contains("#[REDACTED]"))

        val queryStyle = "https://workbench.tsotchke.net/drop?async=qd-0123456789abcdef01234567&ak=$akUnpadded&pin=1"
        val redactedQuery = QrPayloadParser.redactForLog(queryStyle)
        assertFalse(redactedQuery.contains(akUnpadded))
        assertTrue(redactedQuery.contains("ak=[REDACTED]"))
    }

    @Test
    fun enforcesExpectedScanModeAndBlocksUnsafeSchemes() {
        val dropUrl = "https://workbench.tsotchke.net/drop#r=qv-aabbccdd11223344&ik=1234abcd"
        val wrongMode = QrPayloadParser.parse(dropUrl, QrScanMode.CONTACT)
        assertTrue(wrongMode is QrParseResult.Rejected)
        assertEquals(QrPayloadKind.FILE_DROP, (wrongMode as QrParseResult.Rejected).detectedKind)

        assertTrue(QrPayloadParser.parse("javascript:alert(1)", QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("file:///etc/passwd", QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("intent://scan/#Intent;end", QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("", QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("a".repeat(40_000), QrScanMode.ANY) is QrParseResult.Rejected)
    }

    @Test
    fun bridgeOriginGateAllowsOnlyLoopback127001WhisperPort() {
        val wp = QVeilEngineClient.WHISPER_PORT
        assertTrue(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1:$wp/"))
        assertTrue(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1:$wp/chat?tab=contacts"))
        assertTrue(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1:19999/test", expectedPort = 0))

        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("https://127.0.0.1:$wp/"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1:8080/"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1/"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("http://127.0.0.1.evil.com:$wp/"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("https://workbench.tsotchke.net/whisper"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin("file:///android_asset/index.html"))
        assertFalse(QrPayloadParser.isAllowedQrBridgeOrigin(null))
    }

    @Test
    fun redactsSensitiveLinkKeysTokensAndFragmentsForLogging() {
        val secretLink = "QVEIL-LINK-V1:SuperSecretArgon2LinkPayloadKeyMaterial123456"
        val redactedLink = QrPayloadParser.redactForLog("scanned $secretLink")
        assertFalse(redactedLink.contains("SuperSecretArgon2LinkPayloadKeyMaterial123456"))
        assertTrue(redactedLink.contains("QVEIL-LINK-V1:[REDACTED]"))

        val dropUrl = "https://workbench.tsotchke.net/drop#r=qv-secretroom&ik=deadbeef&bk=supersecretkey"
        val redactedDrop = QrPayloadParser.redactForLog(dropUrl)
        assertFalse(redactedDrop.contains("supersecretkey"))
        assertFalse(redactedDrop.contains("deadbeef"))
        assertTrue(redactedDrop.contains("#[REDACTED]"))

        val uriWithToken = "qveil://link?token=mySuperSecretToken999&key=myPrivateKey888"
        val redactedUri = QrPayloadParser.redactForLog(uriWithToken)
        assertFalse(redactedUri.contains("mySuperSecretToken999"))
        assertFalse(redactedUri.contains("myPrivateKey888"))
        assertTrue(redactedUri.contains("token=[REDACTED]"))
        assertTrue(redactedUri.contains("key=[REDACTED]"))
    }

    @Test
    fun buildsSafelyEscapedCustomEventJavaScript() {
        val trickyPayload = "qveil://contact?id=abc&name=\"O'Brien\"</script>\n\u2028\\end"
        val js = QrPayloadParser.buildScannedEventJs(
            mode = "contact",
            payload = trickyPayload,
            kind = QrPayloadKind.CONTACT_INVITE,
            normalized = trickyPayload
        )
        assertTrue(js.contains("new CustomEvent('qveil-qr-scanned'"))
        assertTrue(js.contains("mode:\"contact\""))
        assertFalse("Must escape closing script tags", js.contains("</script>"))
        assertTrue(js.contains("\\u003c/script\\u003e"))
        assertFalse("Must escape raw newlines", js.contains("\n"))
        assertTrue(js.contains("\\u2028"))
        assertTrue(js.contains("\\\\end"))
    }

    @Test
    fun extractsTightYPlaneWithAndWithoutRowStridePadding() {
        // 4x2 frame with rowStride=6 (2 padding bytes per row)
        val padded = byteArrayOf(
            10, 11, 12, 13, 99, 99,
            20, 21, 22, 23, 88, 88
        )
        val tight = QrPayloadParser.extractTightYPlane(
            yPlaneBytes = padded,
            width = 4,
            height = 2,
            rowStride = 6,
            pixelStride = 1
        )
        assertArrayEquals(byteArrayOf(10, 11, 12, 13, 20, 21, 22, 23), tight)

        // Tight 3x2 frame with rowStride=3
        val alreadyTight = byteArrayOf(1, 2, 3, 4, 5, 6)
        assertArrayEquals(
            alreadyTight,
            QrPayloadParser.extractTightYPlane(alreadyTight, 3, 2, 3, 1)
        )
    }

    @Test
    fun parsesSubscriptionActivateAndCustomNodeQrPayloadsAndRedactsKeys() {
        val activateUri = "qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https%3A%2F%2Fvpn.tsotchke.net"
        val actRes = QrPayloadParser.parse(activateUri, QrScanMode.ACTIVATE)
        assertTrue(actRes is QrParseResult.Valid)
        val actPayload = (actRes as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.SUBSCRIPTION_ACTIVATE, actPayload.kind)
        assertEquals("https://vpn.tsotchke.net", actPayload.metadata["issuer"])
        assertEquals("true", actPayload.metadata["hasKey"])

        // Raw access key MUST NEVER appear in log redaction output
        val redactedAct = QrPayloadParser.redactForLog("scanned $activateUri")
        assertFalse(redactedAct.contains("QV-ABCD-1234-EFGH-5678"))
        assertTrue(redactedAct.contains("[REDACTED]"))

        val validId = "ab".repeat(32)
        val validPin = "cd".repeat(32)
        val nodeUri = "qveil-node://relay.example.org:9102?id=$validId&roles=exit,whisper,drop&label=HomeNode&pin=$validPin"
        val nodeRes = QrPayloadParser.parse(nodeUri, QrScanMode.CUSTOM_NODE)
        assertTrue(nodeRes is QrParseResult.Valid)
        val nodePayload = (nodeRes as QrParseResult.Valid).payload
        assertEquals(QrPayloadKind.CUSTOM_NODE, nodePayload.kind)
        assertEquals("relay.example.org", nodePayload.metadata["host"])
        assertEquals("9102", nodePayload.metadata["port"])
        assertEquals(validId, nodePayload.metadata["identityIdHex"])
        assertEquals("exit,whisper,drop", nodePayload.metadata["roles"])
        assertEquals("HomeNode", nodePayload.metadata["label"])
        assertEquals(validPin, nodePayload.metadata["pin"])

        // Mode enforcement + SSRF / malformed rejection (including Wave 133 H8 IPv6/loopback bypasses)
        assertTrue(QrPayloadParser.parse(nodeUri, QrScanMode.ACTIVATE) is QrParseResult.Rejected)
        assertTrue(QrPayloadParser.parse("qveil://activate?k=INVALID", QrScanMode.ANY) is QrParseResult.Rejected)
        assertTrue(
            QrPayloadParser.parse("qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=http%3A%2F%2F127.0.0.1%3A9443", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https%3A%2F%2F%5B%3A%3Affff%3A169.254.169.254%5D", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil://activate?k=QV-ABCD-1234-EFGH-5678&issuer=https%3A%2F%2F%5B0%3A%3A1%5D%3A8443", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil-node://169.254.169.254:80?id=$validId", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil-node://[::ffff:169.254.169.254]:80?id=$validId", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil-node://[::ffff:127.0.0.1]:9102?id=$validId", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil-node://[0::1]:9102?id=$validId", QrScanMode.ANY) is QrParseResult.Rejected
        )
        assertTrue(
            QrPayloadParser.parse("qveil-node://[64:ff9b::169.254.169.254]:9102?id=$validId", QrScanMode.ANY) is QrParseResult.Rejected
        )
    }
}
