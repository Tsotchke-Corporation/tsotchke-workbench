package net.tsotchke.qveil

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class WhisperModelsAndApiTest {

    @Test
    fun parsesProfilePreservingExactSignedBundleJson() {
        val rawBundle = """{"identity":{"idHex":"0123456789abcdef"},"kemPub":{"hqcPub":"AA==","mlkemPub":"BB=="},"issuedUnix":1798670000}"""
        val rawResp = """{"idHex":"0123456789ABCDEF","displayName":"Alice PQ","p2pAddr":"10.0.0.2:7777","relayUrl":"https://vpn.tsotchke.net","bundle":$rawBundle,"mailboxTag":"mb-123","vpnConnected":true,"requireVpn":false,"showMessagePreviews":true}"""

        val prof = WhisperModelParser.parseProfile(rawResp)
        assertNotNull(prof)
        assertEquals("0123456789abcdef", prof!!.idHex)
        assertEquals("Alice PQ", prof.displayName)
        assertEquals("10.0.0.2:7777", prof.p2pAddr)
        assertEquals(rawBundle, prof.bundleRawJson)
        assertTrue(prof.vpnConnected)
        assertTrue(prof.showMessagePreviews)

        val inviteUri = WhisperInviteCodec.buildInviteUri(prof)
        assertTrue(inviteUri.startsWith("qveil-whisper://add?id=0123456789abcdef&name=Alice+PQ"))

        val inviteCard = WhisperInviteCodec.buildInviteCardJson(prof)
        assertTrue(inviteCard.contains("\"displayName\":\"Alice PQ\""))
        assertTrue(inviteCard.contains(rawBundle))
    }

    @Test
    fun inviteCodecParsesJsonBase64AndUriGracefully() {
        val rawBundle = """{"identity":{"idHex":"deadbeefcafebabe"},"kemPub":{"mlkemPub":"XYZ"}}"""
        val fullCard = """{"displayName":"Bob","p2pAddr":"198.51.100.1:4444","bundle":$rawBundle}"""

        val r1 = WhisperInviteCodec.parseContactInput(fullCard, "")
        assertTrue(r1 is WhisperInviteCodec.ContactInputParse.Ready)
        val ready1 = r1 as WhisperInviteCodec.ContactInputParse.Ready
        assertEquals("Bob", ready1.displayName)
        assertEquals("198.51.100.1:4444", ready1.p2pAddr)
        assertEquals(rawBundle, ready1.bundleRawJson)

        val b64Card = Base64.getEncoder().encodeToString(fullCard.toByteArray(StandardCharsets.UTF_8))
        val r2 = WhisperInviteCodec.parseContactInput(b64Card, "Override Name")
        assertTrue(r2 is WhisperInviteCodec.ContactInputParse.Ready)
        assertEquals("Override Name", (r2 as WhisperInviteCodec.ContactInputParse.Ready).displayName)

        val r3 = WhisperInviteCodec.parseContactInput("qveil-whisper://add?id=deadbeef&name=Charlie%20PQ", "")
        assertTrue(r3 is WhisperInviteCodec.ContactInputParse.UriNeedsFullBundle)
        val uriRes = r3 as WhisperInviteCodec.ContactInputParse.UriNeedsFullBundle
        assertEquals("Charlie PQ", uriRes.suggestedName)
        assertEquals("deadbeef", uriRes.peerIdHex)

        val r4 = WhisperInviteCodec.parseContactInput("not valid json", "X")
        assertTrue(r4 is WhisperInviteCodec.ContactInputParse.Error)
    }

    @Test
    fun safetyNumberMatchingIsStrict60DigitConstantTime() {
        val expected = "01234 56789 01234 56789 01234 56789 01234 56789 01234 56789 01234 56789"
        val compact = expected.replace(" ", "")
        val dashed = compact.chunked(5).joinToString("-")
        val tampered = "9" + compact.drop(1)

        assertTrue(WhisperInviteCodec.matchesSafetyNumber(expected, compact))
        assertTrue(WhisperInviteCodec.matchesSafetyNumber(expected, dashed))
        assertFalse(WhisperInviteCodec.matchesSafetyNumber(expected, tampered))
        assertFalse(WhisperInviteCodec.matchesSafetyNumber(expected, compact.dropLast(1)))
        assertEquals(12, WhisperInviteCodec.formatSafetyNumberGroups(expected).size)
    }

    @Test
    fun parsesMessagesAttachmentsReactionsDevicesAndDropJobs() {
        val msgsJson = """{"peerIdHex":"peer1","messages":[{"id":"m1","peerIdHex":"peer1","senderIdHex":"peer1","direction":"in","body":"hello","timestampUnix":1798670000,"deliveryState":"read","reactions":{"👍":["me","peer1"]},"attachment":{"fileId":"f1","name":"photo.jpg","mimeType":"image/jpeg","size":4096,"merkleRootHex":"abcd"}}]}"""
        val msgs = WhisperModelParser.parseMessagesList(msgsJson)
        assertEquals(1, msgs.size)
        val m = msgs[0]
        assertEquals("m1", m.id)
        assertFalse(m.isOutgoing)
        assertEquals(2, m.reactions["👍"]?.size)
        assertNotNull(m.attachment)
        assertTrue(m.attachment!!.isImage)
        assertFalse(m.attachment!!.isAudio)

        val devicesJson = """{"accountId":"acc1","deviceId":"dev1","syncEpoch":3,"syncMailboxId":"mb1","devices":[{"deviceId":"dev1","name":"S25 Ultra","platform":"android","addedAt":1798670000,"revoked":false}]}"""
        val devState = WhisperModelParser.parseDevicesState(devicesJson)
        assertNotNull(devState)
        assertEquals("acc1", devState!!.accountId)
        assertEquals(1, devState.devices.size)
        assertEquals("S25 Ultra", devState.devices[0].name)

        val jobsJson = """{"jobs":[{"id":"dj-1","dropId":"qd-1234567890abcdef12345678","status":"running","filename":"archive.zip","doneChunks":4,"totalChunks":10,"bytesDone":4194304,"totalBytes":10485760}]}"""
        val jobs = WhisperModelParser.parseDropJobs(jobsJson)
        assertEquals(1, jobs.size)
        assertEquals("archive.zip", jobs[0].filename)
        assertEquals(4, jobs[0].doneChunks)

        val sse = WhisperModelParser.parseSseEvent(
            "call_signal",
            """{"type":"call_signal","peerIdHex":"ABCD","callSignal":{"kind":"call_offer","callId":"c9","mediaMode":"video"},"timestampUnix":1798670010}"""
        )
        assertNotNull(sse)
        assertEquals("call_signal", sse!!.type)
        assertEquals("abcd", sse.peerIdHex)
        assertEquals("call_offer", sse.callKind)
        assertEquals("video", sse.callMediaMode)
        assertNull(WhisperModelParser.parseSseEvent("", "not json"))
    }

    @Test
    fun flavorPortIsolationMatchesProductFlavorContract() {
        if (BuildConfig.STANDALONE_WHISPER) {
            assertEquals(9199, QVeilEngineClient.ENGINE_PORT)
            assertEquals(9198, QVeilEngineClient.WHISPER_PORT)
            assertEquals(1180, QVeilEngineClient.SOCKS5_PORT)
        } else {
            assertEquals(9099, QVeilEngineClient.ENGINE_PORT)
            assertEquals(9098, QVeilEngineClient.WHISPER_PORT)
            assertEquals(1080, QVeilEngineClient.SOCKS5_PORT)
        }
    }
}
