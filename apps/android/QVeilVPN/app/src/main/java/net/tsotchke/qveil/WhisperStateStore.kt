package net.tsotchke.qveil

import android.net.Uri
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

enum class WhisperActiveSheet {
    NONE,
    MY_IDENTITY,
    ADD_CONTACT,
    NEW_GROUP,
    SAFETY_NUMBER,
    LINKED_DEVICES,
    FILE_DROP,
    ENCRYPTED_CALL
}

enum class WhisperThreadFilter {
    ALL, DIRECT, GROUPS, UNREAD
}

data class PendingSharePayload(
    val text: String? = null,
    val uri: Uri? = null,
    val displayLabel: String = ""
)

data class WhisperUiState(
    val loaded: Boolean = false,
    val refreshing: Boolean = false,
    val sending: Boolean = false,
    val uploading: Boolean = false,
    val profile: WhisperProfile = WhisperProfile(),
    val contacts: List<WhisperContact> = emptyList(),
    val groups: List<WhisperGroup> = emptyList(),
    val p2pStatus: Map<String, String> = emptyMap(),
    val messagesByThread: Map<String, List<WhisperMessage>> = emptyMap(),
    val unreadByThread: Map<String, Int> = emptyMap(),
    val draftsByThread: Map<String, String> = emptyMap(),
    val ttlSecByThread: Map<String, Long> = emptyMap(),
    val typingUntilMsByThread: Map<String, Long> = emptyMap(),
    val activeThreadId: String? = null,
    val activeThreadIsGroup: Boolean = false,
    val replyingTo: WhisperMessage? = null,
    val editingMessage: WhisperMessage? = null,
    val threadFilter: WhisperThreadFilter = WhisperThreadFilter.ALL,
    val searchOpen: Boolean = false,
    val searchQuery: String = "",
    val searchResults: List<WhisperMessage> = emptyList(),
    val activeSheet: WhisperActiveSheet = WhisperActiveSheet.NONE,
    val prefillAddContactPayload: String = "",
    val prefillAddContactName: String = "",
    val prefillLinkBundle: String = "",
    val prefillDropUrl: String = "",
    val safetyVerifyNotice: String? = null,
    val safetyVerifyError: String? = null,
    val devicesState: WhisperDevicesState = WhisperDevicesState(),
    val dropJobs: List<WhisperDropJob> = emptyList(),
    val incomingCall: WhisperIncomingCall? = null,
    val activeCallPeerId: String? = null,
    val pendingShare: PendingSharePayload? = null,
    val pendingSubscriptionActivationUri: String? = null,
    val statusBanner: String? = null,
    val errorBanner: String? = null
) {
    val totalUnread: Int get() = unreadByThread.values.sum()
}

/**
 * Hoisted process-wide Whisper UI state store so switching tabs (`Shield <-> Whisper`)
 * or rotating the device NEVER destroys open conversations, scroll state, or unsent drafts,
 * and keeps the bottom-nav Unread Badge synchronized in real time via SSE.
 */
object WhisperStateStore {
    private val _state = MutableStateFlow(WhisperUiState())
    val state: StateFlow<WhisperUiState> = _state.asStateFlow()

    private val io = Executors.newCachedThreadPool { r ->
        Thread(r, "qveil-whisper-ui-io").apply { isDaemon = true }
    }
    private val sseRunning = AtomicBoolean(false)
    private val lastSyncedGeneration = AtomicLong(-1L)
    @Volatile private var activeSseConn: HttpURLConnection? = null
    @Volatile private var isWhisperTabForeground: Boolean = false
    @Volatile private var localSubscriptionConfigured: Boolean = false
    @Volatile internal var subscriptionConfiguredProbe: () -> Boolean? = { queryEngineSubscriptionConfigured() }
    @Volatile internal var subscriptionActivator: (String) -> Pair<Boolean, String> = { uri ->
        QVeilEngineClient.activateSubscription(uri)
    }

    private fun queryEngineSubscriptionConfigured(): Boolean? {
        var conn: HttpURLConnection? = null
        return try {
            val url = URL("http://127.0.0.1:${QVeilEngineClient.ENGINE_PORT}/api/subscription")
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 2000
                readTimeout = 2500
                setRequestProperty("X-QVeil-Token", QVeilStateBus.authToken)
            }
            if (conn.responseCode != 200) return null
            val body = conn.inputStream.bufferedReader().use { it.readText() }
            JSONObject(body).optBoolean("configured", false)
        } catch (_: Exception) {
            null
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    fun confirmPendingSubscriptionActivation(onDone: ((Boolean, String) -> Unit)? = null) {
        val pendingUri = _state.value.pendingSubscriptionActivationUri
        if (pendingUri.isNullOrBlank()) {
            onDone?.invoke(false, "No pending subscription activation")
            return
        }
        val parsed = QVeilDeepLinkParser.parseActivateUri(pendingUri)
        if (parsed == null) {
            _state.update { it.copy(pendingSubscriptionActivationUri = null, errorBanner = "Rejected unsafe activation URI") }
            onDone?.invoke(false, "Rejected unsafe activation URI")
            return
        }
        io.execute {
            val (ok, msg) = subscriptionActivator(parsed.rawUri)
            if (ok) {
                localSubscriptionConfigured = true
                _state.update {
                    it.copy(
                        pendingSubscriptionActivationUri = null,
                        statusBanner = msg,
                        errorBanner = null
                    )
                }
            } else {
                _state.update {
                    it.copy(
                        pendingSubscriptionActivationUri = null,
                        errorBanner = msg
                    )
                }
            }
            onDone?.invoke(ok, msg)
        }
    }

    fun cancelPendingSubscriptionActivation() {
        _state.update {
            it.copy(
                pendingSubscriptionActivationUri = null,
                statusBanner = "Kept existing Q-Veil subscription key"
            )
        }
    }

    fun setWhisperTabVisible(visible: Boolean) {
        isWhisperTabForeground = visible
        if (visible) {
            val active = _state.value.activeThreadId
            if (!active.isNullOrBlank()) {
                clearUnread(active)
            }
        }
    }

    fun onWhisperReadyGeneration(generation: Long) {
        val prev = lastSyncedGeneration.getAndSet(generation)
        if (prev != generation) {
            disconnectSse()
            refreshAll(pollNetwork = false)
            ensureSseLoopStarted()
        }
    }

    fun refreshAll(pollNetwork: Boolean = false) {
        _state.update { it.copy(refreshing = true) }
        io.execute {
            try {
                if (pollNetwork) {
                    WhisperApiClient.pollInbox()
                }
                val profRes = WhisperApiClient.fetchProfile()
                val p2p = WhisperApiClient.fetchP2PStatus()
                val contactsRes = WhisperApiClient.fetchContacts(p2p)
                val groupsRes = WhisperApiClient.fetchGroups()
                val jobsRes = WhisperApiClient.fetchDropJobs()

                val contacts = contactsRes.value ?: _state.value.contacts
                val groups = groupsRes.value ?: _state.value.groups

                // Preload recent messages for all threads so the Chats List shows accurate last message & timestamp.
                val threadIds = LinkedHashSet<String>()
                contacts.forEach { threadIds.add(it.idHex.lowercase(Locale.US)) }
                groups.forEach { threadIds.add(it.groupId.lowercase(Locale.US)) }

                val mergedMsgs = LinkedHashMap(_state.value.messagesByThread)
                for (tid in threadIds) {
                    val mRes = WhisperApiClient.fetchMessages(tid)
                    if (mRes.ok && mRes.value != null) {
                        mergedMsgs[tid] = mRes.value
                    }
                }

                _state.update { cur ->
                    cur.copy(
                        loaded = profRes.ok || cur.loaded,
                        refreshing = false,
                        profile = profRes.value ?: cur.profile,
                        contacts = contacts,
                        groups = groups,
                        p2pStatus = p2p,
                        messagesByThread = mergedMsgs,
                        dropJobs = jobsRes.value ?: cur.dropJobs,
                        errorBanner = if (!profRes.ok && !cur.loaded) profRes.error else null
                    )
                }
            } catch (e: Exception) {
                _state.update { it.copy(refreshing = false, errorBanner = e.message) }
            }
        }
    }

    fun openThread(threadId: String, isGroup: Boolean) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { cur ->
            val unread = LinkedHashMap(cur.unreadByThread)
            unread.remove(norm)
            cur.copy(
                activeThreadId = norm,
                activeThreadIsGroup = isGroup,
                unreadByThread = unread,
                replyingTo = null,
                editingMessage = null
            )
        }
        io.execute {
            val res = WhisperApiClient.fetchMessages(norm)
            if (res.ok && res.value != null) {
                _state.update { cur ->
                    val map = LinkedHashMap(cur.messagesByThread)
                    map[norm] = res.value
                    cur.copy(messagesByThread = map)
                }
                if (!isGroup) {
                    val lastIn = res.value.lastOrNull { !it.isOutgoing }
                    if (lastIn != null) {
                        WhisperApiClient.markRead(norm, lastIn.id)
                    }
                }
            }
        }
    }

    fun openThreadById(peerOrGroupId: String, isCall: Boolean = false) {
        val norm = peerOrGroupId.trim().lowercase(Locale.US)
        if (norm.isEmpty()) return
        val cur = _state.value
        val isGroup = cur.groups.any { it.groupId.equals(norm, ignoreCase = true) }
        openThread(norm, isGroup)
        if (isCall && !isGroup) {
            openEncryptedCall(norm)
        }
    }

    fun closeActiveThread() {
        _state.update {
            it.copy(
                activeThreadId = null,
                activeThreadIsGroup = false,
                replyingTo = null,
                editingMessage = null
            )
        }
    }

    fun clearUnread(threadId: String) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { cur ->
            if (!cur.unreadByThread.containsKey(norm)) cur
            else {
                val map = LinkedHashMap(cur.unreadByThread)
                map.remove(norm)
                cur.copy(unreadByThread = map)
            }
        }
    }

    fun updateDraft(threadId: String, text: String) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { cur ->
            val drafts = LinkedHashMap(cur.draftsByThread)
            if (text.isEmpty()) drafts.remove(norm) else drafts[norm] = text
            cur.copy(draftsByThread = drafts)
        }
    }

    fun setDisappearingTtl(threadId: String, seconds: Long) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { cur ->
            val map = LinkedHashMap(cur.ttlSecByThread)
            if (seconds <= 0L) map.remove(norm) else map[norm] = seconds
            cur.copy(ttlSecByThread = map)
        }
    }

    fun setReplyingTo(msg: WhisperMessage?) {
        _state.update { it.copy(replyingTo = msg, editingMessage = null) }
    }

    fun setEditingMessage(msg: WhisperMessage?) {
        _state.update { cur ->
            val nextDrafts = LinkedHashMap(cur.draftsByThread)
            val tid = cur.activeThreadId
            if (msg != null && tid != null) {
                nextDrafts[tid] = msg.body
            }
            cur.copy(editingMessage = msg, replyingTo = null, draftsByThread = nextDrafts)
        }
    }

    fun setThreadFilter(filter: WhisperThreadFilter) {
        _state.update { it.copy(threadFilter = filter) }
    }

    fun setSearchOpen(open: Boolean) {
        _state.update {
            it.copy(
                searchOpen = open,
                searchQuery = if (open) it.searchQuery else "",
                searchResults = if (open) it.searchResults else emptyList()
            )
        }
    }

    fun updateSearchQuery(q: String) {
        _state.update { it.copy(searchQuery = q) }
        if (q.trim().length < 2) {
            _state.update { it.copy(searchResults = emptyList()) }
            return
        }
        io.execute {
            val res = WhisperApiClient.searchMessages(q.trim())
            if (res.ok && res.value != null && _state.value.searchQuery == q) {
                _state.update { it.copy(searchResults = res.value) }
            }
        }
    }

    fun openSheet(sheet: WhisperActiveSheet) {
        _state.update {
            it.copy(
                activeSheet = sheet,
                safetyVerifyNotice = null,
                safetyVerifyError = null
            )
        }
        when (sheet) {
            WhisperActiveSheet.LINKED_DEVICES -> refreshDevices()
            WhisperActiveSheet.FILE_DROP -> refreshDropJobs()
            else -> Unit
        }
    }

    fun closeSheet() {
        _state.update {
            it.copy(
                activeSheet = WhisperActiveSheet.NONE,
                activeCallPeerId = null,
                safetyVerifyNotice = null,
                safetyVerifyError = null
            )
        }
    }

    fun openEncryptedCall(peerIdHex: String) {
        _state.update {
            it.copy(
                activeCallPeerId = peerIdHex.trim().lowercase(Locale.US),
                activeSheet = WhisperActiveSheet.ENCRYPTED_CALL,
                incomingCall = null
            )
        }
    }

    fun declineIncomingCall() {
        val call = _state.value.incomingCall ?: return
        _state.update { it.copy(incomingCall = null) }
        io.execute { WhisperApiClient.rejectCall(call.peerIdHex, call.callId) }
    }

    fun setPendingShare(payload: PendingSharePayload?) {
        if (payload?.text != null) {
            val parsed = QrPayloadParser.parse(payload.text.trim(), QrScanMode.FILE_DROP)
            if (parsed is QrParseResult.Valid && parsed.payload.metadata["mode"] == "async") {
                _state.update {
                    it.copy(
                        prefillDropUrl = parsed.payload.normalized,
                        activeSheet = WhisperActiveSheet.FILE_DROP,
                        pendingShare = null,
                        statusBanner = "Ready to download encrypted File Drop in background"
                    )
                }
                refreshDropJobs()
                return
            }
        }
        _state.update { it.copy(pendingShare = payload) }
    }

    fun clearBanners() {
        _state.update { it.copy(statusBanner = null, errorBanner = null) }
    }

    fun showStatus(msg: String) {
        _state.update { it.copy(statusBanner = msg, errorBanner = null) }
    }

    fun showError(msg: String) {
        _state.update { it.copy(errorBanner = msg) }
    }

    fun sendCurrentMessage() {
        val cur = _state.value
        val tid = cur.activeThreadId ?: return
        val text = (cur.draftsByThread[tid] ?: "").trim()
        if (text.isEmpty() || cur.sending) return

        val editing = cur.editingMessage
        val replyTo = cur.replyingTo
        val isGroup = cur.activeThreadIsGroup
        val ttlSec = if (isGroup) 0L else (cur.ttlSecByThread[tid] ?: 0L)

        _state.update { s ->
            val drafts = LinkedHashMap(s.draftsByThread)
            drafts.remove(tid)
            s.copy(
                sending = true,
                draftsByThread = drafts,
                replyingTo = null,
                editingMessage = null,
                errorBanner = null
            )
        }

        io.execute {
            val res = if (editing != null) {
                WhisperApiClient.editMessage(tid, isGroup, editing.id, text)
            } else if (isGroup) {
                WhisperApiClient.sendGroupMessage(tid, text, replyTo?.id.orEmpty())
            } else {
                WhisperApiClient.sendMessage(tid, text, replyTo?.id.orEmpty(), ttlSec)
            }

            if (res.ok && res.value != null) {
                upsertMessage(tid, res.value, incrementUnreadIfBackground = false)
                _state.update {
                    it.copy(
                        sending = false,
                        statusBanner = if (res.queuedOffline) "Queued offline — will deliver when connected" else null
                    )
                }
            } else {
                // Restore draft so the user never loses typed text on error.
                _state.update { s ->
                    val drafts = LinkedHashMap(s.draftsByThread)
                    drafts[tid] = text
                    s.copy(
                        sending = false,
                        draftsByThread = drafts,
                        errorBanner = res.error ?: "Failed to send message"
                    )
                }
            }
        }
    }

    fun sendTextToThread(threadId: String, isGroup: Boolean, text: String) {
        val norm = threadId.trim().lowercase(Locale.US)
        val clean = text.trim()
        if (norm.isEmpty() || clean.isEmpty()) return
        openThread(norm, isGroup)
        _state.update { it.copy(pendingShare = null, sending = true) }
        io.execute {
            val res = if (isGroup) {
                WhisperApiClient.sendGroupMessage(norm, clean)
            } else {
                WhisperApiClient.sendMessage(norm, clean)
            }
            if (res.ok && res.value != null) {
                upsertMessage(norm, res.value, incrementUnreadIfBackground = false)
                _state.update { it.copy(sending = false, statusBanner = "Shared encrypted message") }
            } else {
                _state.update { it.copy(sending = false, errorBanner = res.error ?: "Share failed") }
            }
        }
    }

    fun uploadAttachmentToActiveThread(
        fileName: String,
        mimeType: String,
        bytes: ByteArray,
        caption: String = ""
    ) {
        val cur = _state.value
        val tid = cur.activeThreadId ?: return
        val isGroup = cur.activeThreadIsGroup
        val replyId = cur.replyingTo?.id.orEmpty()
        uploadAttachmentToThread(tid, isGroup, fileName, mimeType, bytes, caption, replyId)
    }

    fun uploadAttachmentToThread(
        threadId: String,
        isGroup: Boolean,
        fileName: String,
        mimeType: String,
        bytes: ByteArray,
        caption: String = "",
        replyToId: String = ""
    ) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { it.copy(uploading = true, replyingTo = null, pendingShare = null, errorBanner = null) }
        io.execute {
            val res = WhisperApiClient.uploadAttachment(
                threadId = norm,
                isGroup = isGroup,
                fileName = fileName,
                mimeType = mimeType,
                bytes = bytes,
                caption = caption,
                replyToId = replyToId
            )
            if (res.ok && res.value != null) {
                upsertMessage(norm, res.value, incrementUnreadIfBackground = false)
                _state.update {
                    it.copy(
                        uploading = false,
                        statusBanner = if (res.queuedOffline) "Attachment queued offline" else null
                    )
                }
            } else {
                _state.update { it.copy(uploading = false, errorBanner = res.error ?: "Attachment upload failed") }
            }
        }
    }

    fun toggleReaction(msgId: String, emoji: String) {
        val cur = _state.value
        val tid = cur.activeThreadId ?: return
        val isGroup = cur.activeThreadIsGroup
        io.execute {
            val res = WhisperApiClient.toggleReaction(tid, isGroup, msgId, emoji)
            if (res.ok && res.value != null) {
                upsertMessage(tid, res.value, incrementUnreadIfBackground = false)
            }
        }
    }

    fun deleteMessage(msgId: String) {
        val cur = _state.value
        val tid = cur.activeThreadId ?: return
        val isGroup = cur.activeThreadIsGroup
        io.execute {
            val res = WhisperApiClient.deleteMessage(tid, isGroup, msgId)
            if (res.ok && res.value != null) {
                upsertMessage(tid, res.value, incrementUnreadIfBackground = false)
            } else {
                _state.update { it.copy(errorBanner = res.error ?: "Delete failed") }
            }
        }
    }

    fun sendTypingIndicator() {
        val cur = _state.value
        val tid = cur.activeThreadId ?: return
        val isGroup = cur.activeThreadIsGroup
        io.execute { WhisperApiClient.sendTyping(tid, isGroup) }
    }

    fun addContactFromInput(rawInput: String, typedName: String, onDone: (Boolean, String) -> Unit) {
        when (val parsed = WhisperInviteCodec.parseContactInput(rawInput, typedName)) {
            is WhisperInviteCodec.ContactInputParse.Error -> onDone(false, parsed.reason)
            is WhisperInviteCodec.ContactInputParse.UriNeedsFullBundle -> {
                if (parsed.suggestedName.isNotBlank()) {
                    _state.update { it.copy(prefillAddContactName = parsed.suggestedName) }
                }
                onDone(false, parsed.message)
            }
            is WhisperInviteCodec.ContactInputParse.Ready -> {
                io.execute {
                    val res = WhisperApiClient.addContact(parsed.displayName, parsed.p2pAddr, parsed.bundleRawJson)
                    if (res.ok && res.value != null) {
                        val added = res.value
                        refreshAll(pollNetwork = false)
                        _state.update {
                            it.copy(
                                activeSheet = WhisperActiveSheet.NONE,
                                prefillAddContactPayload = "",
                                prefillAddContactName = "",
                                statusBanner = "Added ${added.displayName} (PQ keys verified)"
                            )
                        }
                        openThread(added.idHex, isGroup = false)
                        onDone(true, "Added ${added.displayName}")
                    } else {
                        onDone(false, res.error ?: "Could not add contact")
                    }
                }
            }
        }
    }

    fun setContactVerified(peerIdHex: String, verified: Boolean, notice: String? = null) {
        io.execute {
            val res = WhisperApiClient.setContactVerified(peerIdHex, verified)
            if (res.ok) {
                _state.update { cur ->
                    val updatedContacts = cur.contacts.map { c ->
                        if (c.idHex.equals(peerIdHex, ignoreCase = true)) c.copy(verified = verified) else c
                    }
                    cur.copy(
                        contacts = updatedContacts,
                        safetyVerifyNotice = notice ?: if (verified) "Safety number marked verified" else "Verification cleared",
                        safetyVerifyError = null
                    )
                }
            } else {
                _state.update { it.copy(safetyVerifyError = res.error ?: "Verification update failed") }
            }
        }
    }

    fun createGroup(name: String, memberIds: List<String>, onDone: (Boolean, String) -> Unit) {
        val cleanName = name.trim()
        if (cleanName.isEmpty()) {
            onDone(false, "Enter a group name")
            return
        }
        io.execute {
            val res = WhisperApiClient.createGroup(cleanName, memberIds)
            if (res.ok && res.value != null) {
                val grp = res.value
                refreshAll(pollNetwork = false)
                _state.update {
                    it.copy(
                        activeSheet = WhisperActiveSheet.NONE,
                        statusBanner = "Created PQ group ${grp.name}"
                    )
                }
                openThread(grp.groupId, isGroup = true)
                onDone(true, "Created ${grp.name}")
            } else {
                onDone(false, res.error ?: "Could not create group")
            }
        }
    }

    fun refreshDevices() {
        io.execute {
            val res = WhisperApiClient.fetchDevices()
            if (res.ok && res.value != null) {
                _state.update { it.copy(devicesState = res.value) }
            }
        }
    }

    fun createDeviceLinkBundle(passcode: String, onResult: (WhisperApiResult<WhisperLinkBundleResult>) -> Unit) {
        io.execute { onResult(WhisperApiClient.createDeviceLinkBundle(passcode)) }
    }

    fun redeemDeviceLinkBundle(linkBundle: String, passcode: String, deviceName: String, onDone: (Boolean, String) -> Unit) {
        io.execute {
            val res = WhisperApiClient.redeemDeviceLinkBundle(linkBundle, passcode, deviceName)
            if (res.ok) {
                refreshAll(pollNetwork = true)
                refreshDevices()
                _state.update { it.copy(prefillLinkBundle = "", statusBanner = "Linked account & restored encrypted history!") }
                onDone(true, "Account linked!")
            } else {
                onDone(false, res.error ?: "Device linking failed")
            }
        }
    }

    fun revokeDevice(deviceId: String) {
        io.execute {
            val res = WhisperApiClient.revokeDevice(deviceId)
            if (res.ok) {
                refreshDevices()
                showStatus("Device revoked & sync epoch rotated")
            } else {
                showError(res.error ?: "Revoke failed")
            }
        }
    }

    fun refreshDropJobs() {
        io.execute {
            val res = WhisperApiClient.fetchDropJobs()
            if (res.ok && res.value != null) {
                _state.update { it.copy(dropJobs = res.value) }
            }
        }
    }

    fun startDropReceive(url: String, pin: String, onDone: (Boolean, String) -> Unit) {
        io.execute {
            val res = WhisperApiClient.startDropReceive(url, pin)
            if (res.ok) {
                _state.update { it.copy(prefillDropUrl = "", statusBanner = "Background File Drop started") }
                refreshDropJobs()
                onDone(true, "Started background download")
            } else {
                onDone(false, res.error ?: "Could not start File Drop")
            }
        }
    }

    fun setShowMessagePreviews(enabled: Boolean) {
        io.execute {
            val res = WhisperApiClient.setShowMessagePreviews(enabled)
            if (res.ok) {
                _state.update { cur ->
                    cur.copy(profile = cur.profile.copy(showMessagePreviews = enabled))
                }
            }
        }
    }

    /**
     * Handles scanned QR payloads from native CameraX+ZXing [QrScannerActivity] directly inside
     * the native Compose Whisper UI without requiring any WebView.
     */
    fun onNativeQrScanned(
        payload: String,
        kind: QrPayloadKind?,
        normalized: String?,
        mode: String?
    ): String {
        val text = (normalized?.takeIf { it.isNotBlank() } ?: payload).trim()
        val effectiveKind = kind ?: when (val p = QrPayloadParser.parse(text, QrScanMode.ANY)) {
            is QrParseResult.Valid -> p.payload.kind
            is QrParseResult.Rejected -> QrPayloadKind.UNKNOWN
        }

        return when (effectiveKind) {
            QrPayloadKind.SAFETY_NUMBER -> {
                val cur = _state.value
                val activePeerId = cur.activeThreadId?.takeIf { !cur.activeThreadIsGroup }
                val contact = activePeerId?.let { id ->
                    cur.contacts.firstOrNull { it.idHex.equals(id, ignoreCase = true) }
                }
                if (contact != null) {
                    if (WhisperInviteCodec.matchesSafetyNumber(contact.safetyNumber, text)) {
                        setContactVerified(
                            contact.idHex,
                            true,
                            notice = "60-digit Post-Quantum Safety Number MATCHED for ${contact.displayName}!"
                        )
                        _state.update { it.copy(activeSheet = WhisperActiveSheet.SAFETY_NUMBER) }
                        "Verified ${contact.displayName}'s 60-digit safety number!"
                    } else {
                        _state.update {
                            it.copy(
                                activeSheet = WhisperActiveSheet.SAFETY_NUMBER,
                                safetyVerifyNotice = null,
                                safetyVerifyError = "SAFETY NUMBER MISMATCH! Scanned code does NOT match ${contact.displayName}. Do NOT trust this key."
                            )
                        }
                        "WARNING: Safety number MISMATCH!"
                    }
                } else {
                    showStatus("Scanned 60-digit safety number — open a contact chat first to verify")
                    "Open a contact chat to verify safety number"
                }
            }
            QrPayloadKind.DEVICE_LINK -> {
                _state.update {
                    it.copy(
                        prefillLinkBundle = text,
                        activeSheet = WhisperActiveSheet.LINKED_DEVICES,
                        statusBanner = "Scanned Device Link QR — enter Pairing PIN to import"
                    )
                }
                refreshDevices()
                "Scanned Device Link QR"
            }
            QrPayloadKind.FILE_DROP -> {
                val parsed = QrPayloadParser.parse(text, QrScanMode.FILE_DROP)
                val isAsync = parsed is QrParseResult.Valid && parsed.payload.metadata["mode"] == "async"
                if (isAsync) {
                    _state.update {
                        it.copy(
                            prefillDropUrl = text,
                            activeSheet = WhisperActiveSheet.FILE_DROP,
                            statusBanner = "Scanned Async Drop QR — tap Download"
                        )
                    }
                    refreshDropJobs()
                    "Scanned Async File Drop QR"
                } else {
                    showStatus("Live room File Drop link copied — open in browser")
                    "Live File Drop QR scanned"
                }
            }
            QrPayloadKind.SUBSCRIPTION_ACTIVATE -> {
                val parsed = QVeilDeepLinkParser.parseActivateUri(text)
                if (parsed == null) {
                    showError("Rejected unsafe or invalid subscription activation QR")
                    return "Invalid subscription activation QR rejected"
                }
                if (localSubscriptionConfigured) {
                    _state.update {
                        it.copy(
                            pendingSubscriptionActivationUri = parsed.rawUri,
                            statusBanner = "Subscription already active — confirm before replacing existing Access Key",
                            errorBanner = null
                        )
                    }
                    return "Subscription already active — confirmation required before replacing key"
                }
                io.execute {
                    val existingConfigured = subscriptionConfiguredProbe()
                    if (existingConfigured == true) {
                        localSubscriptionConfigured = true
                        _state.update {
                            it.copy(
                                pendingSubscriptionActivationUri = parsed.rawUri,
                                statusBanner = "Subscription already active — confirm before replacing existing Access Key",
                                errorBanner = null
                            )
                        }
                        return@execute
                    }
                    if (existingConfigured == null) {
                        // Fail safe when engine status cannot be verified: stage for explicit user confirmation
                        // instead of blindly overwriting a potentially existing paid key.
                        _state.update {
                            it.copy(
                                pendingSubscriptionActivationUri = parsed.rawUri,
                                statusBanner = "Confirm subscription activation (engine status unavailable)",
                                errorBanner = null
                            )
                        }
                        return@execute
                    }
                    val (ok, msg) = subscriptionActivator(parsed.rawUri)
                    if (ok) {
                        localSubscriptionConfigured = true
                        showStatus(msg)
                    } else {
                        showError(msg)
                    }
                }
                "Verifying Q-Veil subscription key..."
            }
            QrPayloadKind.CUSTOM_NODE -> {
                Thread {
                    val (_, msg) = QVeilEngineClient.addCustomServer(text)
                    showStatus(msg)
                }.start()
                "Adding pinned BYO Q-Veil server..."
            }
            QrPayloadKind.CONTACT_INVITE, QrPayloadKind.UNKNOWN -> {
                var suggestedName = ""
                if (text.lowercase(Locale.US).startsWith("qveil")) {
                    val p = QrPayloadParser.parse(text, QrScanMode.CONTACT)
                    if (p is QrParseResult.Valid) {
                        suggestedName = p.payload.metadata["name"].orEmpty()
                    }
                }
                _state.update {
                    it.copy(
                        prefillAddContactPayload = text,
                        prefillAddContactName = suggestedName.ifBlank { it.prefillAddContactName },
                        activeSheet = WhisperActiveSheet.ADD_CONTACT
                    )
                }
                "Scanned Contact QR"
            }
        }
    }

    private fun upsertMessage(threadId: String, msg: WhisperMessage, incrementUnreadIfBackground: Boolean) {
        val norm = threadId.trim().lowercase(Locale.US)
        _state.update { cur ->
            val map = LinkedHashMap(cur.messagesByThread)
            val list = (map[norm] ?: emptyList()).toMutableList()
            val idx = list.indexOfFirst { it.id == msg.id }
            if (idx >= 0) {
                list[idx] = msg
            } else {
                list.add(msg)
                list.sortWith(compareBy<WhisperMessage> { it.timestampUnix }.thenBy { it.msgNum }.thenBy { it.id })
            }
            map[norm] = list

            val unread = LinkedHashMap(cur.unreadByThread)
            val isViewingThisThread = isWhisperTabForeground && cur.activeThreadId.equals(norm, ignoreCase = true)
            if (incrementUnreadIfBackground && !msg.isOutgoing && !isViewingThisThread && idx < 0) {
                unread[norm] = (unread[norm] ?: 0) + 1
            }
            cur.copy(messagesByThread = map, unreadByThread = unread)
        }
    }

    private fun handleSseEvent(ev: WhisperSseEvent) {
        when (ev.type) {
            "message", "edit", "delete", "reaction", "receipt" -> {
                val msg = ev.message
                val tid = (ev.groupId.ifBlank { ev.peerIdHex }.ifBlank { msg?.peerIdHex.orEmpty() })
                    .trim().lowercase(Locale.US)
                if (msg != null && tid.isNotEmpty()) {
                    upsertMessage(tid, msg, incrementUnreadIfBackground = (ev.type == "message"))
                    if (ev.type == "message" && !msg.isOutgoing &&
                        isWhisperTabForeground &&
                        _state.value.activeThreadId.equals(tid, ignoreCase = true) &&
                        !_state.value.activeThreadIsGroup
                    ) {
                        io.execute { WhisperApiClient.markRead(tid, msg.id) }
                    }
                } else if (ev.type == "receipt" && tid.isNotEmpty()) {
                    io.execute {
                        val res = WhisperApiClient.fetchMessages(tid)
                        if (res.ok && res.value != null) {
                            _state.update { cur ->
                                val map = LinkedHashMap(cur.messagesByThread)
                                map[tid] = res.value
                                cur.copy(messagesByThread = map)
                            }
                        }
                    }
                }
            }
            "contact", "contact_verified", "group" -> {
                refreshAll(pollNetwork = false)
            }
            "devices" -> {
                refreshDevices()
            }
            "typing" -> {
                val tid = ev.groupId.ifBlank { ev.peerIdHex }.trim().lowercase(Locale.US)
                if (tid.isNotEmpty()) {
                    val until = System.currentTimeMillis() + 5000L
                    _state.update { cur ->
                        val map = LinkedHashMap(cur.typingUntilMsByThread)
                        map[tid] = until
                        cur.copy(typingUntilMsByThread = map)
                    }
                }
            }
            "call_signal" -> {
                if (ev.callKind.equals("call_offer", ignoreCase = true) && ev.callId.isNotEmpty()) {
                    _state.update {
                        it.copy(
                            incomingCall = WhisperIncomingCall(
                                callId = ev.callId,
                                peerIdHex = ev.peerIdHex,
                                mediaMode = ev.callMediaMode,
                                timestampUnix = ev.timestampUnix
                            )
                        )
                    }
                } else if (ev.callKind.equals("call_hangup", ignoreCase = true) ||
                    ev.callKind.equals("call_reject", ignoreCase = true)
                ) {
                    _state.update { cur ->
                        if (cur.incomingCall?.callId == ev.callId) cur.copy(incomingCall = null) else cur
                    }
                }
            }
            "vpn_status" -> {
                val conn = ev.vpnConnected ?: return
                _state.update { cur -> cur.copy(profile = cur.profile.copy(vpnConnected = conn)) }
            }
            "notification" -> {
                if (ev.senderName.contains("File Drop", ignoreCase = true)) {
                    refreshDropJobs()
                }
            }
        }
    }

    private fun disconnectSse() {
        val c = activeSseConn
        activeSseConn = null
        try { c?.disconnect() } catch (_: Exception) {}
    }

    private fun ensureSseLoopStarted() {
        if (!sseRunning.compareAndSet(false, true)) return
        Thread({
            var attempt = 0
            try {
                while (sseRunning.get()) {
                    if (!QVeilStateBus.current().whisperReady) {
                        try { Thread.sleep(600L) } catch (_: InterruptedException) { break }
                        continue
                    }
                    WhisperApiClient.streamEventsOnce(
                        shouldContinue = { sseRunning.get() },
                        onConnectionOpened = { conn ->
                            activeSseConn = conn
                            attempt = 0
                        },
                        onEvent = { ev -> handleSseEvent(ev) }
                    )
                    attempt++
                    val backoff = VpnStartPolicy.computeBackoffMs(attempt, baseMs = 800L, maxMs = 10_000L)
                    try { Thread.sleep(backoff) } catch (_: InterruptedException) { break }
                }
            } finally {
                sseRunning.set(false)
            }
        }, "qveil-whisper-ui-sse").apply {
            isDaemon = true
            start()
        }
    }
}
