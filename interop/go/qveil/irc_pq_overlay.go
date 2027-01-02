package qveil

import (
	"container/list"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Q-VEIL IRC POST-QUANTUM E2EE OVERLAY (+QV1 WIRE PROTOCOL)
//
// Transparently encrypts IRC PRIVMSG payloads on enabled channels/DMs with
// AES-256-GCM using HKDF-SHA3-256 epoch keys and forward-secret key ratcheting:
//   - Initial key: HKDF-SHA3-256(secret, "qveil-irc-v1:" + lower(channel) + ":epoch:" + epoch)
//   - Ratchet key: HKDF-SHA3-256(prevKey, "qveil-irc-ratchet")
//   - Wire frame:  +QV1:<epoch>:<seq>:<part>/<total>:<base64url>
//                  strictly <= 400 bytes per full IRC PRIVMSG line!
//   - AAD:         lower(channel) || "|" || epoch || "|" || seq
//   - Anti-replay: Per-(sender, channel, epoch) 256-bit sliding window updated
//                  STRICTLY AFTER AES-256-GCM authentication succeeds!
// ============================================================================

const (
	qv1Prefix            = "+QV1:"
	qv1RatchetMagic      = "\x00QVEIL-RATCHET:"
	qv1Salt              = "qveil-irc-v1-salt"
	qv1MaxParts          = 64
	qv1MaxPendingPerPeer = 32
	qv1MaxGlobalPending  = 256
	qv1MaxChunkBytes     = 512
	qv1MaxAssembledBytes = 16384
	qv1MaxReplayEntries  = 4096
	qv1PendingTTL        = 60 * time.Second
	qv1PruneMinInterval  = 1 * time.Second
	qv1MaxRatchetAhead   = 32
	qv1MaxIRCLineBytes   = 400 // Hard ceiling per outbound IRC line (incl. "PRIVMSG <target> :" + "\r\n")
)

var (
	ErrChannelNotEncrypted = errors.New("channel does not have PQ encryption enabled")
	ErrPQReplay            = errors.New("replayed or out-of-window sequence number rejected")
	ErrPQTampered          = errors.New("ciphertext authentication failed (tampered or mismatched key)")
	ErrPQMalformedFrame    = errors.New("malformed +QV1 frame")
)

// ReplayWindow256 implements a constant-memory 256-bit anti-replay sliding window.
type ReplayWindow256 struct {
	highest uint64
	hasSeen bool
	bitmap  [4]uint64 // 256 bits: bit 0 = highest, bit k = highest - k
}

// Check returns true if seq is fresh and acceptable (does NOT mutate window state).
func (w *ReplayWindow256) Check(seq uint64) bool {
	if seq == 0 {
		return false
	}
	if !w.hasSeen {
		return true
	}
	if seq > w.highest {
		return true
	}
	diff := w.highest - seq
	if diff >= 256 {
		return false
	}
	word := diff / 64
	bit := diff % 64
	return (w.bitmap[word] & (uint64(1) << bit)) == 0
}

// Mark commits seq as seen in the 256-bit sliding window. Call ONLY after AEAD verification passes.
func (w *ReplayWindow256) Mark(seq uint64) {
	if seq == 0 {
		return
	}
	if !w.hasSeen {
		w.highest = seq
		w.hasSeen = true
		w.bitmap = [4]uint64{1, 0, 0, 0}
		return
	}
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= 256 {
			w.bitmap = [4]uint64{1, 0, 0, 0}
		} else {
			wordShift := int(shift / 64)
			bitShift := shift % 64
			var next [4]uint64
			for i := 0; i < 4; i++ {
				dst := i + wordShift
				if dst < 4 {
					next[dst] |= w.bitmap[i] << bitShift
				}
				if bitShift > 0 && dst+1 < 4 {
					next[dst+1] |= w.bitmap[i] >> (64 - bitShift)
				}
			}
			next[0] |= 1
			w.bitmap = next
		}
		w.highest = seq
		return
	}
	diff := w.highest - seq
	if diff < 256 {
		w.bitmap[diff/64] |= uint64(1) << (diff % 64)
	}
}

type pqChannelState struct {
	channel string // normalized lowercase
	epoch   uint64
	key     []byte // 32-byte AES-256 key
	txSeq   uint64
}

type replayKey struct {
	sender  string
	channel string
	epoch   uint64
}

type replayEntry struct {
	key     replayKey
	win     ReplayWindow256
	lruElem *list.Element
}

type peerChanKey struct {
	sender  string
	channel string
}

type reassemblyKey struct {
	sender  string
	channel string
	epoch   uint64
	seq     uint64
}

type reassemblyEntry struct {
	key        reassemblyKey
	total      int
	parts      []string
	seen       []bool
	received   int
	totalBytes int
	updatedAt  time.Time
	lruElem    *list.Element
}

// PQChannelStatus summarizes the encryption state of a channel.
type PQChannelStatus struct {
	Channel string `json:"channel"`
	Epoch   uint64 `json:"epoch"`
	TxSeq   uint64 `json:"txSeq"`
}

// PQDecryptResult represents the result of processing an inbound `+QV1:` IRC line.
type PQDecryptResult struct {
	Complete  bool
	IsRatchet bool
	Epoch     uint64
	Seq       uint64
	Plaintext string
}

// IRCPQOverlay manages per-channel HKDF-SHA3-256 AES-256-GCM keys, chunking,
// reassembly, key ratcheting, and per-(sender, channel, epoch) 256-bit anti-replay windows.
type IRCPQOverlay struct {
	mu              sync.Mutex
	channels        map[string]*pqChannelState
	replays         map[replayKey]*replayEntry
	replayOrder     *list.List // front = MRU, back = LRU (capped at qv1MaxReplayEntries)
	reassembly      map[reassemblyKey]*reassemblyEntry
	reassemblyOrder *list.List // front = newest, back = oldest (capped at qv1MaxGlobalPending)
	peerPending     map[peerChanKey]int
	lastPruneAt     time.Time
	DecryptTag      string
	DropBaseURL     string
}

// NewIRCPQOverlay initializes a new Post-Quantum IRC E2EE overlay.
func NewIRCPQOverlay(decryptTag, dropBaseURL string) *IRCPQOverlay {
	if decryptTag == "" {
		decryptTag = "[PQ] "
	}
	if strings.TrimSpace(dropBaseURL) == "" {
		dropBaseURL = "https://workbench.tsotchke.net/drop"
	}
	return &IRCPQOverlay{
		channels:        make(map[string]*pqChannelState),
		replays:         make(map[replayKey]*replayEntry),
		replayOrder:     list.New(),
		reassembly:      make(map[reassemblyKey]*reassemblyEntry),
		reassemblyOrder: list.New(),
		peerPending:     make(map[peerChanKey]int),
		DecryptTag:      decryptTag,
		DropBaseURL:     strings.TrimRight(strings.TrimSpace(dropBaseURL), "/"),
	}
}

func normalizeIRCChannel(ch string) string {
	return strings.ToLower(strings.TrimSpace(ch))
}

func deriveChannelEpochKey(secret, lowerChannel string, epoch uint64) []byte {
	info := fmt.Sprintf("qveil-irc-v1:%s:epoch:%d", lowerChannel, epoch)
	return hkdfSha3([]byte(secret), []byte(qv1Salt), info, 32)
}

func ratchetChannelKey(prevKey []byte) []byte {
	return hkdfSha3(prevKey, []byte(qv1Salt), "qveil-irc-ratchet", 32)
}

func buildQV1AAD(lowerChannel string, epoch, seq uint64) []byte {
	return []byte(fmt.Sprintf("%s|%d|%d", lowerChannel, epoch, seq))
}

// EnableChannel derives the initial epoch-1 AES-256-GCM key via HKDF-SHA3-256 and enables
// transparent E2EE for channel.
func (o *IRCPQOverlay) EnableChannel(channel, secret string) (uint64, error) {
	if err := ValidateIRCTarget(strings.TrimSpace(channel)); err != nil {
		return 0, fmt.Errorf("invalid channel or target %q: %w", channel, err)
	}
	ch := normalizeIRCChannel(channel)
	if ch == "" {
		return 0, errors.New("channel name is required")
	}
	if strings.TrimSpace(secret) == "" {
		return 0, errors.New("encryption PIN or shared secret is required")
	}
	const initialEpoch uint64 = 1
	key := deriveChannelEpochKey(secret, ch, initialEpoch)

	o.mu.Lock()
	defer o.mu.Unlock()
	if old, ok := o.channels[ch]; ok {
		zeroBytes(old.key)
	}
	o.channels[ch] = &pqChannelState{
		channel: ch,
		epoch:   initialEpoch,
		key:     key,
		txSeq:   0,
	}
	o.clearChannelTransientLocked(ch)
	return initialEpoch, nil
}

// DisableChannel disables PQ encryption for channel and wipes its in-memory key material.
func (o *IRCPQOverlay) DisableChannel(channel string) bool {
	ch := normalizeIRCChannel(channel)
	o.mu.Lock()
	defer o.mu.Unlock()
	old, ok := o.channels[ch]
	if !ok {
		return false
	}
	zeroBytes(old.key)
	delete(o.channels, ch)
	o.clearChannelTransientLocked(ch)
	return true
}

func (o *IRCPQOverlay) removeReplayEntryLocked(entry *replayEntry) {
	if entry == nil {
		return
	}
	delete(o.replays, entry.key)
	if entry.lruElem != nil {
		o.replayOrder.Remove(entry.lruElem)
		entry.lruElem = nil
	}
}

func (o *IRCPQOverlay) removeReassemblyEntryLocked(entry *reassemblyEntry) {
	if entry == nil {
		return
	}
	delete(o.reassembly, entry.key)
	if entry.lruElem != nil {
		o.reassemblyOrder.Remove(entry.lruElem)
		entry.lruElem = nil
	}
	pk := peerChanKey{sender: entry.key.sender, channel: entry.key.channel}
	if n := o.peerPending[pk]; n <= 1 {
		delete(o.peerPending, pk)
	} else {
		o.peerPending[pk] = n - 1
	}
}

func (o *IRCPQOverlay) clearChannelTransientLocked(lowerChannel string) {
	for _, entry := range o.replays {
		if entry.key.channel == lowerChannel {
			o.removeReplayEntryLocked(entry)
		}
	}
	for _, entry := range o.reassembly {
		if entry.key.channel == lowerChannel {
			o.removeReassemblyEntryLocked(entry)
		}
	}
}

// IsEncrypted reports whether channel currently has PQ encryption enabled.
func (o *IRCPQOverlay) IsEncrypted(channel string) bool {
	ch := normalizeIRCChannel(channel)
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.channels[ch]
	return ok
}

// Status returns a sorted snapshot of all encrypted channels and their active epochs.
func (o *IRCPQOverlay) Status() []PQChannelStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]PQChannelStatus, 0, len(o.channels))
	for _, st := range o.channels {
		out = append(out, PQChannelStatus{
			Channel: st.channel,
			Epoch:   st.epoch,
			TxSeq:   st.txSeq,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Channel < out[j].Channel })
	return out
}

// RotateChannel increments the channel epoch, forward-ratchets the key via
// HKDF-SHA3-256(prevKey, "qveil-irc-ratchet"), zeroizes the previous key, and returns
// the new epoch plus authenticated `+QV1:` notice frame(s) to broadcast to the channel.
func (o *IRCPQOverlay) RotateChannel(channel string) (uint64, []string, error) {
	ch := normalizeIRCChannel(channel)
	o.mu.Lock()
	defer o.mu.Unlock()
	st, ok := o.channels[ch]
	if !ok {
		return 0, nil, ErrChannelNotEncrypted
	}
	nextKey := ratchetChannelKey(st.key)
	zeroBytes(st.key)
	st.key = nextKey
	st.epoch++
	st.txSeq = 0

	payload := fmt.Sprintf("%s%d", qv1RatchetMagic, st.epoch)
	frames, err := o.encryptLocked(st, channel, payload)
	if err != nil {
		return 0, nil, err
	}
	return st.epoch, frames, nil
}

// EncryptMessage encrypts plaintext for channel into one or more `+QV1:` payload frames
// chunked so that every outbound `PRIVMSG <channel> :<frame>\r\n` line is strictly <= 400 bytes.
func (o *IRCPQOverlay) EncryptMessage(channel, plaintext string) ([]string, error) {
	ch := normalizeIRCChannel(channel)
	o.mu.Lock()
	defer o.mu.Unlock()
	st, ok := o.channels[ch]
	if !ok {
		return nil, ErrChannelNotEncrypted
	}
	return o.encryptLocked(st, channel, plaintext)
}

func (o *IRCPQOverlay) encryptLocked(st *pqChannelState, wireTarget, plaintext string) ([]string, error) {
	block, err := aes.NewCipher(st.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	st.txSeq++
	seq := st.txSeq

	nonce := make([]byte, gcm.NonceSize()) // 12-byte random nonce
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := buildQV1AAD(st.channel, st.epoch, seq)
	ct := gcm.Seal(nil, nonce, []byte(plaintext), aad)

	rawBlob := make([]byte, 0, len(nonce)+len(ct))
	rawBlob = append(rawBlob, nonce...)
	rawBlob = append(rawBlob, ct...)
	encoded := base64.RawURLEncoding.EncodeToString(rawBlob)
	if len(encoded) > qv1MaxAssembledBytes {
		return nil, fmt.Errorf("encrypted message payload (%d bytes) exceeds maximum assembled limit (%d bytes)", len(encoded), qv1MaxAssembledBytes)
	}

	// Calculate strict per-chunk base64url budget so the ENTIRE IRC wire line:
	//   "PRIVMSG " + wireTarget + " :" + "+QV1:<epoch>:<seq>:<part>/<total>:<b64>" + "\r\n"
	// is strictly <= qv1MaxIRCLineBytes (400 bytes) AND leaves room for server prefix (<512 bytes total).
	targetLen := len(wireTarget)
	if targetLen > 120 {
		targetLen = 120
	}
	// Reserve generous room for "PRIVMSG " (8) + target + " :" (2) + "\r\n" (2) + "+QV1:<e>:<s >:<99>/<99>:" (~36)
	headerWorst := 12 + targetLen + len(qv1Prefix) + len(strconv.FormatUint(st.epoch, 10)) + len(strconv.FormatUint(seq, 10)) + 9
	chunkBudget := qv1MaxIRCLineBytes - headerWorst
	if chunkBudget > 280 {
		chunkBudget = 280 // Also keeps +QV1 payload <= ~315 bytes so even with 80-byte server prefix total line < 450 B!
	}
	if chunkBudget < 48 {
		chunkBudget = 48
	}

	total := (len(encoded) + chunkBudget - 1) / chunkBudget
	if total == 0 {
		total = 1
	}
	if total > qv1MaxParts {
		return nil, fmt.Errorf("encrypted message requires %d chunks (exceeds limit %d)", total, qv1MaxParts)
	}

	frames := make([]string, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkBudget
		end := start + chunkBudget
		if end > len(encoded) {
			end = len(encoded)
		}
		frame := fmt.Sprintf("%s%d:%d:%d/%d:%s", qv1Prefix, st.epoch, seq, i+1, total, encoded[start:end])
		frames = append(frames, frame)
	}
	return frames, nil
}

// IsQV1Frame reports whether an IRC message trailing text is a Q-Veil PQ frame.
func IsQV1Frame(text string) bool {
	return strings.HasPrefix(text, qv1Prefix)
}

type parsedQV1 struct {
	epoch uint64
	seq   uint64
	part  int
	total int
	chunk string
}

func isValidBase64URLChunk(s string) bool {
	if len(s) == 0 || len(s) > qv1MaxChunkBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func parseQV1Frame(frame string) (parsedQV1, error) {
	if strings.ContainsAny(frame, "\r\n\x00") {
		return parsedQV1{}, fmt.Errorf("%w: forbidden CR, LF, or NUL byte", ErrPQMalformedFrame)
	}
	if !strings.HasPrefix(frame, qv1Prefix) {
		return parsedQV1{}, ErrPQMalformedFrame
	}
	body := frame[len(qv1Prefix):]
	// Format: <epoch>:<seq>:<part>/<total>:<base64url>
	parts := strings.SplitN(body, ":", 4)
	if len(parts) != 4 {
		return parsedQV1{}, ErrPQMalformedFrame
	}
	epoch, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || epoch == 0 {
		return parsedQV1{}, fmt.Errorf("%w: invalid epoch", ErrPQMalformedFrame)
	}
	seq, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || seq == 0 {
		return parsedQV1{}, fmt.Errorf("%w: invalid seq", ErrPQMalformedFrame)
	}
	pt := strings.SplitN(parts[2], "/", 2)
	if len(pt) != 2 {
		return parsedQV1{}, fmt.Errorf("%w: invalid part/total", ErrPQMalformedFrame)
	}
	partNum, err1 := strconv.Atoi(pt[0])
	totalNum, err2 := strconv.Atoi(pt[1])
	if err1 != nil || err2 != nil || totalNum < 1 || totalNum > qv1MaxParts || partNum < 1 || partNum > totalNum {
		return parsedQV1{}, fmt.Errorf("%w: part %q out of bounds", ErrPQMalformedFrame, parts[2])
	}
	if parts[3] == "" {
		return parsedQV1{}, fmt.Errorf("%w: empty ciphertext chunk", ErrPQMalformedFrame)
	}
	if len(parts[3]) > qv1MaxChunkBytes {
		return parsedQV1{}, fmt.Errorf("%w: chunk exceeds %d-byte cap", ErrPQMalformedFrame, qv1MaxChunkBytes)
	}
	if !isValidBase64URLChunk(parts[3]) {
		return parsedQV1{}, fmt.Errorf("%w: chunk contains non-base64url characters", ErrPQMalformedFrame)
	}
	return parsedQV1{
		epoch: epoch,
		seq:   seq,
		part:  partNum,
		total: totalNum,
		chunk: parts[3],
	}, nil
}

// DecryptFrame processes an inbound `+QV1:` line from sender on channel:
// reassembles multi-part frames, enforces the per-(sender, channel, epoch) 256-bit
// anti-replay sliding window, verifies AES-256-GCM with AAD, and supports authenticated
// forward-ratchet catch-up if the sender rotated to a newer epoch.
func (o *IRCPQOverlay) DecryptFrame(sender, channel, frame string) (PQDecryptResult, error) {
	p, err := parseQV1Frame(frame)
	if err != nil {
		return PQDecryptResult{}, err
	}
	ch := normalizeIRCChannel(channel)
	snd := strings.ToLower(strings.TrimSpace(sender))
	if snd == "" {
		snd = "unknown"
	}

	o.mu.Lock()
	defer o.mu.Unlock()

	st, ok := o.channels[ch]
	if !ok {
		return PQDecryptResult{}, ErrChannelNotEncrypted
	}

	// Reject epochs older than current (forward secrecy: old keys are wiped!).
	if p.epoch < st.epoch {
		return PQDecryptResult{}, fmt.Errorf("%w: stale epoch %d < active epoch %d", ErrPQReplay, p.epoch, st.epoch)
	}
	if p.epoch-st.epoch > qv1MaxRatchetAhead {
		return PQDecryptResult{}, fmt.Errorf("%w: epoch jump %d exceeds lookahead limit", ErrPQTampered, p.epoch-st.epoch)
	}

	// Read-only anti-replay pre-check before buffering/decrypting.
	rk := replayKey{sender: snd, channel: ch, epoch: p.epoch}
	re := o.replays[rk]
	if re != nil && !re.win.Check(p.seq) {
		return PQDecryptResult{}, fmt.Errorf("%w (sender=%s channel=%s epoch=%d seq=%d)", ErrPQReplay, snd, ch, p.epoch, p.seq)
	}

	// Assemble single-part or multi-part payload with strict global & per-peer RAM bounds.
	var fullB64 string
	if p.total == 1 {
		fullB64 = p.chunk
	} else {
		now := time.Now()
		o.prunePendingLocked(now, len(o.reassembly) >= qv1MaxGlobalPending)
		ak := reassemblyKey{sender: snd, channel: ch, epoch: p.epoch, seq: p.seq}
		pk := peerChanKey{sender: snd, channel: ch}
		entry, exists := o.reassembly[ak]
		if !exists {
			if o.peerPending[pk] >= qv1MaxPendingPerPeer {
				return PQDecryptResult{}, fmt.Errorf("%w: too many incomplete frames", ErrPQMalformedFrame)
			}
			for len(o.reassembly) >= qv1MaxGlobalPending {
				oldest := o.reassemblyOrder.Back()
				if oldest == nil {
					break
				}
				o.removeReassemblyEntryLocked(oldest.Value.(*reassemblyEntry))
			}
			entry = &reassemblyEntry{
				key:       ak,
				total:     p.total,
				parts:     make([]string, p.total),
				seen:      make([]bool, p.total),
				updatedAt: now,
			}
			entry.lruElem = o.reassemblyOrder.PushFront(entry)
			o.reassembly[ak] = entry
			o.peerPending[pk]++
		} else if entry.total != p.total {
			o.removeReassemblyEntryLocked(entry)
			return PQDecryptResult{}, fmt.Errorf("%w: conflicting chunk total", ErrPQTampered)
		}
		idx := p.part - 1
		if !entry.seen[idx] {
			if entry.totalBytes+len(p.chunk) > qv1MaxAssembledBytes {
				o.removeReassemblyEntryLocked(entry)
				return PQDecryptResult{}, fmt.Errorf("%w: assembled payload exceeds %d-byte cap", ErrPQMalformedFrame, qv1MaxAssembledBytes)
			}
			entry.parts[idx] = p.chunk
			entry.seen[idx] = true
			entry.received++
			entry.totalBytes += len(p.chunk)
			entry.updatedAt = now
			o.reassemblyOrder.MoveToFront(entry.lruElem)
		} else if entry.parts[idx] != p.chunk {
			o.removeReassemblyEntryLocked(entry)
			return PQDecryptResult{}, fmt.Errorf("%w: conflicting duplicate chunk %d/%d", ErrPQTampered, p.part, p.total)
		}
		if entry.received < entry.total {
			return PQDecryptResult{Complete: false, Epoch: p.epoch, Seq: p.seq}, nil
		}
		fullB64 = strings.Join(entry.parts, "")
		o.removeReassemblyEntryLocked(entry)
	}

	if len(fullB64) > qv1MaxAssembledBytes {
		return PQDecryptResult{}, fmt.Errorf("%w: assembled payload exceeds %d-byte cap", ErrPQMalformedFrame, qv1MaxAssembledBytes)
	}

	rawBlob, err := base64.RawURLEncoding.DecodeString(fullB64)
	if err != nil || len(rawBlob) < 12+16 {
		return PQDecryptResult{}, fmt.Errorf("%w: invalid base64url ciphertext", ErrPQTampered)
	}

	// Select current key or tentatively ratchet forward (committed ONLY after AEAD passes!).
	candidateKey := st.key
	ratchetSteps := p.epoch - st.epoch
	if ratchetSteps > 0 {
		cur := append([]byte(nil), st.key...)
		for step := uint64(0); step < ratchetSteps; step++ {
			next := ratchetChannelKey(cur)
			zeroBytes(cur)
			cur = next
		}
		candidateKey = cur
		defer func() {
			// If we didn't promote candidateKey into st.key, wipe it!
			if st.key != nil && &st.key[0] != &candidateKey[0] {
				zeroBytes(candidateKey)
			}
		}()
	}

	block, err := aes.NewCipher(candidateKey)
	if err != nil {
		return PQDecryptResult{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return PQDecryptResult{}, err
	}
	nonce := rawBlob[:gcm.NonceSize()]
	ciphertext := rawBlob[gcm.NonceSize():]
	aad := buildQV1AAD(ch, p.epoch, p.seq)

	plaintextBytes, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return PQDecryptResult{}, ErrPQTampered
	}

	// AEAD succeeded! Commit tentative epoch ratchet (if any) and mark sequence in bounded replay window.
	if ratchetSteps > 0 {
		zeroBytes(st.key)
		st.key = candidateKey
		st.epoch = p.epoch
		st.txSeq = 0
	}
	if re == nil {
		for len(o.replays) >= qv1MaxReplayEntries {
			oldest := o.replayOrder.Back()
			if oldest == nil {
				break
			}
			o.removeReplayEntryLocked(oldest.Value.(*replayEntry))
		}
		re = &replayEntry{key: rk}
		re.lruElem = o.replayOrder.PushFront(re)
		o.replays[rk] = re
	} else {
		o.replayOrder.MoveToFront(re.lruElem)
	}
	re.win.Mark(p.seq)

	plaintext := string(plaintextBytes)
	if strings.HasPrefix(plaintext, qv1RatchetMagic) {
		return PQDecryptResult{
			Complete:  true,
			IsRatchet: true,
			Epoch:     p.epoch,
			Seq:       p.seq,
			Plaintext: fmt.Sprintf("Channel %s ratcheted to epoch %d", channel, p.epoch),
		}, nil
	}
	return PQDecryptResult{
		Complete:  true,
		IsRatchet: false,
		Epoch:     p.epoch,
		Seq:       p.seq,
		Plaintext: plaintext,
	}, nil
}

func (o *IRCPQOverlay) prunePendingLocked(now time.Time, force bool) {
	if !force && !o.lastPruneAt.IsZero() && now.Sub(o.lastPruneAt) < qv1PruneMinInterval {
		return
	}
	o.lastPruneAt = now
	for elem := o.reassemblyOrder.Back(); elem != nil; {
		prev := elem.Prev()
		entry := elem.Value.(*reassemblyEntry)
		if now.Sub(entry.updatedAt) <= qv1PendingTTL {
			break
		}
		o.removeReassemblyEntryLocked(entry)
		elem = prev
	}
}

// GenerateDropNoticeLink constructs a fresh Q-Veil 50 GB PQ File Drop link replacing insecure
// clearnet `/dcc send`, formatted to match qveil.ParseDropURL (`#async=qd-<24hex>&ak=<b64url>`).
func (o *IRCPQOverlay) GenerateDropNoticeLink(target string) (string, error) {
	var idBytes [12]byte // 24 hex chars -> qd-<24hex>
	if _, err := io.ReadFull(rand.Reader, idBytes[:]); err != nil {
		return "", err
	}
	var keyBytes [32]byte // 256-bit fragment key (never sent to server!)
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		return "", err
	}
	dropID := "qd-" + hex.EncodeToString(idBytes[:])
	ak := base64.RawURLEncoding.EncodeToString(keyBytes[:])
	dropURL := fmt.Sprintf("%s#async=%s&ak=%s", o.DropBaseURL, dropID, ak)
	tgt := stripIRCControlBytes(strings.TrimSpace(target))
	if tgt == "" {
		tgt = "(paste in channel)"
	}
	return fmt.Sprintf("Q-Veil 50 GB PQ File Drop ready for %s: %s (receive via: qveil-drop receive '%s')", tgt, dropURL, dropURL), nil
}

// CommandResult is the outcome of executing a local `PRIVMSG QVEIL :...` or `/qveil ...` command.
type CommandResult struct {
	ReplyLines      []string // Local NOTICE replies delivered back to the IRC client
	BroadcastTarget string   // Optional upstream target (e.g. for authenticated epoch-ratchet notice)
	BroadcastFrames []string // Optional `+QV1:` frames to send to BroadcastTarget
}

// HandleLocalCommand executes local Q-Veil IRC overlay commands (`encrypt`, `rotate`, `decrypt-off`, `status`, `drop`).
// Commands are NEVER forwarded to upstream IRC servers.
func (o *IRCPQOverlay) HandleLocalCommand(cmdLine string) CommandResult {
	fields := strings.Fields(strings.TrimSpace(cmdLine))
	if len(fields) == 0 {
		return CommandResult{
			ReplyLines: []string{"Usage: encrypt <#channel> <pin> | rotate <#channel> | decrypt-off <#channel> | status | drop <target>"},
		}
	}
	action := strings.ToLower(fields[0])
	switch action {
	case "encrypt":
		if len(fields) < 3 {
			return CommandResult{ReplyLines: []string{"Usage: encrypt <#channel> <pin-or-secret>"}}
		}
		target := fields[1]
		secret := strings.Join(fields[2:], " ")
		epoch, err := o.EnableChannel(target, secret)
		if err != nil {
			return CommandResult{ReplyLines: []string{"[PQ-ERR] " + err.Error()}}
		}
		return CommandResult{
			ReplyLines: []string{fmt.Sprintf("[PQ] Enabled AES-256-GCM + HKDF-SHA3-256 E2EE on %s (epoch=%d). Outbound messages are now encrypted.", target, epoch)},
		}

	case "rotate":
		if len(fields) < 2 {
			return CommandResult{ReplyLines: []string{"Usage: rotate <#channel>"}}
		}
		target := fields[1]
		epoch, frames, err := o.RotateChannel(target)
		if err != nil {
			return CommandResult{ReplyLines: []string{"[PQ-ERR] " + err.Error()}}
		}
		return CommandResult{
			ReplyLines:      []string{fmt.Sprintf("[PQ] Ratcheted %s to epoch %d (previous key wiped; broadcasting authenticated ratchet notice).", target, epoch)},
			BroadcastTarget: target,
			BroadcastFrames: frames,
		}

	case "decrypt-off":
		if len(fields) < 2 {
			return CommandResult{ReplyLines: []string{"Usage: decrypt-off <#channel>"}}
		}
		target := fields[1]
		if !o.DisableChannel(target) {
			return CommandResult{ReplyLines: []string{fmt.Sprintf("[PQ] %s was not encrypted.", target)}}
		}
		return CommandResult{
			ReplyLines: []string{fmt.Sprintf("[PQ] Disabled E2EE on %s and wiped channel key from RAM.", target)},
		}

	case "status":
		st := o.Status()
		if len(st) == 0 {
			return CommandResult{ReplyLines: []string{"[PQ] No encrypted channels active. Use: PRIVMSG QVEIL :encrypt #channel <pin>"}}
		}
		lines := make([]string, 0, len(st)+1)
		lines = append(lines, fmt.Sprintf("[PQ] Active encrypted channels (%d):", len(st)))
		for _, ch := range st {
			lines = append(lines, fmt.Sprintf("  %s -> epoch=%d txSeq=%d (AES-256-GCM / HKDF-SHA3-256)", ch.Channel, ch.Epoch, ch.TxSeq))
		}
		return CommandResult{ReplyLines: lines}

	case "drop":
		target := ""
		if len(fields) >= 2 {
			target = fields[1]
		}
		notice, err := o.GenerateDropNoticeLink(target)
		if err != nil {
			return CommandResult{ReplyLines: []string{"[PQ-ERR] " + err.Error()}}
		}
		return CommandResult{ReplyLines: []string{"[PQ-DROP] " + notice}}

	default:
		return CommandResult{
			ReplyLines: []string{fmt.Sprintf("[PQ-ERR] Unknown command %q. Valid: encrypt, rotate, decrypt-off, status, drop", action)},
		}
	}
}
