package qveil

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// WhisperEvent is streamed over GET /api/whisper/events (text/event-stream) and SubscribeEvents().
type WhisperEvent struct {
	Type          string                `json:"type"` // "message" | "contact" | "contact_verified" | "vpn_status" | "pruned" | "typing" | "receipt" | "reaction" | "edit" | "delete" | "group" | "devices"
	PeerIDHex     string                `json:"peerIdHex,omitempty"`
	GroupID       string                `json:"groupId,omitempty"`
	MsgID         string                `json:"msgId,omitempty"`
	Emoji         string                `json:"emoji,omitempty"`
	ReceiptKind   string                `json:"receiptKind,omitempty"`
	Message       *WhisperMessageRecord `json:"message,omitempty"`
	Contact       *WhisperContact       `json:"contact,omitempty"`
	Group         *WhisperGroupRecord   `json:"group,omitempty"`
	VPNConnected  *bool                 `json:"vpnConnected,omitempty"`
	PrunedCount   int                   `json:"prunedCount,omitempty"`
	TimestampUnix int64                 `json:"timestampUnix"`
}

// WhisperServiceConfig configures a standalone WhisperAppService with built-in Q-Veil VPN integration.
type WhisperServiceConfig struct {
	Controller        *DesktopController
	Profile           *WhisperProfile
	Store             *WhisperStore
	DisplayName       string
	RelayURL          string
	BurnSecret        []byte
	RequireVPN        bool
	AllowLoopbackHTTP bool
	PollInterval      time.Duration

	// Wave 102B: Direct P2P & Multi-Device Sync options (all optional with safe defaults).
	P2PListenAddr  string
	DisableP2P     bool
	MeshNode       *MeshNode
	MeshListener   net.Listener
	DeviceName     string
	DevicePlatform string
}

// WhisperAppService combines the built-in Q-Veil VPN DesktopController with a self-sovereign
// post-quantum Whisper v3 messenger, direct P2P transport, multi-device sync engine,
// encrypted WhisperStore, live SSE fan-out, and optional background dead-drop poller.
type WhisperAppService struct {
	*DesktopController

	profile           *WhisperProfile
	store             *WhisperStore
	p2p               *WhisperP2PNode
	displayName       string
	relayURL          string
	burnSecret        []byte
	requireVPN        bool
	allowLoopbackHTTP bool

	mu       sync.Mutex
	sessions map[string]*WhisperRatchetSession
	pollMu   sync.Mutex

	groupMu       sync.Mutex
	groupChannels map[string]*WhisperGroupChannel

	syncMu     sync.Mutex
	syncEngine *WhisperSyncEngine

	subMu sync.Mutex
	subs  map[chan WhisperEvent]struct{}

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type whisperWirePayload struct {
	V                 int    `json:"v"`
	ID                string `json:"id"`
	Body              string `json:"body"`
	ReplyToID         string `json:"replyToId,omitempty"`
	AttachmentRootHex string `json:"attachmentRootHex,omitempty"`
	AttachmentName    string `json:"attachmentName,omitempty"`
	TimestampUnix     int64  `json:"ts"`
	ExpiresInSeconds  int64  `json:"ttl,omitempty"`
}

type whisperGroupInvitePayload struct {
	Kind        string   `json:"kind"` // "group_invite"
	GroupID     string   `json:"groupId"`
	Name        string   `json:"name"`
	Members     []string `json:"members"`
	Epoch       uint64   `json:"epoch"`
	GroupKeyHex string   `json:"groupKeyHex"`
	CreatedAt   int64    `json:"createdAt"`
}

func defaultDevicePlatform(override string) string {
	if p, err := normalizePlatform(override); err == nil {
		return p
	}
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	case "android":
		return "android"
	case "ios":
		return "ios"
	default:
		return "linux"
	}
}

// NewWhisperAppService constructs a WhisperAppService. Nil Controller, Profile, or Store fields
// default to a fresh DesktopController, fresh WhisperProfile, and RAM-only WhisperStore.
func NewWhisperAppService(cfg WhisperServiceConfig) (*WhisperAppService, error) {
	dc := cfg.Controller
	if dc == nil {
		dc = NewDesktopController()
	}
	prof := cfg.Profile
	if prof == nil {
		var err error
		prof, err = NewWhisperProfile()
		if err != nil {
			return nil, err
		}
	}
	st := cfg.Store
	if st == nil {
		st = NewInMemoryWhisperStore()
	}
	name := strings.TrimSpace(cfg.DisplayName)
	if name == "" {
		name = strings.TrimSpace(st.DisplayName())
	}
	if name == "" {
		id := prof.Identity.IDHex
		if len(id) > 8 {
			id = id[:8]
		}
		name = "whisper-" + id
	}
	st.SetDisplayName(name)

	relay := strings.TrimRight(strings.TrimSpace(cfg.RelayURL), "/")
	if relay != "" {
		if err := validateSafeRemoteURL(relay, cfg.AllowLoopbackHTTP); err != nil {
			return nil, fmt.Errorf("invalid relayUrl: %w", err)
		}
	}

	var p2pNode *WhisperP2PNode
	if !cfg.DisableP2P {
		var err error
		p2pNode, err = NewWhisperP2PNode(WhisperP2PConfig{
			ListenAddr:   cfg.P2PListenAddr,
			Identity:     prof.Identity,
			MeshNode:     cfg.MeshNode,
			MeshListener: cfg.MeshListener,
		})
		if err != nil {
			return nil, fmt.Errorf("init whisper p2p node: %w", err)
		}
	}

	var syncEng *WhisperSyncEngine
	if rawSync := st.LoadSyncState(); len(rawSync) > 0 {
		if restored, err := RestoreSyncState(rawSync); err == nil {
			syncEng = restored
		}
	}
	if syncEng == nil {
		var rootSecret [32]byte
		if _, err := io.ReadFull(rand.Reader, rootSecret[:]); err != nil {
			if p2pNode != nil {
				_ = p2pNode.Close()
			}
			return nil, fmt.Errorf("generate sync root secret: %w", err)
		}
		devName := strings.TrimSpace(cfg.DeviceName)
		if devName == "" {
			devName = name + " (" + defaultDevicePlatform(cfg.DevicePlatform) + ")"
		}
		devID := "dev-" + newWhisperMsgID()[:12]
		var err error
		syncEng, err = NewWhisperSyncEngine(
			strings.ToLower(strings.TrimSpace(prof.Identity.IDHex)),
			devID,
			devName,
			defaultDevicePlatform(cfg.DevicePlatform),
			rootSecret[:],
		)
		zeroBytes(rootSecret[:])
		if err != nil {
			if p2pNode != nil {
				_ = p2pNode.Close()
			}
			return nil, fmt.Errorf("init whisper sync engine: %w", err)
		}
		if exported, err := syncEng.ExportSyncState(); err == nil {
			st.SaveSyncState(exported)
		}
	}

	svc := &WhisperAppService{
		DesktopController: dc,
		profile:           prof,
		store:             st,
		p2p:               p2pNode,
		displayName:       name,
		relayURL:          relay,
		burnSecret:        bytes.Clone(cfg.BurnSecret),
		requireVPN:        cfg.RequireVPN,
		allowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		sessions:          make(map[string]*WhisperRatchetSession),
		groupChannels:     make(map[string]*WhisperGroupChannel),
		syncEngine:        syncEng,
		subs:              make(map[chan WhisperEvent]struct{}),
		stopCh:            make(chan struct{}),
	}

	svc.rehydrateGroupsFromStore()
	if svc.p2p != nil {
		for _, c := range st.ListContacts() {
			if strings.TrimSpace(c.P2PAddr) != "" {
				svc.p2p.RegisterPeer(c.IDHex, c.P2PAddr)
			}
		}
		svc.p2p.OnFrame(svc.handleIncomingP2PFrame)
		svc.p2p.OnFileReceived(svc.handleIncomingP2PFile)
	}

	if cfg.PollInterval > 0 && relay != "" {
		svc.wg.Add(1)
		go svc.backgroundPollLoop(cfg.PollInterval)
	}
	return svc, nil
}

// Close stops background polling, closes the P2P node and sync engine, disconnects SSE subscribers,
// zeroes the store key, and closes the VPN controller.
func (s *WhisperAppService) Close() error {
	var dcErr error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()

		if s.p2p != nil {
			_ = s.p2p.Close()
		}

		s.syncMu.Lock()
		if s.syncEngine != nil {
			if exported, err := s.syncEngine.ExportSyncState(); err == nil && s.store != nil {
				s.store.SaveSyncState(exported)
				_ = s.store.Save()
			}
			s.syncEngine.Close()
		}
		s.syncMu.Unlock()

		s.subMu.Lock()
		for ch := range s.subs {
			delete(s.subs, ch)
			close(ch)
		}
		s.subMu.Unlock()

		if s.store != nil {
			s.store.Close()
		}
		if s.DesktopController != nil {
			dcErr = s.DesktopController.Close()
		}
	})
	return dcErr
}

// P2PNode returns the embedded direct PQ P2P transport node (or nil if disabled).
func (s *WhisperAppService) P2PNode() *WhisperP2PNode {
	return s.p2p
}

// P2PAddr returns the local direct P2P listener address (host:port), or "" if disabled.
func (s *WhisperAppService) P2PAddr() string {
	if s.p2p == nil {
		return ""
	}
	return s.p2p.Addr()
}

// SyncEngine returns the active WhisperSyncEngine.
func (s *WhisperAppService) SyncEngine() *WhisperSyncEngine {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	return s.syncEngine
}

// Profile returns the service's local WhisperProfile.
func (s *WhisperAppService) Profile() *WhisperProfile {
	return s.profile
}

// Store returns the underlying encrypted WhisperStore.
func (s *WhisperAppService) Store() *WhisperStore {
	return s.store
}

func (s *WhisperAppService) vpnConnected() bool {
	if s.DesktopController == nil {
		return false
	}
	vpn := s.DesktopController.currentVPN()
	return vpn != nil && vpn.alive.Load() && vpn.SOCKSAddr != ""
}

// httpClient routes dead-drop relay traffic strictly through the active DesktopController SOCKS5
// tunnel whenever Q-Veil VPN is connected, falling back to direct HTTPS/HTTP when disconnected
// (or failing closed when RequireVPN is true).
func (s *WhisperAppService) httpClient() (*http.Client, bool, error) {
	if s.DesktopController != nil {
		if vpn := s.DesktopController.currentVPN(); vpn != nil && vpn.alive.Load() && vpn.SOCKSAddr != "" {
			socksAddr := vpn.SOCKSAddr
			tr := &http.Transport{
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					return dialLocalSOCKS5(ctx, socksAddr, addr)
				},
				DisableKeepAlives: true,
			}
			return &http.Client{
				Transport: tr,
				Timeout:   15 * time.Second,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}, true, nil
		}
	}
	if s.requireVPN {
		return nil, false, errors.New("FAIL-CLOSED: Q-Veil VPN is required for Whisper relay traffic but is disconnected")
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, false, nil
}

func (s *WhisperAppService) resolveRelayURL(override string) (string, error) {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = s.relayURL
	}
	if raw == "" {
		return "", errors.New("relayUrl is required")
	}
	if err := validateSafeRemoteURL(raw, s.allowLoopbackHTTP); err != nil {
		return "", err
	}
	return strings.TrimRight(raw, "/"), nil
}

// SubscribeEvents registers a buffered subscriber channel for live WhisperEvent pushes.
func (s *WhisperAppService) SubscribeEvents() (<-chan WhisperEvent, func()) {
	ch := make(chan WhisperEvent, 64)
	s.subMu.Lock()
	select {
	case <-s.stopCh:
		s.subMu.Unlock()
		close(ch)
		return ch, func() {}
	default:
	}
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			s.subMu.Lock()
			if _, ok := s.subs[ch]; ok {
				delete(s.subs, ch)
				close(ch)
			}
			s.subMu.Unlock()
		})
	}
	return ch, unsub
}

func (s *WhisperAppService) publishEvent(ev WhisperEvent) {
	if ev.TimestampUnix == 0 {
		ev.TimestampUnix = time.Now().UTC().Unix()
	}
	s.subMu.Lock()
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	s.subMu.Unlock()
}

func (s *WhisperAppService) backgroundPollLoop(interval time.Duration) {
	defer s.wg.Done()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, _, _ = s.Poll(ctx, "")
			cancel()
		}
	}
}

func (s *WhisperAppService) burnHeaderForTag(tag string) string {
	if len(s.burnSecret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, s.burnSecret)
	mac.Write([]byte("whisper-burn:" + tag))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *WhisperAppService) dropEnvelope(ctx context.Context, relayURL, peerIDHex string, envBytes []byte) (string, bool, error) {
	cli, viaVPN, err := s.httpClient()
	if err != nil {
		return "", false, err
	}
	tag := WhisperMailboxTag(peerIDHex, time.Now().UTC().Format("2006-01-02"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, relayURL+"/v1/whisper/drop/"+tag, bytes.NewReader(envBytes))
	if err != nil {
		return "", viaVPN, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return "", viaVPN, fmt.Errorf("relay drop failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", viaVPN, fmt.Errorf("relay drop returned status %d", resp.StatusCode)
	}
	return tag, viaVPN, nil
}

func (s *WhisperAppService) fetchMailboxItems(ctx context.Context, cli *http.Client, relayURL, tag string) ([]deadDropItem, error) {
	endpoint := relayURL + "/v1/whisper/fetch/" + tag
	burnHdr := s.burnHeaderForTag(tag)
	if burnHdr != "" {
		endpoint += "?burn=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if burnHdr != "" {
		req.Header.Set("X-QVeil-Burn-Secret", burnHdr)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("relay fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay fetch returned status %d", resp.StatusCode)
	}
	var out struct {
		Messages []deadDropItem `json:"messages"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&out); err != nil {
		return nil, fmt.Errorf("invalid dead-drop response: %w", err)
	}
	return out.Messages, nil
}

func (s *WhisperAppService) getOrCreateInitiator(peerIDHex string, bundle *WhisperPreKeyBundle) (*WhisperRatchetSession, error) {
	peerID := strings.ToLower(strings.TrimSpace(peerIDHex))
	s.mu.Lock()
	if existing, ok := s.sessions[peerID]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.mu.Unlock()

	var targetBundle WhisperPreKeyBundle
	if c, ok := s.store.GetContact(peerID); ok {
		targetBundle = c.Bundle
	} else if bundle != nil {
		if err := VerifyPreKeyBundle(*bundle); err != nil {
			return nil, err
		}
		targetBundle = *bundle
	} else {
		return nil, errors.New("unknown peer: add peer PreKeyBundle contact first")
	}
	sess, err := NewWhisperInitiatorSession(s.profile, targetBundle)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if existing, ok := s.sessions[targetBundle.Identity.IDHex]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.sessions[targetBundle.Identity.IDHex] = sess
	s.mu.Unlock()
	return sess, nil
}

func (s *WhisperAppService) getOrCreateResponder(peerIDHex string) (*WhisperRatchetSession, error) {
	peerID := strings.ToLower(strings.TrimSpace(peerIDHex))
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.sessions[peerID]; ok {
		return existing, nil
	}
	sess, err := NewWhisperResponderSession(s.profile, peerID)
	if err != nil {
		return nil, err
	}
	s.sessions[peerID] = sess
	return sess, nil
}

func (s *WhisperAppService) sessionSnapshot() []struct {
	peerID string
	sess   *WhisperRatchetSession
} {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]struct {
		peerID string
		sess   *WhisperRatchetSession
	}, 0, len(s.sessions))
	for id, sess := range s.sessions {
		out = append(out, struct {
			peerID string
			sess   *WhisperRatchetSession
		}{peerID: id, sess: sess})
	}
	return out
}

func decodeWhisperPayload(pt []byte, fallbackID string, nowUnix int64) (id, body, replyToID, attRoot, attName string, ts, expiresAt int64) {
	var wire whisperWirePayload
	if err := json.Unmarshal(pt, &wire); err == nil && wire.V == 2 {
		id = wire.ID
		if id == "" {
			id = fallbackID
		}
		body = wire.Body
		replyToID = strings.TrimSpace(wire.ReplyToID)
		attRoot = wire.AttachmentRootHex
		attName = wire.AttachmentName
		ts = wire.TimestampUnix
		if ts <= 0 {
			ts = nowUnix
		}
		if wire.ExpiresInSeconds > 0 {
			expiresAt = nowUnix + wire.ExpiresInSeconds
		}
		return id, body, replyToID, attRoot, attName, ts, expiresAt
	}
	return fallbackID, string(pt), "", "", "", nowUnix, 0
}

func newWhisperMsgID() string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return hex.EncodeToString(b[:])
}

// Poll fetches incoming envelopes from the dead-drop relay (today and yesterday UTC tags),
// handles out-of-order delivery across/within epochs, persists decrypted messages in WhisperStore,
// and broadcasts live SSE events.
func (s *WhisperAppService) Poll(ctx context.Context, relayOverride string) ([]WhisperMessageRecord, bool, error) {
	s.pollMu.Lock()
	defer s.pollMu.Unlock()

	relayURL, err := s.resolveRelayURL(relayOverride)
	if err != nil {
		return nil, false, err
	}
	cli, viaVPN, err := s.httpClient()
	if err != nil {
		return nil, false, err
	}

	now := time.Now().UTC()
	tags := []string{
		WhisperMailboxTag(s.profile.Identity.IDHex, now.Add(-24*time.Hour).Format("2006-01-02")),
		WhisperMailboxTag(s.profile.Identity.IDHex, now.Format("2006-01-02")),
	}
	type pendingItem struct {
		itemID string
		env    WhisperEnvelope
	}
	seenInBatch := make(map[string]struct{})
	var pending []pendingItem
	var lastFetchErr error
	anyOK := false

	for _, tag := range tags {
		items, fErr := s.fetchMailboxItems(ctx, cli, relayURL, tag)
		if fErr != nil {
			lastFetchErr = fErr
			continue
		}
		anyOK = true
		for _, it := range items {
			if it.ID != "" {
				if s.store.HasSeenDeadDropID(it.ID) {
					continue
				}
				if _, dup := seenInBatch[it.ID]; dup {
					continue
				}
				seenInBatch[it.ID] = struct{}{}
			}
			var env WhisperEnvelope
			if json.Unmarshal(it.Envelope, &env) != nil {
				continue
			}
			pending = append(pending, pendingItem{itemID: it.ID, env: env})
		}
	}
	if !anyOK && lastFetchErr != nil {
		return nil, viaVPN, lastFetchErr
	}

	// Sort by (epoch, msgNum) with KEM ratchet headers first so out-of-order batches
	// initialize/advance epochs before dependent chain messages are decrypted.
	sort.SliceStable(pending, func(i, j int) bool {
		if pending[i].env.Epoch != pending[j].env.Epoch {
			return pending[i].env.Epoch < pending[j].env.Epoch
		}
		if pending[i].env.MsgNum != pending[j].env.MsgNum {
			return pending[i].env.MsgNum < pending[j].env.MsgNum
		}
		return (pending[i].env.KEMCT != nil) && (pending[j].env.KEMCT == nil)
	})

	received := make([]WhisperMessageRecord, 0, len(pending))
	storeDirty := false
	nowUnix := now.Unix()

	for pass := 0; pass < len(pending); pass++ {
		progressed := false
		remaining := pending[:0]
		for _, p := range pending {
			var peerID string
			var pt []byte
			var dErr error

			if p.env.SenderPub != nil && p.env.SenderPub.IDHex != "" {
				candidateID := strings.ToLower(strings.TrimSpace(p.env.SenderPub.IDHex))
				if p.env.SenderPub.Role != "whisper_user" || candidateID == strings.ToLower(s.profile.Identity.IDHex) {
					continue
				}
				sess, sErr := s.getOrCreateResponder(candidateID)
				if sErr != nil {
					continue
				}
				pt, dErr = sess.Decrypt(&p.env)
				if dErr == nil {
					peerID = candidateID
				}
			} else {
				// Non-ratchet envelope without SenderPub: try active sessions (failed AEAD never mutates session state).
				for _, entry := range s.sessionSnapshot() {
					candPT, candErr := entry.sess.Decrypt(&p.env)
					if candErr == nil {
						pt = candPT
						peerID = entry.peerID
						dErr = nil
						break
					}
					dErr = candErr
				}
			}

			if dErr != nil || peerID == "" {
				remaining = append(remaining, p)
				continue
			}

			progressed = true
			fallbackID := p.itemID
			if fallbackID == "" {
				fallbackID = newWhisperMsgID()
			}
			msgID, body, replyToID, attRoot, attName, ts, expiresAt := decodeWhisperPayload(pt, fallbackID, nowUnix)
			rec := WhisperMessageRecord{
				ID:                msgID,
				PeerIDHex:         peerID,
				SenderIDHex:       peerID,
				Direction:         "in",
				Body:              body,
				ReplyToID:         replyToID,
				AttachmentRootHex: attRoot,
				AttachmentName:    attName,
				Epoch:             p.env.Epoch,
				MsgNum:            p.env.MsgNum,
				TimestampUnix:     ts,
				ExpiresAtUnix:     expiresAt,
				DeliveryState:     "delivered",
				Transport:         WhisperP2PStatusRelay,
			}
			if p.itemID != "" {
				s.store.MarkDeadDropIDSeen(p.itemID, now)
				storeDirty = true
			}
			if rec.ExpiresAtUnix > 0 && nowUnix >= rec.ExpiresAtUnix {
				continue
			}
			if err := s.store.AppendMessage(rec); err == nil {
				storeDirty = true
				received = append(received, rec)
				recCopy := rec
				s.publishEvent(WhisperEvent{
					Type:          "message",
					PeerIDHex:     peerID,
					Message:       &recCopy,
					TimestampUnix: nowUnix,
				})
			}
		}
		pending = remaining
		if len(pending) == 0 || !progressed {
			break
		}
	}

	if pruned := s.store.PruneExpired(now); pruned > 0 {
		storeDirty = true
		s.publishEvent(WhisperEvent{
			Type:          "pruned",
			PrunedCount:   pruned,
			TimestampUnix: nowUnix,
		})
	}
	if storeDirty {
		if err := s.store.Save(); err != nil {
			return received, viaVPN, err
		}
	}
	return received, viaVPN, nil
}

// Handler returns the standalone loopback HTTP JSON + SSE handler for Q-Veil Whisper v2
// and mounts DesktopController's VPN control endpoints (/api/status, /api/connect,
// /api/disconnect, /api/rekey, /api/audit).
func (s *WhisperAppService) Handler() http.Handler {
	mux := http.NewServeMux()
	dcHandler := s.DesktopController.Handler()

	// Mount DesktopController VPN Shield routes directly (reusing its CSRF & control logic).
	for _, route := range []string{"/api/status", "/api/connect", "/api/disconnect", "/api/rekey", "/api/audit"} {
		mux.Handle(route, dcHandler)
	}

	mux.HandleFunc("/api/whisper/profile", s.handleProfile)
	mux.HandleFunc("/api/whisper/contacts", s.handleContacts)
	mux.HandleFunc("/api/whisper/contacts/verify", s.handleContactVerify)
	mux.HandleFunc("/api/whisper/messages", s.handleMessages)
	mux.HandleFunc("/api/whisper/send", s.handleSend)
	mux.HandleFunc("/api/whisper/poll", s.handlePoll)
	mux.HandleFunc("/api/whisper/events", s.handleEvents)

	// Wave 102B: P2P, Groups, Rich Messaging, Media, Search & Multi-Device Sync
	mux.HandleFunc("/api/whisper/p2p/status", s.handleP2PStatus)
	mux.HandleFunc("/api/whisper/groups", s.handleGroups)
	mux.HandleFunc("/api/whisper/groups/send", s.handleGroupSend)
	mux.HandleFunc("/api/whisper/react", s.handleReact)
	mux.HandleFunc("/api/whisper/edit", s.handleEdit)
	mux.HandleFunc("/api/whisper/delete", s.handleDelete)
	mux.HandleFunc("/api/whisper/typing", s.handleTyping)
	mux.HandleFunc("/api/whisper/read", s.handleRead)
	mux.HandleFunc("/api/whisper/upload", s.handleUpload)
	mux.HandleFunc("/api/whisper/media/", s.handleMedia)
	mux.HandleFunc("/api/whisper/search", s.handleSearch)
	mux.HandleFunc("/api/whisper/devices", s.handleDevices)
	mux.HandleFunc("/api/whisper/devices/link", s.handleDevicesLink)
	mux.HandleFunc("/api/whisper/devices/redeem", s.handleDevicesRedeem)
	mux.HandleFunc("/api/whisper/devices/revoke", s.handleDevicesRevoke)

	// Strict loopback Host-header & anti-framing guard matching DesktopController.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.ToLower(host), "[]")
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "forbidden host (DNS rebinding blocked)", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *WhisperAppService) handleProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// Deliberately never includes csrfToken / authToken in the profile response.
	_ = json.NewEncoder(w).Encode(map[string]any{
		"idHex":        s.profile.Identity.IDHex,
		"displayName":  s.displayName,
		"p2pAddr":      s.P2PAddr(),
		"bundle":       s.profile.Bundle,
		"mailboxTag":   WhisperMailboxTag(s.profile.Identity.IDHex, time.Now().UTC().Format("2006-01-02")),
		"vpnConnected": s.vpnConnected(),
		"requireVpn":   s.requireVPN,
	})
}

func (s *WhisperAppService) handleContacts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"contacts": s.store.ListContacts()})

	case http.MethodPost:
		if !s.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			DisplayName string              `json:"displayName"`
			P2PAddr     string              `json:"p2pAddr,omitempty"`
			Bundle      WhisperPreKeyBundle `json:"bundle"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := VerifyPreKeyBundle(req.Bundle); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		peerID := strings.ToLower(strings.TrimSpace(req.Bundle.Identity.IDHex))
		if peerID == strings.ToLower(s.profile.Identity.IDHex) {
			http.Error(w, "cannot add local identity as contact", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			short := peerID
			if len(short) > 8 {
				short = short[:8]
			}
			name = "peer-" + short
		}
		p2pAddr := strings.TrimSpace(req.P2PAddr)
		verified := false
		if existing, ok := s.store.GetContact(peerID); ok {
			if existing.Verified && existing.Bundle.IssuedUnix == req.Bundle.IssuedUnix {
				verified = true
			}
			if p2pAddr == "" {
				p2pAddr = existing.P2PAddr
			}
		}
		contact := WhisperContact{
			IDHex:        peerID,
			DisplayName:  name,
			P2PAddr:      p2pAddr,
			Bundle:       req.Bundle,
			SafetyNumber: ComputeSafetyNumber(s.profile.Identity.IDHex, peerID),
			Verified:     verified,
			AddedAtUnix:  time.Now().UTC().Unix(),
		}
		if err := s.store.UpsertContact(contact); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if s.p2p != nil && p2pAddr != "" {
			s.p2p.RegisterPeer(peerID, p2pAddr)
		}
		s.emitSyncDelta(SyncDeltaContactUpsert, contact)
		if err := s.store.Save(); err != nil {
			http.Error(w, "failed to persist encrypted store: "+err.Error(), http.StatusInternalServerError)
			return
		}
		cCopy := cloneWhisperContact(contact)
		s.publishEvent(WhisperEvent{
			Type:      "contact",
			PeerIDHex: peerID,
			Contact:   &cCopy,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(contact)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *WhisperAppService) handleContactVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		Verified  *bool  `json:"verified"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	verified := true
	if req.Verified != nil {
		verified = *req.Verified
	}
	updated, err := s.store.SetContactVerified(req.PeerIDHex, verified)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if err := s.store.Save(); err != nil {
		http.Error(w, "failed to persist encrypted store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	cCopy := cloneWhisperContact(updated)
	s.publishEvent(WhisperEvent{
		Type:      "contact_verified",
		PeerIDHex: updated.IDHex,
		Contact:   &cCopy,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(updated)
}

func (s *WhisperAppService) handleMessages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("peer")))
	if peer == "" {
		http.Error(w, "peer query parameter is required", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	msgs, pruned := s.store.Messages(peer, now)
	if pruned > 0 {
		_ = s.store.Save()
		s.publishEvent(WhisperEvent{
			Type:          "pruned",
			PrunedCount:   pruned,
			TimestampUnix: now.Unix(),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"peerIdHex": peer,
		"messages":  msgs,
		"pruned":    pruned,
	})
}

func (s *WhisperAppService) handleSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		PeerIDHex         string               `json:"peerIdHex"`
		PeerBundle        *WhisperPreKeyBundle `json:"peerBundle,omitempty"`
		Body              string               `json:"body"`
		Message           string               `json:"message,omitempty"`
		ReplyToID         string               `json:"replyToId,omitempty"`
		AttachmentRootHex string               `json:"attachmentRootHex,omitempty"`
		AttachmentName    string               `json:"attachmentName,omitempty"`
		Ratchet           bool                 `json:"ratchet"`
		ExpiresInSeconds  int64                `json:"expiresInSeconds,omitempty"`
		RelayURL          string               `json:"relayUrl,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	peerID := strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	if peerID == "" && req.PeerBundle != nil {
		peerID = strings.ToLower(strings.TrimSpace(req.PeerBundle.Identity.IDHex))
	}
	if peerID == "" {
		http.Error(w, "peerIdHex is required", http.StatusBadRequest)
		return
	}
	if req.ExpiresInSeconds < 0 {
		http.Error(w, "expiresInSeconds cannot be negative", http.StatusBadRequest)
		return
	}
	body := req.Body
	if body == "" {
		body = req.Message
	}
	sess, err := s.getOrCreateInitiator(peerID, req.PeerBundle)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	now := time.Now().UTC().Unix()
	msgID := newWhisperMsgID()
	wire := whisperWirePayload{
		V:                 2,
		ID:                msgID,
		Body:              body,
		ReplyToID:         strings.TrimSpace(req.ReplyToID),
		AttachmentRootHex: strings.TrimSpace(req.AttachmentRootHex),
		AttachmentName:    strings.TrimSpace(req.AttachmentName),
		TimestampUnix:     now,
		ExpiresInSeconds:  req.ExpiresInSeconds,
	}
	wireBytes, err := json.Marshal(wire)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(wireBytes) > WhisperMaxPlaintext {
		http.Error(w, fmt.Sprintf("encoded message %d exceeds uniform cell limit %d", len(wireBytes), WhisperMaxPlaintext), http.StatusBadRequest)
		return
	}

	env, err := sess.Encrypt(wireBytes, req.Ratchet)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Wave 102B: Try direct P2P first when peer has a registered P2PAddr, seamlessly falling back to relay.
	transport := WhisperP2PStatusRelay
	var tag string
	var viaVPN bool
	sentViaP2P := false

	if s.p2p != nil {
		if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
			s.p2p.RegisterPeer(peerID, contact.P2PAddr)
			p2pErr := s.p2p.SendFrame(r.Context(), peerID, WhisperP2PFrame{
				Type:      WhisperFrameMsg,
				TargetID:  peerID,
				MsgID:     msgID,
				ReplyToID: wire.ReplyToID,
				Envelope:  env,
				Timestamp: now * 1000,
			})
			if p2pErr == nil {
				sentViaP2P = true
				transport = s.p2p.PeerStatus(peerID)
				if transport == WhisperP2PStatusRelay {
					transport = WhisperP2PStatusDirect
				}
			} else if !errors.Is(p2pErr, ErrWhisperP2PFallback) {
				http.Error(w, p2pErr.Error(), http.StatusBadGateway)
				return
			}
		}
	}

	if !sentViaP2P {
		relayURL, rErr := s.resolveRelayURL(req.RelayURL)
		if rErr != nil {
			http.Error(w, rErr.Error(), http.StatusBadRequest)
			return
		}
		envBytes, mErr := json.Marshal(env)
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		tag, viaVPN, err = s.dropEnvelope(r.Context(), relayURL, peerID, envBytes)
		if err != nil {
			status := http.StatusBadGateway
			if s.requireVPN && !s.vpnConnected() {
				status = http.StatusServiceUnavailable
			}
			http.Error(w, err.Error(), status)
			return
		}
		transport = WhisperP2PStatusRelay
	}

	var expiresAt int64
	if req.ExpiresInSeconds > 0 {
		expiresAt = now + req.ExpiresInSeconds
	}
	rec := WhisperMessageRecord{
		ID:                msgID,
		PeerIDHex:         peerID,
		SenderIDHex:       strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex)),
		Direction:         "out",
		Body:              body,
		ReplyToID:         wire.ReplyToID,
		AttachmentRootHex: wire.AttachmentRootHex,
		AttachmentName:    wire.AttachmentName,
		Epoch:             env.Epoch,
		MsgNum:            env.MsgNum,
		TimestampUnix:     now,
		ExpiresAtUnix:     expiresAt,
		DeliveryState:     "sent",
		Transport:         transport,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
	if err := s.store.Save(); err != nil {
		http.Error(w, "failed to persist encrypted store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recCopy := rec
	s.publishEvent(WhisperEvent{
		Type:          "message",
		PeerIDHex:     peerID,
		Message:       &recCopy,
		TimestampUnix: now,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":       rec,
		"mailboxTag":    tag,
		"viaVpn":        viaVPN,
		"transport":     transport,
		"deliveryState": rec.DeliveryState,
		"epoch":         env.Epoch,
		"msgNum":        env.MsgNum,
	})
}

func (s *WhisperAppService) handlePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		RelayURL string `json:"relayUrl,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	msgs, viaVPN, err := s.Poll(r.Context(), req.RelayURL)
	if err != nil {
		status := http.StatusBadGateway
		if s.requireVPN && !s.vpnConnected() {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"messages": msgs,
		"count":    len(msgs),
		"viaVpn":   viaVPN,
	})
}

func (s *WhisperAppService) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, unsub := s.SubscribeEvents()
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	writeEvent := func(ev WhisperEvent) bool {
		raw, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, raw); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	lastVPN := s.vpnConnected()
	if !writeEvent(WhisperEvent{
		Type:          "vpn_status",
		VPNConnected:  &lastVPN,
		TimestampUnix: time.Now().UTC().Unix(),
	}) {
		return
	}

	vpnTicker := time.NewTicker(5 * time.Second)
	defer vpnTicker.Stop()
	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if !writeEvent(ev) {
				return
			}
		case <-vpnTicker.C:
			cur := s.vpnConnected()
			if cur != lastVPN {
				lastVPN = cur
				if !writeEvent(WhisperEvent{
					Type:          "vpn_status",
					VPNConnected:  &cur,
					TimestampUnix: time.Now().UTC().Unix(),
				}) {
					return
				}
			}
		case <-keepAlive.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}


// ============================================================================
// WAVE 102B: P2P FRAME HANDLERS, GROUPS, RICH MESSAGING, MEDIA & SYNC ENDPOINTS
// ============================================================================

func (s *WhisperAppService) rehydrateGroupsFromStore() {
	if s.store == nil {
		return
	}
	for _, g := range s.store.ListGroups() {
		if g.GroupKeyHex == "" {
			continue
		}
		keyBytes, err := hex.DecodeString(g.GroupKeyHex)
		if err != nil || len(keyBytes) != 32 {
			continue
		}
		var key [32]byte
		copy(key[:], keyBytes)
		members := make(map[string]bool, len(g.Members))
		for _, m := range g.Members {
			id := strings.ToLower(strings.TrimSpace(m))
			if id != "" {
				members[id] = true
			}
		}
		epoch := g.Epoch
		if epoch == 0 {
			epoch = 1
		}
		s.groupMu.Lock()
		s.groupChannels[g.GroupID] = &WhisperGroupChannel{
			GroupID:    g.GroupID,
			Epoch:      epoch,
			GroupKey:   key,
			Members:    members,
			lastMsgNum: make(map[string]uint64),
		}
		s.groupMu.Unlock()
	}
}

func (s *WhisperAppService) persistSyncStateLocked() {
	if s.syncEngine == nil || s.store == nil {
		return
	}
	if exported, err := s.syncEngine.ExportSyncState(); err == nil {
		s.store.SaveSyncState(exported)
	}
}

// emitSyncDelta seals an encrypted WhisperSyncDelta for linked devices and best-effort posts
// it to the opaque sync mailbox on the relay when configured.
func (s *WhisperAppService) emitSyncDelta(kind string, payload any) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return
	}
	s.syncMu.Lock()
	if s.syncEngine == nil {
		s.syncMu.Unlock()
		return
	}
	sealed, err := s.syncEngine.SealDelta(WhisperSyncDelta{
		Kind:    kind,
		Payload: rawPayload,
	})
	mailboxID := s.syncEngine.SyncMailboxID()
	s.persistSyncStateLocked()
	s.syncMu.Unlock()
	if err != nil || len(sealed) == 0 {
		return
	}

	// Best-effort async push to opaque sync dead-drop mailbox when relay is configured and VPN posture permits.
	if s.relayURL == "" || (s.requireVPN && !s.vpnConnected()) {
		return
	}
	relayURL := s.relayURL
	sealedCopy := bytes.Clone(sealed)
	go func() {
		cli, _, cErr := s.httpClient()
		if cErr != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		body, _ := json.Marshal(map[string]any{
			"v":      1,
			"delta":  base64.RawURLEncoding.EncodeToString(sealedCopy),
			"kind":   "sync_delta",
			"sentAt": time.Now().UTC().Unix(),
		})
		req, rErr := http.NewRequestWithContext(ctx, http.MethodPost, relayURL+"/v1/whisper/drop/"+mailboxID, bytes.NewReader(body))
		if rErr != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, dErr := cli.Do(req)
		if dErr == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

func (s *WhisperAppService) resolveThreadTargets(threadID string) (isGroup bool, groupMembers []string) {
	if g, ok := s.store.GetGroup(threadID); ok {
		return true, g.Members
	}
	return false, nil
}

func (s *WhisperAppService) fanOutControlFrame(ctx context.Context, threadID string, frame WhisperP2PFrame) {
	if s.p2p == nil {
		return
	}
	isGroup, members := s.resolveThreadTargets(threadID)
	if isGroup {
		frame.TargetID = threadID
		_ = s.p2p.SendGroupFrame(ctx, members, frame)
		return
	}
	peerID := strings.ToLower(strings.TrimSpace(threadID))
	if peerID == "" {
		return
	}
	if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
		s.p2p.RegisterPeer(peerID, contact.P2PAddr)
		frame.TargetID = peerID
		_ = s.p2p.SendFrame(ctx, peerID, frame)
	}
}

func (s *WhisperAppService) handleIncomingP2PFrame(peerID string, frame WhisperP2PFrame) {
	peerID = strings.ToLower(strings.TrimSpace(peerID))
	now := time.Now().UTC()
	nowUnix := now.Unix()
	transport := WhisperP2PStatusDirect
	if s.p2p != nil {
		if st := s.p2p.PeerStatus(peerID); st != WhisperP2PStatusRelay {
			transport = st
		}
	}

	switch frame.Type {
	case WhisperFrameMsg:
		if frame.Envelope == nil {
			return
		}
		sess, err := s.getOrCreateResponder(peerID)
		if err != nil {
			return
		}
		pt, err := sess.Decrypt(frame.Envelope)
		if err != nil {
			// Fallback: try existing session in case we initiated first.
			s.mu.Lock()
			existing := s.sessions[peerID]
			s.mu.Unlock()
			if existing != nil && existing != sess {
				pt, err = existing.Decrypt(frame.Envelope)
			}
			if err != nil {
				return
			}
		}
		fallbackID := frame.MsgID
		if fallbackID == "" {
			fallbackID = newWhisperMsgID()
		}
		msgID, body, replyToID, attRoot, attName, ts, expiresAt := decodeWhisperPayload(pt, fallbackID, nowUnix)
		if replyToID == "" {
			replyToID = strings.TrimSpace(frame.ReplyToID)
		}
		rec := WhisperMessageRecord{
			ID:                msgID,
			PeerIDHex:         peerID,
			SenderIDHex:       peerID,
			Direction:         "in",
			Body:              body,
			ReplyToID:         replyToID,
			AttachmentRootHex: attRoot,
			AttachmentName:    attName,
			Epoch:             frame.Envelope.Epoch,
			MsgNum:            frame.Envelope.MsgNum,
			TimestampUnix:     ts,
			ExpiresAtUnix:     expiresAt,
			DeliveryState:     "delivered",
			Transport:         transport,
		}
		if rec.ExpiresAtUnix > 0 && nowUnix >= rec.ExpiresAtUnix {
			return
		}
		if err := s.store.AppendMessage(rec); err != nil {
			return
		}
		s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
		_ = s.store.Save()
		recCopy := rec
		s.publishEvent(WhisperEvent{
			Type:          "message",
			PeerIDHex:     peerID,
			Message:       &recCopy,
			TimestampUnix: nowUnix,
		})
		// Auto-acknowledge delivery over P2P.
		if s.p2p != nil {
			go func(target, id string) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = s.p2p.SendFrame(ctx, target, WhisperP2PFrame{
					Type:        WhisperFrameReceipt,
					TargetID:    target,
					MsgID:       id,
					ReceiptKind: "delivered",
				})
			}(peerID, rec.ID)
		}

	case WhisperFrameGroupMsg:
		if frame.GroupMsg == nil && strings.TrimSpace(frame.Body) != "" {
			var inv whisperGroupInvitePayload
			if err := json.Unmarshal([]byte(frame.Body), &inv); err == nil && inv.Kind == "group_invite" && inv.GroupID != "" {
				keyBytes, kErr := hex.DecodeString(inv.GroupKeyHex)
				if kErr != nil || len(keyBytes) != 32 {
					return
				}
				var key [32]byte
				copy(key[:], keyBytes)
				members := make(map[string]bool, len(inv.Members))
				normMembers := make([]string, 0, len(inv.Members))
				for _, m := range inv.Members {
					id := strings.ToLower(strings.TrimSpace(m))
					if id != "" && !members[id] {
						members[id] = true
						normMembers = append(normMembers, id)
					}
				}
				epoch := inv.Epoch
				if epoch == 0 {
					epoch = 1
				}
				s.groupMu.Lock()
				s.groupChannels[inv.GroupID] = &WhisperGroupChannel{
					GroupID:    inv.GroupID,
					Epoch:      epoch,
					GroupKey:   key,
					Members:    members,
					lastMsgNum: make(map[string]uint64),
				}
				s.groupMu.Unlock()
				rec := WhisperGroupRecord{
					GroupID:     inv.GroupID,
					Name:        inv.Name,
					Members:     normMembers,
					CreatedAt:   inv.CreatedAt,
					Epoch:       epoch,
					GroupKeyHex: inv.GroupKeyHex,
				}
				if err := s.store.UpsertGroup(rec); err == nil {
					s.emitSyncDelta(SyncDeltaGroupUpsert, rec)
					_ = s.store.Save()
					gCopy := cloneWhisperGroup(rec)
					s.publishEvent(WhisperEvent{
						Type:          "group",
						GroupID:       rec.GroupID,
						Group:         &gCopy,
						TimestampUnix: nowUnix,
					})
				}
			}
			return
		}
		if frame.GroupMsg == nil {
			return
		}
		s.groupMu.Lock()
		grp := s.groupChannels[frame.GroupMsg.GroupID]
		s.groupMu.Unlock()
		if grp == nil {
			return
		}
		pt, err := grp.OpenGroupMessage(peerID, frame.GroupMsg.Epoch, frame.GroupMsg.MsgNum, frame.GroupMsg.Nonce, frame.GroupMsg.Ciphertext)
		if err != nil {
			return
		}
		fallbackID := frame.MsgID
		if fallbackID == "" {
			fallbackID = newWhisperMsgID()
		}
		msgID, body, replyToID, attRoot, attName, ts, expiresAt := decodeWhisperPayload(pt, fallbackID, nowUnix)
		if replyToID == "" {
			replyToID = strings.TrimSpace(frame.ReplyToID)
		}
		rec := WhisperMessageRecord{
			ID:                msgID,
			PeerIDHex:         strings.ToLower(strings.TrimSpace(frame.GroupMsg.GroupID)),
			SenderIDHex:       peerID,
			Direction:         "in",
			Body:              body,
			ReplyToID:         replyToID,
			AttachmentRootHex: attRoot,
			AttachmentName:    attName,
			Epoch:             frame.GroupMsg.Epoch,
			MsgNum:            frame.GroupMsg.MsgNum,
			TimestampUnix:     ts,
			ExpiresAtUnix:     expiresAt,
			DeliveryState:     "delivered",
			Transport:         transport,
		}
		if err := s.store.AppendMessage(rec); err != nil {
			return
		}
		s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
		_ = s.store.Save()
		recCopy := rec
		s.publishEvent(WhisperEvent{
			Type:          "message",
			PeerIDHex:     rec.PeerIDHex,
			GroupID:       frame.GroupMsg.GroupID,
			Message:       &recCopy,
			TimestampUnix: nowUnix,
		})

	case WhisperFrameTyping:
		threadID := peerID
		if frame.TargetID != "" && frame.TargetID != strings.ToLower(s.profile.Identity.IDHex) {
			if _, ok := s.store.GetGroup(frame.TargetID); ok {
				threadID = frame.TargetID
			}
		}
		s.publishEvent(WhisperEvent{
			Type:          "typing",
			PeerIDHex:     peerID,
			GroupID:       threadID,
			TimestampUnix: nowUnix,
		})

	case WhisperFrameReceipt:
		kind := strings.ToLower(strings.TrimSpace(frame.ReceiptKind))
		if kind != "delivered" && kind != "read" {
			return
		}
		if frame.MsgID != "" {
			if updated, ok := s.store.SetDeliveryState(peerID, frame.MsgID, kind); ok {
				_ = s.store.Save()
				uCopy := updated
				s.publishEvent(WhisperEvent{
					Type:          "receipt",
					PeerIDHex:     peerID,
					MsgID:         frame.MsgID,
					ReceiptKind:   kind,
					Message:       &uCopy,
					TimestampUnix: nowUnix,
				})
			}
		} else if kind == "read" {
			if s.store.MarkThreadRead(peerID, "") > 0 {
				_ = s.store.Save()
				s.publishEvent(WhisperEvent{
					Type:          "receipt",
					PeerIDHex:     peerID,
					ReceiptKind:   "read",
					TimestampUnix: nowUnix,
				})
			}
		}

	case WhisperFrameReact:
		threadID := peerID
		if frame.TargetID != "" {
			if _, ok := s.store.GetGroup(frame.TargetID); ok {
				threadID = frame.TargetID
			}
		}
		if updated, ok := s.store.ToggleReaction(threadID, frame.MsgID, frame.Emoji, peerID); ok {
			s.emitSyncDelta(SyncDeltaReaction, map[string]any{
				"threadId": threadID, "msgId": frame.MsgID, "emoji": frame.Emoji, "senderId": peerID,
			})
			_ = s.store.Save()
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "reaction",
				PeerIDHex:     threadID,
				MsgID:         frame.MsgID,
				Emoji:         frame.Emoji,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
		}

	case WhisperFrameEdit:
		threadID := peerID
		if frame.TargetID != "" {
			if _, ok := s.store.GetGroup(frame.TargetID); ok {
				threadID = frame.TargetID
			}
		}
		existing, ok := s.store.GetMessage(threadID, frame.MsgID)
		if !ok || existing.Direction != "in" || (existing.SenderIDHex != "" && existing.SenderIDHex != peerID) {
			return
		}
		if updated, ok := s.store.EditMessage(threadID, frame.MsgID, frame.Body, nowUnix); ok {
			s.emitSyncDelta(SyncDeltaMessageEdit, updated)
			_ = s.store.Save()
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "edit",
				PeerIDHex:     threadID,
				MsgID:         frame.MsgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
		}

	case WhisperFrameDelete:
		threadID := peerID
		if frame.TargetID != "" {
			if _, ok := s.store.GetGroup(frame.TargetID); ok {
				threadID = frame.TargetID
			}
		}
		existing, ok := s.store.GetMessage(threadID, frame.MsgID)
		if !ok || existing.Direction != "in" || (existing.SenderIDHex != "" && existing.SenderIDHex != peerID) {
			return
		}
		if updated, ok := s.store.DeleteMessage(threadID, frame.MsgID); ok {
			s.emitSyncDelta(SyncDeltaMessageDelete, map[string]any{"threadId": threadID, "msgId": frame.MsgID})
			_ = s.store.Save()
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "delete",
				PeerIDHex:     threadID,
				MsgID:         frame.MsgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
		}
	}
}

func (s *WhisperAppService) handleIncomingP2PFile(peerID string, meta WhisperP2PFileMeta, data []byte) {
	peerID = strings.ToLower(strings.TrimSpace(peerID))
	nowUnix := time.Now().UTC().Unix()
	transport := WhisperP2PStatusDirect
	if s.p2p != nil {
		if st := s.p2p.PeerStatus(peerID); st != WhisperP2PStatusRelay {
			transport = st
		}
	}
	fullAtt := WhisperAttachment{
		FileID:        meta.FileID,
		Name:          meta.Name,
		MimeType:      meta.MimeType,
		Size:          meta.Size,
		MerkleRootHex: meta.MerkleRootHex,
		DataB64:       base64.StdEncoding.EncodeToString(data),
	}
	s.store.PutMedia(fullAtt)

	msgID := meta.MsgID
	if msgID == "" {
		msgID = newWhisperMsgID()
	}
	msgAtt := &WhisperAttachment{
		FileID:        meta.FileID,
		Name:          meta.Name,
		MimeType:      meta.MimeType,
		Size:          meta.Size,
		MerkleRootHex: meta.MerkleRootHex,
	}
	rec := WhisperMessageRecord{
		ID:                msgID,
		PeerIDHex:         peerID,
		SenderIDHex:       peerID,
		Direction:         "in",
		Body:              meta.Name,
		AttachmentRootHex: meta.MerkleRootHex,
		AttachmentName:    meta.Name,
		TimestampUnix:     nowUnix,
		DeliveryState:     "delivered",
		Transport:         transport,
		Attachment:        msgAtt,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		return
	}
	s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
	_ = s.store.Save()
	recCopy := rec
	s.publishEvent(WhisperEvent{
		Type:          "message",
		PeerIDHex:     peerID,
		Message:       &recCopy,
		TimestampUnix: nowUnix,
	})
}

func (s *WhisperAppService) handleP2PStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	contacts := s.store.ListContacts()
	contactStatus := make(map[string]map[string]any, len(contacts))
	for _, c := range contacts {
		st := WhisperP2PStatusRelay
		if s.p2p != nil {
			st = s.p2p.PeerStatus(c.IDHex)
		}
		contactStatus[c.IDHex] = map[string]any{
			"status":  st,
			"p2pAddr": c.P2PAddr,
		}
	}
	peerID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
	if s.p2p != nil {
		peerID = s.p2p.PeerID()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"p2pAddr":  s.P2PAddr(),
		"peerId":   peerID,
		"contacts": contactStatus,
	})
}

func (s *WhisperAppService) handleGroups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"groups": s.store.ListGroups()})

	case http.MethodPost:
		if !s.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			GroupID string   `json:"groupId,omitempty"`
			Name    string   `json:"name"`
			Members []string `json:"members"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			http.Error(w, "group name is required", http.StatusBadRequest)
			return
		}
		selfID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
		seen := map[string]bool{selfID: true}
		members := []string{selfID}
		for _, m := range req.Members {
			id := strings.ToLower(strings.TrimSpace(m))
			if id != "" && !seen[id] {
				seen[id] = true
				members = append(members, id)
			}
		}
		groupID := strings.TrimSpace(req.GroupID)
		if groupID == "" {
			groupID = "grp-" + newWhisperMsgID()[:12]
		}
		grp, err := NewWhisperGroupChannel(groupID, members)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		nowUnix := time.Now().UTC().Unix()
		rec := WhisperGroupRecord{
			GroupID:     groupID,
			Name:        name,
			Members:     members,
			CreatedAt:   nowUnix,
			Epoch:       grp.Epoch,
			GroupKeyHex: hex.EncodeToString(grp.GroupKey[:]),
		}
		s.groupMu.Lock()
		s.groupChannels[groupID] = grp
		s.groupMu.Unlock()

		if err := s.store.UpsertGroup(rec); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.emitSyncDelta(SyncDeltaGroupUpsert, rec)
		if err := s.store.Save(); err != nil {
			http.Error(w, "failed to persist store: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Fan out group invite + key over Triple-Family PQ P2P to all other members.
		var inviteErrs map[string]string
		if s.p2p != nil {
			invBytes, _ := json.Marshal(whisperGroupInvitePayload{
				Kind:        "group_invite",
				GroupID:     rec.GroupID,
				Name:        rec.Name,
				Members:     rec.Members,
				Epoch:       rec.Epoch,
				GroupKeyHex: rec.GroupKeyHex,
				CreatedAt:   rec.CreatedAt,
			})
			errs := s.p2p.SendGroupFrame(r.Context(), members, WhisperP2PFrame{
				Type:      WhisperFrameGroupMsg,
				TargetID:  groupID,
				Body:      string(invBytes),
				Timestamp: nowUnix * 1000,
			})
			if len(errs) > 0 {
				inviteErrs = make(map[string]string, len(errs))
				for k, v := range errs {
					inviteErrs[k] = v.Error()
				}
			}
		}

		gCopy := cloneWhisperGroup(rec)
		s.publishEvent(WhisperEvent{
			Type:          "group",
			GroupID:       rec.GroupID,
			Group:         &gCopy,
			TimestampUnix: nowUnix,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"group":        rec,
			"inviteErrors": inviteErrs,
		})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *WhisperAppService) handleGroupSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		GroupID   string `json:"groupId"`
		Body      string `json:"body"`
		ReplyToID string `json:"replyToId,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	groupID := strings.TrimSpace(req.GroupID)
	if groupID == "" || strings.TrimSpace(req.Body) == "" {
		http.Error(w, "groupId and body are required", http.StatusBadRequest)
		return
	}
	gRec, ok := s.store.GetGroup(groupID)
	if !ok {
		http.Error(w, "group not found", http.StatusNotFound)
		return
	}
	s.groupMu.Lock()
	grp := s.groupChannels[groupID]
	s.groupMu.Unlock()
	if grp == nil {
		http.Error(w, "group channel not initialized", http.StatusInternalServerError)
		return
	}

	selfID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
	now := time.Now().UTC().Unix()
	msgID := newWhisperMsgID()
	wire := whisperWirePayload{
		V:             2,
		ID:            msgID,
		Body:          req.Body,
		ReplyToID:     strings.TrimSpace(req.ReplyToID),
		TimestampUnix: now,
	}
	wireBytes, err := json.Marshal(wire)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nonce, ct, epoch, msgNum, err := grp.SealGroupMessage(selfID, wireBytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	var deliveryErrs map[string]string
	transport := WhisperP2PStatusDirect
	if s.p2p != nil {
		errs := s.p2p.SendGroupFrame(r.Context(), gRec.Members, WhisperP2PFrame{
			Type:      WhisperFrameGroupMsg,
			TargetID:  groupID,
			MsgID:     msgID,
			ReplyToID: wire.ReplyToID,
			GroupMsg: &WhisperP2PGroupMessage{
				GroupID:    groupID,
				Epoch:      epoch,
				MsgNum:     msgNum,
				Nonce:      nonce,
				Ciphertext: ct,
			},
			Timestamp: now * 1000,
		})
		if len(errs) > 0 {
			deliveryErrs = make(map[string]string, len(errs))
			for k, v := range errs {
				deliveryErrs[k] = v.Error()
			}
		}
	} else {
		transport = WhisperP2PStatusRelay
	}

	rec := WhisperMessageRecord{
		ID:            msgID,
		PeerIDHex:     strings.ToLower(groupID),
		SenderIDHex:   selfID,
		Direction:     "out",
		Body:          req.Body,
		ReplyToID:     wire.ReplyToID,
		Epoch:         epoch,
		MsgNum:        msgNum,
		TimestampUnix: now,
		DeliveryState: "sent",
		Transport:     transport,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
	if err := s.store.Save(); err != nil {
		http.Error(w, "failed to persist store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recCopy := rec
	s.publishEvent(WhisperEvent{
		Type:          "message",
		PeerIDHex:     rec.PeerIDHex,
		GroupID:       groupID,
		Message:       &recCopy,
		TimestampUnix: now,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":        rec,
		"deliveryErrors": deliveryErrs,
	})
}

func (s *WhisperAppService) handleReact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
		Emoji     string `json:"emoji"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	threadID := strings.TrimSpace(req.GroupID)
	if threadID == "" {
		threadID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	}
	if threadID == "" || strings.TrimSpace(req.MsgID) == "" || strings.TrimSpace(req.Emoji) == "" {
		http.Error(w, "peerIdHex/groupId, msgId, and emoji are required", http.StatusBadRequest)
		return
	}
	selfID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
	updated, ok := s.store.ToggleReaction(threadID, req.MsgID, req.Emoji, selfID)
	if !ok {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	s.fanOutControlFrame(r.Context(), threadID, WhisperP2PFrame{
		Type:  WhisperFrameReact,
		MsgID: req.MsgID,
		Emoji: req.Emoji,
	})
	s.emitSyncDelta(SyncDeltaReaction, map[string]any{
		"threadId": threadID, "msgId": req.MsgID, "emoji": req.Emoji, "senderId": selfID,
	})
	_ = s.store.Save()
	uCopy := updated
	s.publishEvent(WhisperEvent{
		Type:      "reaction",
		PeerIDHex: threadID,
		MsgID:     req.MsgID,
		Emoji:     req.Emoji,
		Message:   &uCopy,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"message": updated})
}

func (s *WhisperAppService) handleEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
		Body      string `json:"body"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	threadID := strings.TrimSpace(req.GroupID)
	if threadID == "" {
		threadID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	}
	if threadID == "" || strings.TrimSpace(req.MsgID) == "" {
		http.Error(w, "peerIdHex/groupId and msgId are required", http.StatusBadRequest)
		return
	}
	existing, ok := s.store.GetMessage(threadID, req.MsgID)
	if !ok {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	if existing.Direction != "out" {
		http.Error(w, "only your own messages can be edited", http.StatusForbidden)
		return
	}
	nowUnix := time.Now().UTC().Unix()
	updated, ok := s.store.EditMessage(threadID, req.MsgID, req.Body, nowUnix)
	if !ok {
		http.Error(w, "unable to edit message", http.StatusBadRequest)
		return
	}
	s.fanOutControlFrame(r.Context(), threadID, WhisperP2PFrame{
		Type:  WhisperFrameEdit,
		MsgID: req.MsgID,
		Body:  req.Body,
	})
	s.emitSyncDelta(SyncDeltaMessageEdit, updated)
	_ = s.store.Save()
	uCopy := updated
	s.publishEvent(WhisperEvent{
		Type:          "edit",
		PeerIDHex:     threadID,
		MsgID:         req.MsgID,
		Message:       &uCopy,
		TimestampUnix: nowUnix,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"message": updated})
}

func (s *WhisperAppService) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	threadID := strings.TrimSpace(req.GroupID)
	if threadID == "" {
		threadID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	}
	if threadID == "" || strings.TrimSpace(req.MsgID) == "" {
		http.Error(w, "peerIdHex/groupId and msgId are required", http.StatusBadRequest)
		return
	}
	updated, ok := s.store.DeleteMessage(threadID, req.MsgID)
	if !ok {
		http.Error(w, "message not found", http.StatusNotFound)
		return
	}
	s.fanOutControlFrame(r.Context(), threadID, WhisperP2PFrame{
		Type:  WhisperFrameDelete,
		MsgID: req.MsgID,
	})
	s.emitSyncDelta(SyncDeltaMessageDelete, map[string]any{"threadId": threadID, "msgId": req.MsgID})
	_ = s.store.Save()
	uCopy := updated
	s.publishEvent(WhisperEvent{
		Type:      "delete",
		PeerIDHex: threadID,
		MsgID:     req.MsgID,
		Message:   &uCopy,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"message": updated})
}

func (s *WhisperAppService) handleTyping(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	threadID := strings.TrimSpace(req.GroupID)
	if threadID == "" {
		threadID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	}
	if threadID != "" {
		s.fanOutControlFrame(r.Context(), threadID, WhisperP2PFrame{
			Type: WhisperFrameTyping,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *WhisperAppService) handleRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		MsgID     string `json:"msgId,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	peerID := strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	if peerID == "" {
		http.Error(w, "peerIdHex is required", http.StatusBadRequest)
		return
	}
	s.store.MarkThreadRead(peerID, req.MsgID)
	s.fanOutControlFrame(r.Context(), peerID, WhisperP2PFrame{
		Type:        WhisperFrameReceipt,
		MsgID:       req.MsgID,
		ReceiptKind: "read",
	})
	s.emitSyncDelta(SyncDeltaReadCursor, map[string]any{
		"peerIdHex": peerID, "msgId": req.MsgID, "readAt": time.Now().UTC().Unix(),
	})
	_ = s.store.Save()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (s *WhisperAppService) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}

	var (
		peerID    string
		fileName  string
		mimeType  string
		caption   string
		replyToID string
		rawBytes  []byte
		err       error
	)

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(whisperP2PDefaultMaxFileBytes + 1024*1024); err != nil {
			http.Error(w, "invalid multipart upload: "+err.Error(), http.StatusBadRequest)
			return
		}
		peerID = strings.ToLower(strings.TrimSpace(r.FormValue("peerIdHex")))
		caption = strings.TrimSpace(r.FormValue("caption"))
		replyToID = strings.TrimSpace(r.FormValue("replyToId"))
		mimeType = strings.TrimSpace(r.FormValue("mimeType"))
		file, hdr, fErr := r.FormFile("file")
		if fErr != nil {
			http.Error(w, "missing file field", http.StatusBadRequest)
			return
		}
		defer file.Close()
		fileName = hdr.Filename
		if mimeType == "" {
			mimeType = hdr.Header.Get("Content-Type")
		}
		rawBytes, err = io.ReadAll(io.LimitReader(file, whisperP2PDefaultMaxFileBytes+1))
		if err != nil {
			http.Error(w, "failed reading file", http.StatusBadRequest)
			return
		}
	} else {
		var req struct {
			PeerIDHex string `json:"peerIdHex"`
			Name      string `json:"name"`
			MimeType  string `json:"mimeType,omitempty"`
			DataB64   string `json:"dataB64"`
			Caption   string `json:"caption,omitempty"`
			ReplyToID string `json:"replyToId,omitempty"`
		}
		if err = json.NewDecoder(io.LimitReader(r.Body, 36*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		peerID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
		fileName = strings.TrimSpace(req.Name)
		mimeType = strings.TrimSpace(req.MimeType)
		caption = strings.TrimSpace(req.Caption)
		replyToID = strings.TrimSpace(req.ReplyToID)
		rawBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.DataB64))
		if err != nil {
			http.Error(w, "invalid base64 dataB64", http.StatusBadRequest)
			return
		}
	}

	if peerID == "" {
		http.Error(w, "peerIdHex is required", http.StatusBadRequest)
		return
	}
	if len(rawBytes) == 0 {
		http.Error(w, "file must be non-empty", http.StatusBadRequest)
		return
	}
	if int64(len(rawBytes)) > whisperP2PDefaultMaxFileBytes {
		http.Error(w, "file exceeds 25 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}
	if fileName == "" {
		fileName = "attachment.bin"
	}
	if mimeType == "" {
		mimeType = http.DetectContentType(rawBytes)
	}

	nowUnix := time.Now().UTC().Unix()
	msgID := newWhisperMsgID()
	fileID := newWhisperMsgID()
	transport := WhisperP2PStatusRelay
	var merkleRootHex string

	if s.p2p != nil {
		if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
			s.p2p.RegisterPeer(peerID, contact.P2PAddr)
			meta, pErr := s.p2p.SendEncryptedFile(r.Context(), peerID, msgID, fileName, mimeType, rawBytes)
			if pErr == nil && meta != nil {
				fileID = meta.FileID
				merkleRootHex = meta.MerkleRootHex
				transport = s.p2p.PeerStatus(peerID)
				if transport == WhisperP2PStatusRelay {
					transport = WhisperP2PStatusDirect
				}
			} else if pErr != nil && !errors.Is(pErr, ErrWhisperP2PFallback) {
				http.Error(w, pErr.Error(), http.StatusBadGateway)
				return
			}
		}
	}
	if merkleRootHex == "" {
		dag, dErr := BuildSwarmDAG(rawBytes)
		if dErr != nil {
			http.Error(w, dErr.Error(), http.StatusInternalServerError)
			return
		}
		merkleRootHex = dag.RootHex
	}

	fullAtt := WhisperAttachment{
		FileID:        fileID,
		Name:          fileName,
		MimeType:      mimeType,
		Size:          int64(len(rawBytes)),
		MerkleRootHex: merkleRootHex,
		DataB64:       base64.StdEncoding.EncodeToString(rawBytes),
	}
	s.store.PutMedia(fullAtt)

	bodyText := caption
	if bodyText == "" {
		bodyText = fileName
	}
	msgAtt := &WhisperAttachment{
		FileID:        fileID,
		Name:          fileName,
		MimeType:      mimeType,
		Size:          int64(len(rawBytes)),
		MerkleRootHex: merkleRootHex,
	}
	rec := WhisperMessageRecord{
		ID:                msgID,
		PeerIDHex:         peerID,
		SenderIDHex:       strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex)),
		Direction:         "out",
		Body:              bodyText,
		ReplyToID:         replyToID,
		AttachmentRootHex: merkleRootHex,
		AttachmentName:    fileName,
		TimestampUnix:     nowUnix,
		DeliveryState:     "sent",
		Transport:         transport,
		Attachment:        msgAtt,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
	if err := s.store.Save(); err != nil {
		http.Error(w, "failed to persist store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recCopy := rec
	s.publishEvent(WhisperEvent{
		Type:          "message",
		PeerIDHex:     peerID,
		Message:       &recCopy,
		TimestampUnix: nowUnix,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":    rec,
		"attachment": msgAtt,
		"transport":  transport,
	})
}

func (s *WhisperAppService) handleMedia(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fileID := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/whisper/media/"))
	if fileID == "" || strings.Contains(fileID, "/") {
		http.Error(w, "invalid fileId", http.StatusBadRequest)
		return
	}
	att, ok := s.store.GetMedia(fileID)
	if !ok {
		http.Error(w, "media not found", http.StatusNotFound)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(att.DataB64)
	if err != nil {
		http.Error(w, "corrupt media payload", http.StatusInternalServerError)
		return
	}
	safeMime := "application/octet-stream"
	lowerMime := strings.ToLower(strings.TrimSpace(att.MimeType))
	if strings.HasPrefix(lowerMime, "image/png") ||
		strings.HasPrefix(lowerMime, "image/jpeg") ||
		strings.HasPrefix(lowerMime, "image/webp") ||
		strings.HasPrefix(lowerMime, "image/gif") ||
		strings.HasPrefix(lowerMime, "audio/webm") ||
		strings.HasPrefix(lowerMime, "audio/ogg") ||
		strings.HasPrefix(lowerMime, "audio/mpeg") ||
		strings.HasPrefix(lowerMime, "audio/wav") ||
		strings.HasPrefix(lowerMime, "text/plain") {
		safeMime = lowerMime
	}
	w.Header().Set("Content-Type", safeMime)
	w.Header().Set("Cache-Control", "private, max-age=300")
	if !strings.HasPrefix(safeMime, "image/") && !strings.HasPrefix(safeMime, "audio/") {
		cleanName := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(att.Name)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, cleanName))
	}
	_, _ = w.Write(raw)
}

func (s *WhisperAppService) handleSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	results := s.store.SearchMessages(q)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"query":    q,
		"messages": results,
		"count":    len(results),
	})
}

func (s *WhisperAppService) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.syncMu.Lock()
	eng := s.syncEngine
	s.syncMu.Unlock()
	if eng == nil {
		http.Error(w, "sync engine unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accountId":     eng.AccountID(),
		"deviceId":      eng.DeviceID(),
		"syncEpoch":     eng.SyncEpoch(),
		"syncMailboxId": eng.SyncMailboxID(),
		"devices":       eng.ListDevices(),
	})
}

func (s *WhisperAppService) handleDevicesLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		Passcode   string `json:"passcode"`
		TTLSeconds int64  `json:"ttlSeconds,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	ttl := DefaultLinkBundleTTL
	if req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	contactsJSON, messagesJSON, groupsJSON, err := s.store.ExportSnapshotJSON()
	if err != nil {
		http.Error(w, "failed exporting snapshot: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.syncMu.Lock()
	eng := s.syncEngine
	s.syncMu.Unlock()
	if eng == nil {
		http.Error(w, "sync engine unavailable", http.StatusServiceUnavailable)
		return
	}
	token, err := eng.CreateLinkBundle(req.Passcode, WhisperSyncSnapshot{
		ContactsJSON: contactsJSON,
		MessagesJSON: messagesJSON,
		GroupsJSON:   groupsJSON,
	}, ttl)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"linkBundle":       token,
		"accountId":        eng.AccountID(),
		"syncEpoch":        eng.SyncEpoch(),
		"expiresInSeconds": int64(ttl.Seconds()),
	})
}

func (s *WhisperAppService) handleDevicesRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		LinkBundle string `json:"linkBundle"`
		Passcode   string `json:"passcode"`
		DeviceName string `json:"deviceName,omitempty"`
		Platform   string `json:"platform,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	devID := "dev-" + newWhisperMsgID()[:12]
	devName := strings.TrimSpace(req.DeviceName)
	if devName == "" {
		devName = s.displayName + " (" + defaultDevicePlatform(req.Platform) + ")"
	}
	platform := defaultDevicePlatform(req.Platform)

	newEng, snap, err := RedeemLinkBundle(req.LinkBundle, req.Passcode, devID, devName, platform)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	contactsRestored, groupsRestored, err := s.store.ImportSnapshotJSON(snap.ContactsJSON, snap.MessagesJSON, snap.GroupsJSON)
	if err != nil {
		newEng.Close()
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.syncMu.Lock()
	oldEng := s.syncEngine
	s.syncEngine = newEng
	s.persistSyncStateLocked()
	s.syncMu.Unlock()
	if oldEng != nil {
		oldEng.Close()
	}

	s.rehydrateGroupsFromStore()
	if s.p2p != nil {
		for _, c := range s.store.ListContacts() {
			if strings.TrimSpace(c.P2PAddr) != "" {
				s.p2p.RegisterPeer(c.IDHex, c.P2PAddr)
			}
		}
	}
	if err := s.store.Save(); err != nil {
		http.Error(w, "failed to persist restored store: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.publishEvent(WhisperEvent{Type: "devices"})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accountId":        newEng.AccountID(),
		"deviceId":         newEng.DeviceID(),
		"syncEpoch":        newEng.SyncEpoch(),
		"syncMailboxId":    newEng.SyncMailboxID(),
		"devices":          newEng.ListDevices(),
		"restoredContacts": contactsRestored,
		"restoredGroups":   groupsRestored,
	})
}

func (s *WhisperAppService) handleDevicesRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.checkCSRF(w, r) {
		return
	}
	var req struct {
		DeviceID string `json:"deviceId"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	s.syncMu.Lock()
	eng := s.syncEngine
	if eng == nil {
		s.syncMu.Unlock()
		http.Error(w, "sync engine unavailable", http.StatusServiceUnavailable)
		return
	}
	newEpoch, err := eng.RevokeDevice(req.DeviceID)
	if err != nil {
		s.syncMu.Unlock()
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.persistSyncStateLocked()
	mailboxID := eng.SyncMailboxID()
	devices := eng.ListDevices()
	s.syncMu.Unlock()

	s.emitSyncDelta(SyncDeltaDeviceRevoke, map[string]any{
		"deviceId": req.DeviceID, "syncEpoch": newEpoch,
	})
	_ = s.store.Save()
	s.publishEvent(WhisperEvent{Type: "devices"})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"syncEpoch":     newEpoch,
		"syncMailboxId": mailboxID,
		"devices":       devices,
	})
}
