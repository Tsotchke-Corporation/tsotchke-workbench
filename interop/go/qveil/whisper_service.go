package qveil

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// WhisperEvent is streamed over GET /api/whisper/events (text/event-stream) and SubscribeEvents().
type WhisperEvent struct {
	Type          string                `json:"type"` // "message" | "contact" | "contact_verified" | "vpn_status" | "pruned"
	PeerIDHex     string                `json:"peerIdHex,omitempty"`
	Message       *WhisperMessageRecord `json:"message,omitempty"`
	Contact       *WhisperContact       `json:"contact,omitempty"`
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
}

// WhisperAppService combines the built-in Q-Veil VPN DesktopController with a self-sovereign
// post-quantum Whisper v2 messenger, encrypted WhisperStore, live SSE fan-out, and optional
// background dead-drop poller.
type WhisperAppService struct {
	*DesktopController

	profile           *WhisperProfile
	store             *WhisperStore
	displayName       string
	relayURL          string
	burnSecret        []byte
	requireVPN        bool
	allowLoopbackHTTP bool

	mu       sync.Mutex
	sessions map[string]*WhisperRatchetSession
	pollMu   sync.Mutex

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
	AttachmentRootHex string `json:"attachmentRootHex,omitempty"`
	AttachmentName    string `json:"attachmentName,omitempty"`
	TimestampUnix     int64  `json:"ts"`
	ExpiresInSeconds  int64  `json:"ttl,omitempty"`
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

	svc := &WhisperAppService{
		DesktopController: dc,
		profile:           prof,
		store:             st,
		displayName:       name,
		relayURL:          relay,
		burnSecret:        bytes.Clone(cfg.BurnSecret),
		requireVPN:        cfg.RequireVPN,
		allowLoopbackHTTP: cfg.AllowLoopbackHTTP,
		sessions:          make(map[string]*WhisperRatchetSession),
		subs:              make(map[chan WhisperEvent]struct{}),
		stopCh:            make(chan struct{}),
	}

	if cfg.PollInterval > 0 && relay != "" {
		svc.wg.Add(1)
		go svc.backgroundPollLoop(cfg.PollInterval)
	}
	return svc, nil
}

// Close stops background polling, disconnects SSE subscribers, zeroes the store key, and closes the VPN controller.
func (s *WhisperAppService) Close() error {
	var dcErr error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()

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

func decodeWhisperPayload(pt []byte, fallbackID string, nowUnix int64) (id, body, attRoot, attName string, ts, expiresAt int64) {
	var wire whisperWirePayload
	if err := json.Unmarshal(pt, &wire); err == nil && wire.V == 2 {
		id = wire.ID
		if id == "" {
			id = fallbackID
		}
		body = wire.Body
		attRoot = wire.AttachmentRootHex
		attName = wire.AttachmentName
		ts = wire.TimestampUnix
		if ts <= 0 {
			ts = nowUnix
		}
		if wire.ExpiresInSeconds > 0 {
			expiresAt = nowUnix + wire.ExpiresInSeconds
		}
		return id, body, attRoot, attName, ts, expiresAt
	}
	return fallbackID, string(pt), "", "", nowUnix, 0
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
			msgID, body, attRoot, attName, ts, expiresAt := decodeWhisperPayload(pt, fallbackID, nowUnix)
			rec := WhisperMessageRecord{
				ID:                msgID,
				PeerIDHex:         peerID,
				Direction:         "in",
				Body:              body,
				AttachmentRootHex: attRoot,
				AttachmentName:    attName,
				Epoch:             p.env.Epoch,
				MsgNum:            p.env.MsgNum,
				TimestampUnix:     ts,
				ExpiresAtUnix:     expiresAt,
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
		verified := false
		if existing, ok := s.store.GetContact(peerID); ok && existing.Verified && existing.Bundle.IssuedUnix == req.Bundle.IssuedUnix {
			verified = true
		}
		contact := WhisperContact{
			IDHex:        peerID,
			DisplayName:  name,
			Bundle:       req.Bundle,
			SafetyNumber: ComputeSafetyNumber(s.profile.Identity.IDHex, peerID),
			Verified:     verified,
			AddedAtUnix:  time.Now().UTC().Unix(),
		}
		if err := s.store.UpsertContact(contact); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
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
	relayURL, err := s.resolveRelayURL(req.RelayURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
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
	envBytes, err := json.Marshal(env)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	tag, viaVPN, err := s.dropEnvelope(r.Context(), relayURL, peerID, envBytes)
	if err != nil {
		status := http.StatusBadGateway
		if s.requireVPN && !s.vpnConnected() {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), status)
		return
	}

	var expiresAt int64
	if req.ExpiresInSeconds > 0 {
		expiresAt = now + req.ExpiresInSeconds
	}
	rec := WhisperMessageRecord{
		ID:                msgID,
		PeerIDHex:         peerID,
		Direction:         "out",
		Body:              body,
		AttachmentRootHex: wire.AttachmentRootHex,
		AttachmentName:    wire.AttachmentName,
		Epoch:             env.Epoch,
		MsgNum:            env.MsgNum,
		TimestampUnix:     now,
		ExpiresAtUnix:     expiresAt,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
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
		"message":    rec,
		"mailboxTag": tag,
		"viaVpn":     viaVPN,
		"epoch":      env.Epoch,
		"msgNum":     env.MsgNum,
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
