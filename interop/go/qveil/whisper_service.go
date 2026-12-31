package qveil

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// WhisperSessionCookieName is the HttpOnly SameSite=Strict session cookie set by GET /?token=<tok>.
	WhisperSessionCookieName = "qveil_whisper_session"

	// DefaultWhisperSOCKSListen ensures Whisper's built-in VPN Shield binds an ephemeral SOCKS5 port
	// so it never collides with qveil-ui's default 127.0.0.1:1080 listener.
	DefaultWhisperSOCKSListen = "127.0.0.1:0"

	// WhisperUIContentSecurityPolicy is the strict CSP applied to the Whisper web UI,
	// including media-src 'self' blob: data:; for cross-OS WebKit/Chromium voice playback
	// and worker-src 'self' blob:; for local PQ-SFrame WebRTC Encoded Transform workers.
	WhisperUIContentSecurityPolicy = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data: blob:; media-src 'self' blob: data:; worker-src 'self' blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

	whisperWireKindText        = "text"
	whisperWireKindChunk       = "chunk"
	whisperWireKindGroupInvite = "group_invite"
	whisperWireKindGroupMsg    = "group_msg"
	whisperWireKindReact       = "react"
	whisperWireKindEdit        = "edit"
	whisperWireKindDelete      = "delete"
	whisperWireKindReceipt     = "receipt"
	whisperWireKindFileMeta    = "file_meta"
	whisperWireKindFileChunk   = "file_chunk"
	whisperWireKindCallSignal  = "call_signal"

	// Raw bytes per relay chunk (base64 expands 4/3x, leaving safe headroom inside 4092-byte cells).
	whisperRelayWireChunkBytes = 2700
	whisperRelayFileChunkBytes = 2800
	maxWhisperRelayFileChunks  = 240 // Keeps chunkCount+1 safely within WhisperMaxBoxMsgs (256)

	whisperSyncEnvelopeVersion = "QVEIL-WHISPER-SYNC-V1"
	whisperSyncChunkMagic      = "QVSC"
	whisperSyncChunkHeaderLen  = 4 + 16 + 2 + 2 + 2 // magic + chunkSetID + chunkIdx + chunkCount + chunkLen
	whisperSyncChunkMaxData    = (WhisperCellSize + chacha20poly1305.Overhead) - whisperSyncChunkHeaderLen

	maxConcurrentDropJobs = 4
)

// WhisperCallSignal represents an end-to-end PQ-ratchet-encrypted 1:1 voice/video call signaling payload.
type WhisperCallSignal struct {
	Kind          string `json:"kind"` // "call_offer" | "call_answer" | "call_ice" | "call_hangup" | "call_reject"
	CallID        string `json:"callId"`
	PeerIDHex     string `json:"peerIdHex,omitempty"`
	MediaMode     string `json:"mediaMode,omitempty"` // "audio" | "video"
	SDP           string `json:"sdp,omitempty"`
	Candidate     string `json:"candidate,omitempty"`
	PQCallKeyB64  string `json:"pqCallKeyB64,omitempty"`
	SASCode       string `json:"sasCode,omitempty"`
	TimestampUnix int64  `json:"timestampUnix,omitempty"`
}

// WhisperUpdateCheckResponse is returned by GET /api/whisper/update-check.
type WhisperUpdateCheckResponse struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion"`
	UpdateAvailable bool   `json:"updateAvailable"`
	ReleaseURL      string `json:"releaseUrl"`
	SHA256SumsURL   string `json:"sha256SumsUrl"`
	ChecksumsURL    string `json:"checksumsUrl,omitempty"`
	CheckedAtUnix   int64  `json:"checkedAtUnix"`
	Offline         bool   `json:"offline,omitempty"`
}

// WhisperEvent is streamed over GET /api/whisper/events (text/event-stream) and SubscribeEvents().
type WhisperEvent struct {
	Type          string                `json:"type"` // "message" | "contact" | "contact_verified" | "vpn_status" | "pruned" | "typing" | "receipt" | "reaction" | "edit" | "delete" | "group" | "devices" | "call_signal" | "notification"
	PeerIDHex     string                `json:"peerIdHex,omitempty"`
	GroupID       string                `json:"groupId,omitempty"`
	MsgID         string                `json:"msgId,omitempty"`
	Emoji         string                `json:"emoji,omitempty"`
	ReceiptKind   string                `json:"receiptKind,omitempty"`
	Message       *WhisperMessageRecord `json:"message,omitempty"`
	Contact       *WhisperContact       `json:"contact,omitempty"`
	Group         *WhisperGroupRecord   `json:"group,omitempty"`
	CallSignal    *WhisperCallSignal    `json:"callSignal,omitempty"`
	SenderID      string                `json:"senderId,omitempty"`
	SenderName    string                `json:"senderName,omitempty"`
	Preview       string                `json:"preview,omitempty"`
	IsCall        bool                  `json:"isCall,omitempty"`
	Timestamp     int64                 `json:"timestamp,omitempty"`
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
	AllowLAN          bool
	PollInterval      time.Duration

	// Wave 120A: Local Auth Token & Upstream SOCKS5 Proxy support.
	// AuthToken falls back to QVEIL_WHISPER_TOKEN, then QVEIL_AUTH_TOKEN, else 32-byte random hex.
	AuthToken string
	// UpstreamSOCKS5 routes outbound relay/sync HTTP traffic through an external SOCKS5 proxy
	// (e.g. QVEIL_UPSTREAM_SOCKS5=127.0.0.1:10808) when Whisper's built-in VPN is not connected.
	UpstreamSOCKS5 string

	// Wave 102B: Direct P2P & Multi-Device Sync options (all optional with safe defaults).
	P2PListenAddr    string
	P2PAdvertiseAddr string
	DisableP2P       bool
	MeshNode         *MeshNode
	MeshListener     net.Listener
	DeviceName       string
	DevicePlatform   string

	// Wave 124C: Optional release-check API override (defaults to GitHub Releases via updater.go).
	UpdateCheckURL string
}

type syncPushJob struct {
	mailboxID string
	envelopes []json.RawMessage
}

type incomingWireChunkSet struct {
	chunks    [][]byte
	received  int
	total     int
	updatedAt int64
}

type incomingRelayFileSet struct {
	meta      *whisperRelayFileMeta
	chunks    map[int][]byte
	updatedAt int64
}

type incomingSyncChunkSet struct {
	chunks    [][]byte
	received  int
	total     int
	updatedAt int64
}

// WhisperAppService combines the built-in Q-Veil VPN DesktopController with a self-sovereign
// post-quantum Whisper v3 messenger, direct P2P transport, multi-device sync engine,
// encrypted WhisperStore, live SSE fan-out, and optional background dead-drop poller.
type WhisperAppService struct {
	*DesktopController

	authToken         string
	upstreamSOCKS5    string
	allowLAN          bool
	profile           *WhisperProfile
	store             *WhisperStore
	p2p               *WhisperP2PNode
	displayName       string
	relayURL              string
	burnSecret            []byte
	requireVPN            bool
	allowLoopbackHTTP     bool
	allowLoopbackDropHTTP bool // H-4: strictly false in production Whisper; only unit tests in package qveil may inject true

	mu       sync.Mutex
	sessions map[string]*WhisperRatchetSession
	pollMu   sync.Mutex

	chunkMu            sync.Mutex
	incomingWireChunks map[string]*incomingWireChunkSet
	incomingRelayFiles map[string]*incomingRelayFileSet
	incomingSyncChunks map[string]*incomingSyncChunkSet

	groupMu       sync.Mutex
	groupChannels map[string]*WhisperGroupChannel

	syncMu          sync.Mutex
	syncEngine      *WhisperSyncEngine
	syncPushCh      chan syncPushJob
	syncPushPending atomic.Int64

	subMu sync.Mutex
	subs  map[chan WhisperEvent]struct{}

	showMessagePreviews atomic.Bool
	updateCheckURL      string
	updateMu            sync.Mutex
	updateCache         *WhisperUpdateCheckResponse
	updateCacheAt       time.Time

	dropJobsMu   sync.Mutex
	dropJobs     map[string]*WhisperDropJob
	dropJobOrder []string

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// WhisperDropJob tracks a background Q-Veil Async File Drop download initiated via Whisper.
type WhisperDropJob struct {
	ID          string `json:"id"`
	DropID      string `json:"dropId"`
	Status      string `json:"status"` // "running" | "completed" | "failed"
	Filename    string `json:"filename"`
	DoneChunks  int    `json:"doneChunks"`
	TotalChunks int    `json:"totalChunks"`
	BytesDone   int64  `json:"bytesDone"`
	TotalBytes  int64  `json:"totalBytes"`
	SavedPath   string `json:"savedPath,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Error       string `json:"error,omitempty"`
	StartedAt   int64  `json:"startedAt"`
	CompletedAt int64  `json:"completedAt,omitempty"`
}

type whisperRelayFileMeta struct {
	FileID        string `json:"fileId"`
	MsgID         string `json:"msgId"`
	GroupID       string `json:"groupId,omitempty"`
	GroupEpoch    uint64 `json:"groupEpoch,omitempty"`
	GroupNonce    []byte `json:"groupNonce,omitempty"`
	Name          string `json:"name"`
	MimeType      string `json:"mimeType,omitempty"`
	Size          int64  `json:"size"`
	MerkleRootHex string `json:"merkleRootHex"`
	Caption       string `json:"caption,omitempty"`
	ReplyToID     string `json:"replyToId,omitempty"`
	ChunkCount    int    `json:"chunkCount"`
}

type whisperWirePayload struct {
	V                 int                        `json:"v"`
	Kind              string                     `json:"kind,omitempty"`
	ID                string                     `json:"id,omitempty"`
	TargetID          string                     `json:"targetId,omitempty"`
	MsgID             string                     `json:"msgId,omitempty"`
	Body              string                     `json:"body,omitempty"`
	ReplyToID         string                     `json:"replyToId,omitempty"`
	Emoji             string                     `json:"emoji,omitempty"`
	ReceiptKind       string                     `json:"receiptKind,omitempty"`
	AttachmentRootHex string                     `json:"attachmentRootHex,omitempty"`
	AttachmentName    string                     `json:"attachmentName,omitempty"`
	TimestampUnix     int64                      `json:"ts,omitempty"`
	ExpiresInSeconds  int64                      `json:"ttl,omitempty"`
	GroupInvite       *whisperGroupInvitePayload `json:"groupInvite,omitempty"`
	GroupMsg          *WhisperP2PGroupMessage    `json:"groupMsg,omitempty"`
	FileMeta          *whisperRelayFileMeta      `json:"fileMeta,omitempty"`
	FileID            string                     `json:"fileId,omitempty"`
	ChunkSetID        string                     `json:"chunkSetId,omitempty"`
	ChunkIndex        int                        `json:"chunkIndex,omitempty"`
	ChunkCount        int                        `json:"chunkCount,omitempty"`
	ChunkDataB64      string                     `json:"chunkDataB64,omitempty"`
	CallSignal        *WhisperCallSignal         `json:"callSignal,omitempty"`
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

func normalizeSOCKS5Addr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return s
}

func resolveWhisperAuthToken(explicit string, dc *DesktopController) (string, error) {
	if tok := strings.TrimSpace(explicit); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("QVEIL_WHISPER_TOKEN")); tok != "" {
		return tok, nil
	}
	if tok := strings.TrimSpace(os.Getenv("QVEIL_AUTH_TOKEN")); tok != "" {
		return tok, nil
	}
	if dc != nil && strings.TrimSpace(dc.AuthToken()) != "" {
		return strings.TrimSpace(dc.AuthToken()), nil
	}
	var buf [32]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// NewWhisperAppService constructs a WhisperAppService. Nil Controller or Store default to a fresh
// DesktopController and RAM-only WhisperStore. When cfg.Profile is nil, any persisted WhisperProfile
// (including all PQ private keys) and WhisperRatchetSessions are loaded from cfg.Store FIRST;
// a fresh identity is generated ONLY if none exists on disk and is immediately persisted.
func NewWhisperAppService(cfg WhisperServiceConfig) (*WhisperAppService, error) {
	dc := cfg.Controller
	if dc == nil {
		dc = NewDesktopController()
	}
	authTok, err := resolveWhisperAuthToken(cfg.AuthToken, dc)
	if err != nil {
		return nil, fmt.Errorf("resolve whisper auth token: %w", err)
	}
	// Keep embedded DesktopController's token synchronized so mounted VPN Shield routes share auth.
	dc.authToken = authTok

	st := cfg.Store
	if st == nil {
		st = NewInMemoryWhisperStore()
	}

	needSave := false
	prof := cfg.Profile
	if prof == nil {
		loaded, found, loadErr := st.LoadProfile()
		if loadErr != nil {
			return nil, fmt.Errorf("load persisted whisper identity: %w", loadErr)
		}
		if found && loaded != nil {
			prof = loaded
			// Persist re-signed bundle if LoadProfile refreshed an expiring bundle.
			if err := st.SaveProfile(prof); err == nil {
				needSave = true
			}
		} else {
			prof, err = NewWhisperProfile()
			if err != nil {
				return nil, err
			}
			if err := st.SaveProfile(prof); err != nil {
				return nil, fmt.Errorf("persist newly generated whisper identity: %w", err)
			}
			needSave = true
		}
	} else {
		if err := st.SaveProfile(prof); err != nil {
			return nil, fmt.Errorf("persist configured whisper identity: %w", err)
		}
		needSave = true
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
	if st.DisplayName() != name {
		st.SetDisplayName(name)
		needSave = true
	}

	relay := strings.TrimRight(strings.TrimSpace(cfg.RelayURL), "/")
	if relay != "" {
		if err := validateSafeRemoteURL(relay, cfg.AllowLoopbackHTTP); err != nil {
			return nil, fmt.Errorf("invalid relayUrl: %w", err)
		}
	}

	upstreamSOCKS5 := normalizeSOCKS5Addr(cfg.UpstreamSOCKS5)
	if upstreamSOCKS5 == "" {
		upstreamSOCKS5 = normalizeSOCKS5Addr(os.Getenv("QVEIL_UPSTREAM_SOCKS5"))
	}

	var p2pNode *WhisperP2PNode
	if !cfg.DisableP2P {
		p2pNode, err = NewWhisperP2PNode(WhisperP2PConfig{
			ListenAddr:    cfg.P2PListenAddr,
			AdvertiseAddr: cfg.P2PAdvertiseAddr,
			Identity:      prof.Identity,
			MeshNode:      cfg.MeshNode,
			MeshListener:  cfg.MeshListener,
		})
		if err != nil {
			// Safe fallback: degrade cleanly to relay-only mode if P2P listener cannot bind.
			log.Printf("[qveil-whisper] direct P2P listener unavailable, continuing with relay fallback: %v", err)
			p2pNode = nil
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
			needSave = true
		}
	}

	restoredSessions, sessErr := st.LoadRatchetSessions(prof)
	if sessErr != nil {
		log.Printf("[qveil-whisper] partial ratchet session restore warning: %v", sessErr)
	}
	if restoredSessions == nil {
		restoredSessions = make(map[string]*WhisperRatchetSession)
	}

	if needSave {
		if err := st.Save(); err != nil {
			if p2pNode != nil {
				_ = p2pNode.Close()
			}
			syncEng.Close()
			return nil, fmt.Errorf("save initial encrypted whisper store: %w", err)
		}
	}

	svc := &WhisperAppService{
		DesktopController:  dc,
		authToken:          authTok,
		upstreamSOCKS5:     upstreamSOCKS5,
		allowLAN:           cfg.AllowLAN,
		profile:            prof,
		store:              st,
		p2p:                p2pNode,
		displayName:        name,
		relayURL:           relay,
		burnSecret:         bytes.Clone(cfg.BurnSecret),
		requireVPN:         cfg.RequireVPN,
		allowLoopbackHTTP:  cfg.AllowLoopbackHTTP,
		sessions:           restoredSessions,
		incomingWireChunks: make(map[string]*incomingWireChunkSet),
		incomingRelayFiles: make(map[string]*incomingRelayFileSet),
		incomingSyncChunks: make(map[string]*incomingSyncChunkSet),
		groupChannels:      make(map[string]*WhisperGroupChannel),
		syncEngine:         syncEng,
		syncPushCh:         make(chan syncPushJob, 128),
		subs:               make(map[chan WhisperEvent]struct{}),
		updateCheckURL:     strings.TrimSpace(cfg.UpdateCheckURL),
		dropJobs:           make(map[string]*WhisperDropJob),
		stopCh:             make(chan struct{}),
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

	if relay != "" {
		svc.wg.Add(1)
		go svc.syncPushWorker()
	}
	if cfg.PollInterval > 0 && relay != "" {
		svc.wg.Add(1)
		go svc.backgroundPollLoop(cfg.PollInterval)
	}
	return svc, nil
}

// AuthToken returns the Whisper local authentication token required on all /api/whisper/* routes
// via either X-QVeil-Token header or qveil_whisper_session HttpOnly cookie.
func (s *WhisperAppService) AuthToken() string {
	return s.authToken
}

// Close stops background polling, flushes and persists identity, ratchet sessions, group counters,
// and sync state into WhisperStore, closes P2P and sync engine, disconnects SSE subscribers,
// zeroes the store key, and closes the VPN controller.
func (s *WhisperAppService) Close() error {
	var dcErr error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()

		if s.p2p != nil {
			_ = s.p2p.Close()
		}

		if s.store != nil {
			_ = s.store.SaveProfile(s.profile)
			s.persistAllSessions()
			s.persistAllGroupCounters()
		}

		s.syncMu.Lock()
		if s.syncEngine != nil {
			if exported, err := s.syncEngine.ExportSyncState(); err == nil && s.store != nil {
				s.store.SaveSyncState(exported)
			}
			s.syncEngine.Close()
		}
		s.syncMu.Unlock()

		if s.store != nil {
			_ = s.store.Save()
		}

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

// dialWhisperSOCKS5 performs an RFC 1928 SOCKS5 CONNECT handshake supporting IPv4, domain,
// and IPv6 reply address types with full context cancellation support.
func dialWhisperSOCKS5(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	socksAddr = normalizeSOCKS5Addr(socksAddr)
	if socksAddr == "" {
		return nil, errors.New("empty SOCKS5 proxy address")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || len(host) > 255 {
		return nil, errors.New("invalid SOCKS5 target")
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	stopCancel := bindDialContextCancel(ctx, c)
	defer func() {
		if stopCancel != nil {
			stopCancel()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		_ = c.Close()
		return nil, errors.New("SOCKS5 greeting failed")
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(c, repHdr[:]); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("SOCKS5 reply header failed: %w", err)
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("SOCKS5 connect rejected (rep=0x%02x)", repHdr[1])
	}
	var discardLen int
	switch repHdr[3] {
	case 0x01: // IPv4
		discardLen = 4 + 2
	case 0x03: // Domain
		var dLen [1]byte
		if _, err := io.ReadFull(c, dLen[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		discardLen = int(dLen[0]) + 2
	case 0x04: // IPv6
		discardLen = 16 + 2
	default:
		_ = c.Close()
		return nil, fmt.Errorf("unsupported SOCKS5 ATYP 0x%02x", repHdr[3])
	}
	discard := make([]byte, discardLen)
	if _, err := io.ReadFull(c, discard); err != nil {
		_ = c.Close()
		return nil, err
	}
	if !stopCancel() {
		stopCancel = nil
		_ = c.Close()
		return nil, ctx.Err()
	}
	stopCancel = nil
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// httpClient routes dead-drop relay & sync traffic through:
// 1. Active embedded DesktopController VPN SOCKS5 tunnel when connected
// 2. Configured UpstreamSOCKS5 / QVEIL_UPSTREAM_SOCKS5 proxy when set
// 3. Direct HTTPS/HTTP when neither is active (or fail-closed if RequireVPN is true).
func (s *WhisperAppService) httpClient() (*http.Client, bool, error) {
	if s.DesktopController != nil {
		if vpn := s.DesktopController.currentVPN(); vpn != nil && vpn.alive.Load() && vpn.SOCKSAddr != "" {
			socksAddr := vpn.SOCKSAddr
			tr := &http.Transport{
				DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
					return dialWhisperSOCKS5(ctx, socksAddr, addr)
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
	if s.upstreamSOCKS5 != "" {
		socksAddr := s.upstreamSOCKS5
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialWhisperSOCKS5(ctx, socksAddr, addr)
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
	if s.requireVPN {
		return nil, false, errors.New("FAIL-CLOSED: Q-Veil VPN is required for Whisper relay traffic but is disconnected")
	}
	return &http.Client{
		Transport: NewSafeDropTransport(s.allowLoopbackHTTP),
		Timeout:   15 * time.Second,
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
	cleaned := strings.TrimRight(raw, "/")
	if strings.HasSuffix(strings.ToLower(cleaned), "/v1/whisper") {
		cleaned = strings.TrimRight(cleaned[:len(cleaned)-len("/v1/whisper")], "/")
	}
	return cleaned, nil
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
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			_ = s.FlushOutbox(ctx)
			_, _, _ = s.Poll(ctx, "")
			cancel()
		}
	}
}

func (s *WhisperAppService) syncPushWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.stopCh:
			return
		case job := <-s.syncPushCh:
			if s.relayURL != "" && !(s.requireVPN && !s.vpnConnected() && s.upstreamSOCKS5 == "") {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				for _, env := range job.envelopes {
					_, _, _ = s.dropEnvelopeToTag(ctx, s.relayURL, job.mailboxID, env)
				}
				cancel()
			}
			s.syncPushPending.Add(-1)
		}
	}
}

// FlushSyncPushes waits until all queued async multi-device sync delta pushes have completed or ctx expires.
func (s *WhisperAppService) FlushSyncPushes(ctx context.Context) error {
	for s.syncPushPending.Load() > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.stopCh:
			return nil
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

func (s *WhisperAppService) burnHeaderForTag(tag string) string {
	if len(s.burnSecret) == 0 {
		return ""
	}
	mac := hmac.New(sha256.New, s.burnSecret)
	mac.Write([]byte("whisper-burn:" + tag))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *WhisperAppService) dropEnvelopeToTag(ctx context.Context, relayURL, tag string, envBytes []byte) (string, bool, error) {
	cli, viaVPN, err := s.httpClient()
	if err != nil {
		return "", false, err
	}
	var lastErr error
	for attempt := 0; attempt < 12; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, relayURL+"/v1/whisper/drop/"+tag, bytes.NewReader(envBytes))
		if err != nil {
			return "", viaVPN, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			return "", viaVPN, fmt.Errorf("relay drop failed: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return tag, viaVPN, nil
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("relay drop returned status %d", resp.StatusCode)
			select {
			case <-ctx.Done():
				return "", viaVPN, ctx.Err()
			case <-s.stopCh:
				return "", viaVPN, errors.New("whisper service closing")
			case <-time.After(60 * time.Millisecond):
				continue
			}
		}
		return "", viaVPN, fmt.Errorf("relay drop returned status %d", resp.StatusCode)
	}
	if lastErr != nil {
		return "", viaVPN, lastErr
	}
	return "", viaVPN, errors.New("relay drop failed after retries")
}

func (s *WhisperAppService) dropEnvelope(ctx context.Context, relayURL, peerIDHex string, envBytes []byte) (string, bool, error) {
	tag := WhisperMailboxTag(peerIDHex, time.Now().UTC().Format("2006-01-02"))
	return s.dropEnvelopeToTag(ctx, relayURL, tag, envBytes)
}

func (s *WhisperAppService) dropEnvelopesToRelay(ctx context.Context, relayURL, peerIDHex string, envs []json.RawMessage) (string, bool, int, error) {
	var lastTag string
	var viaVPN bool
	for i, env := range envs {
		tag, vpn, err := s.dropEnvelope(ctx, relayURL, peerIDHex, env)
		if err != nil {
			return lastTag, vpn, i, err
		}
		lastTag = tag
		viaVPN = vpn
	}
	return lastTag, viaVPN, len(envs), nil
}

func (s *WhisperAppService) fetchMailboxItems(ctx context.Context, cli *http.Client, relayURL, tag string, allowBurn bool) ([]deadDropItem, error) {
	endpoint := relayURL + "/v1/whisper/fetch/" + tag
	burnHdr := ""
	if allowBurn {
		burnHdr = s.burnHeaderForTag(tag)
		if burnHdr != "" {
			endpoint += "?burn=1"
		}
	}
	var lastErr error
	for attempt := 0; attempt < 12; attempt++ {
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
		if resp.StatusCode == http.StatusTooManyRequests {
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("relay fetch returned status %d", resp.StatusCode)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-s.stopCh:
				return nil, errors.New("whisper service closing")
			case <-time.After(60 * time.Millisecond):
				continue
			}
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("relay fetch returned status %d", resp.StatusCode)
		}
		var out struct {
			Messages []deadDropItem `json:"messages"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(&out)
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("invalid dead-drop response: %w", decErr)
		}
		return out.Messages, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("relay fetch failed after retries")
}

func (s *WhisperAppService) persistSession(peerIDHex string, sess *WhisperRatchetSession) {
	if s.store == nil || sess == nil {
		return
	}
	_ = s.store.PutRatchetSession(peerIDHex, sess)
}

func (s *WhisperAppService) persistAllSessions() {
	if s.store == nil {
		return
	}
	for _, entry := range s.sessionSnapshot() {
		_ = s.store.PutRatchetSession(entry.peerID, entry.sess)
	}
}

func (s *WhisperAppService) persistGroupCounters(groupID string, grp *WhisperGroupChannel) {
	if s.store == nil || grp == nil {
		return
	}
	grp.mu.Lock()
	msgNum := grp.MsgNum
	lastCopy := make(map[string]uint64, len(grp.lastMsgNum))
	for k, v := range grp.lastMsgNum {
		lastCopy[k] = v
	}
	grp.mu.Unlock()
	s.store.UpdateGroupCounters(groupID, msgNum, lastCopy)
}

func (s *WhisperAppService) persistAllGroupCounters() {
	s.groupMu.Lock()
	groups := make(map[string]*WhisperGroupChannel, len(s.groupChannels))
	for k, v := range s.groupChannels {
		groups[k] = v
	}
	s.groupMu.Unlock()
	for id, grp := range groups {
		s.persistGroupCounters(id, grp)
	}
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
	normID := strings.ToLower(strings.TrimSpace(targetBundle.Identity.IDHex))
	s.mu.Lock()
	if existing, ok := s.sessions[normID]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	s.sessions[normID] = sess
	s.mu.Unlock()
	s.persistSession(normID, sess)
	return sess, nil
}

func (s *WhisperAppService) getOrCreateResponder(peerIDHex string) (*WhisperRatchetSession, error) {
	peerID := strings.ToLower(strings.TrimSpace(peerIDHex))
	s.mu.Lock()
	if existing, ok := s.sessions[peerID]; ok {
		s.mu.Unlock()
		return existing, nil
	}
	sess, err := NewWhisperResponderSession(s.profile, peerID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	s.sessions[peerID] = sess
	s.mu.Unlock()
	s.persistSession(peerID, sess)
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

func groupFileAAD(groupID string, epoch uint64, fileID, senderID string) []byte {
	var eb [8]byte
	binary.BigEndian.PutUint64(eb[:], epoch)
	out := make([]byte, 0, 48+len(groupID)+len(fileID)+len(senderID))
	out = append(out, []byte("qveil-whisper-group-file-v1:")...)
	out = append(out, []byte(groupID)...)
	out = append(out, ':')
	out = append(out, eb[:]...)
	out = append(out, ':')
	out = append(out, []byte(fileID)...)
	out = append(out, ':')
	out = append(out, []byte(strings.ToLower(strings.TrimSpace(senderID)))...)
	return out
}

func sealGroupFilePayload(grp *WhisperGroupChannel, senderID, fileID string, plaintext []byte) (epoch uint64, nonce []byte, ciphertext []byte, err error) {
	sender := strings.ToLower(strings.TrimSpace(senderID))
	grp.mu.Lock()
	if !grp.Members[sender] {
		grp.mu.Unlock()
		return 0, nil, nil, errors.New("FAIL-CLOSED: sender is not a member of group")
	}
	key := grp.GroupKey
	epoch = grp.Epoch
	groupID := grp.GroupID
	grp.mu.Unlock()
	defer zeroBytes(key[:])

	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return 0, nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return 0, nil, nil, err
	}
	aad := groupFileAAD(groupID, epoch, fileID, sender)
	ciphertext = aead.Seal(nil, nonce, plaintext, aad)
	return epoch, nonce, ciphertext, nil
}

func openGroupFilePayload(grp *WhisperGroupChannel, senderID, fileID string, epoch uint64, nonce, ciphertext []byte) ([]byte, error) {
	sender := strings.ToLower(strings.TrimSpace(senderID))
	grp.mu.Lock()
	if !grp.Members[sender] || epoch != grp.Epoch {
		grp.mu.Unlock()
		return nil, errors.New("FAIL-CLOSED: invalid group epoch or sender for file")
	}
	key := grp.GroupKey
	groupID := grp.GroupID
	grp.mu.Unlock()
	defer zeroBytes(key[:])

	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("FAIL-CLOSED: invalid group file nonce length")
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	aad := groupFileAAD(groupID, epoch, fileID, sender)
	pt, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("FAIL-CLOSED: group file AEAD authentication failed")
	}
	return pt, nil
}

// encryptWireEnvelopesForPeer serializes wire and encrypts it into 1 or more uniform 4112-byte
// WhisperEnvelopes under peerID's PQ ratchet session, persisting the updated ratchet state.
func (s *WhisperAppService) encryptWireEnvelopesForPeer(peerID string, wire whisperWirePayload, ratchet bool) ([]json.RawMessage, *WhisperEnvelope, error) {
	sess, err := s.getOrCreateInitiator(peerID, nil)
	if err != nil {
		return nil, nil, err
	}
	wireBytes, err := json.Marshal(wire)
	if err != nil {
		return nil, nil, err
	}
	if len(wireBytes) <= WhisperMaxPlaintext {
		env, err := sess.Encrypt(wireBytes, ratchet)
		if err != nil {
			return nil, nil, err
		}
		s.persistSession(peerID, sess)
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, nil, err
		}
		return []json.RawMessage{json.RawMessage(raw)}, env, nil
	}

	// Oversized wire payload (e.g. PQ group_msg ciphertext): split into uniform chunk envelopes.
	chunkCount := (len(wireBytes) + whisperRelayWireChunkBytes - 1) / whisperRelayWireChunkBytes
	if chunkCount > maxWhisperRelayFileChunks {
		return nil, nil, fmt.Errorf("wire payload %d bytes exceeds relay chunk limit", len(wireBytes))
	}
	setID := newWhisperMsgID()
	now := time.Now().UTC().Unix()
	envs := make([]json.RawMessage, 0, chunkCount)
	var firstEnv *WhisperEnvelope
	for i := 0; i < chunkCount; i++ {
		start := i * whisperRelayWireChunkBytes
		end := start + whisperRelayWireChunkBytes
		if end > len(wireBytes) {
			end = len(wireBytes)
		}
		chunkWire := whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindChunk,
			ChunkSetID:    setID,
			ChunkIndex:    i,
			ChunkCount:    chunkCount,
			ChunkDataB64:  base64.StdEncoding.EncodeToString(wireBytes[start:end]),
			TimestampUnix: now,
		}
		cBytes, err := json.Marshal(chunkWire)
		if err != nil {
			return nil, nil, err
		}
		env, err := sess.Encrypt(cBytes, ratchet && i == 0)
		if err != nil {
			return nil, nil, err
		}
		if firstEnv == nil {
			firstEnv = env
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, nil, err
		}
		envs = append(envs, json.RawMessage(raw))
	}
	s.persistSession(peerID, sess)
	return envs, firstEnv, nil
}

// encryptFileRelayEnvelopesForPeer encrypts file metadata + raw binary chunks into uniform
// 4112-byte WhisperEnvelopes under peerID's PQ ratchet session.
func (s *WhisperAppService) encryptFileRelayEnvelopesForPeer(peerID string, meta whisperRelayFileMeta, payload []byte) ([]json.RawMessage, error) {
	sess, err := s.getOrCreateInitiator(peerID, nil)
	if err != nil {
		return nil, err
	}
	chunkCount := (len(payload) + whisperRelayFileChunkBytes - 1) / whisperRelayFileChunkBytes
	if chunkCount == 0 {
		chunkCount = 1
	}
	if chunkCount > maxWhisperRelayFileChunks {
		return nil, fmt.Errorf("file size %d exceeds dead-drop relay capacity (%d KiB max; use direct P2P for larger files)", len(payload), (maxWhisperRelayFileChunks*whisperRelayFileChunkBytes)/1024)
	}
	meta.ChunkCount = chunkCount
	now := time.Now().UTC().Unix()
	metaWire := whisperWirePayload{
		V:             2,
		Kind:          whisperWireKindFileMeta,
		ID:            meta.MsgID,
		FileID:        meta.FileID,
		FileMeta:      &meta,
		TimestampUnix: now,
	}
	metaBytes, err := json.Marshal(metaWire)
	if err != nil {
		return nil, err
	}
	if len(metaBytes) > WhisperMaxPlaintext {
		return nil, errors.New("file metadata exceeds uniform cell limit")
	}

	envs := make([]json.RawMessage, 0, chunkCount+1)
	metaEnv, err := sess.Encrypt(metaBytes, false)
	if err != nil {
		return nil, err
	}
	rawMeta, err := json.Marshal(metaEnv)
	if err != nil {
		return nil, err
	}
	envs = append(envs, json.RawMessage(rawMeta))

	for i := 0; i < chunkCount; i++ {
		start := i * whisperRelayFileChunkBytes
		end := start + whisperRelayFileChunkBytes
		if end > len(payload) {
			end = len(payload)
		}
		chunkWire := whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindFileChunk,
			FileID:        meta.FileID,
			ChunkIndex:    i,
			ChunkCount:    chunkCount,
			ChunkDataB64:  base64.StdEncoding.EncodeToString(payload[start:end]),
			TimestampUnix: now,
		}
		cBytes, err := json.Marshal(chunkWire)
		if err != nil {
			return nil, err
		}
		env, err := sess.Encrypt(cBytes, false)
		if err != nil {
			return nil, err
		}
		rawChunk, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		envs = append(envs, json.RawMessage(rawChunk))
	}
	s.persistSession(peerID, sess)
	return envs, nil
}

func (s *WhisperAppService) queueOutboxItem(peerID, threadID, msgID, kind, relayOverride string, envs []json.RawMessage, sentCount int, lastErr string) string {
	if len(envs) == 0 || s.store == nil {
		return ""
	}
	item := WhisperOutboxItem{
		ID:            newWhisperMsgID(),
		PeerIDHex:     strings.ToLower(strings.TrimSpace(peerID)),
		ThreadID:      strings.ToLower(strings.TrimSpace(threadID)),
		MsgID:         msgID,
		Kind:          kind,
		RelayURL:      strings.TrimSpace(relayOverride),
		Envelopes:     envs,
		SentCount:     sentCount,
		CreatedAtUnix: time.Now().UTC().Unix(),
		NextRetryUnix: time.Now().UTC().Unix() + 5,
		Attempts:      1,
		LastError:     lastErr,
	}
	_ = s.store.EnqueueOutbox(item)
	return item.ID
}

// FlushOutbox retries all queued offline-encrypted envelopes whose backoff window has elapsed
// (or all queued items when forceNow is triggered via FlushOutboxNow). Returns number of items delivered.
func (s *WhisperAppService) FlushOutbox(ctx context.Context) int {
	return s.flushOutbox(ctx, false)
}

// FlushOutboxNow immediately attempts delivery of all queued encrypted outbox items ignoring backoff timers.
func (s *WhisperAppService) FlushOutboxNow(ctx context.Context) int {
	return s.flushOutbox(ctx, true)
}

func (s *WhisperAppService) flushOutbox(ctx context.Context, ignoreBackoff bool) int {
	if s.store == nil {
		return 0
	}
	items := s.store.ListOutbox()
	if len(items) == 0 {
		return 0
	}
	now := time.Now().UTC().Unix()
	delivered := 0
	dirty := false

	for _, it := range items {
		if !ignoreBackoff && it.NextRetryUnix > now {
			continue
		}
		relayURL, err := s.resolveRelayURL(it.RelayURL)
		if err != nil {
			continue
		}
		startIdx := it.SentCount
		if startIdx < 0 || startIdx > len(it.Envelopes) {
			startIdx = 0
		}
		_, _, sentNow, dropErr := s.dropEnvelopesToRelay(ctx, relayURL, it.PeerIDHex, it.Envelopes[startIdx:])
		if dropErr == nil {
			s.store.RemoveOutboxItem(it.ID)
			delivered++
			dirty = true
			if it.MsgID != "" && it.ThreadID != "" {
				if updated, ok := s.store.SetDeliveryState(it.ThreadID, it.MsgID, "sent"); ok {
					uCopy := updated
					s.publishEvent(WhisperEvent{
						Type:          "receipt",
						PeerIDHex:     it.ThreadID,
						MsgID:         it.MsgID,
						ReceiptKind:   "sent",
						Message:       &uCopy,
						TimestampUnix: now,
					})
				}
			}
			continue
		}
		it.SentCount = startIdx + sentNow
		it.Attempts++
		backoff := int64(5) << min(it.Attempts, 6)
		if backoff > 300 {
			backoff = 300
		}
		it.NextRetryUnix = now + backoff
		it.LastError = dropErr.Error()
		s.store.UpdateOutboxItem(it)
		dirty = true
	}

	if dirty {
		_ = s.store.Save()
	}
	return delivered
}

func (s *WhisperAppService) applyIncomingGroupInvite(inv whisperGroupInvitePayload, nowUnix int64) bool {
	if inv.GroupID == "" {
		return false
	}
	keyBytes, kErr := hex.DecodeString(inv.GroupKeyHex)
	if kErr != nil || len(keyBytes) != 32 {
		return false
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
		gCopy := cloneWhisperGroup(rec)
		s.publishEvent(WhisperEvent{
			Type:          "group",
			GroupID:       rec.GroupID,
			Group:         &gCopy,
			TimestampUnix: nowUnix,
		})
		return true
	}
	return false
}

func (s *WhisperAppService) tryAssembleRelayFile(peerID, fileID string, nowUnix int64) (*WhisperMessageRecord, bool) {
	key := peerID + ":" + fileID
	var meta whisperRelayFileMeta
	var assembled []byte

	s.chunkMu.Lock()
	fs, ok := s.incomingRelayFiles[key]
	if !ok || fs.meta == nil || fs.meta.ChunkCount <= 0 || len(fs.chunks) < fs.meta.ChunkCount {
		s.chunkMu.Unlock()
		return nil, false
	}
	meta = *fs.meta
	for i := 0; i < meta.ChunkCount; i++ {
		if _, exists := fs.chunks[i]; !exists {
			s.chunkMu.Unlock()
			return nil, false
		}
	}
	for i := 0; i < meta.ChunkCount; i++ {
		assembled = append(assembled, fs.chunks[i]...)
	}
	delete(s.incomingRelayFiles, key)
	s.chunkMu.Unlock()

	plaintext := assembled
	threadID := peerID
	if meta.GroupID != "" {
		s.groupMu.Lock()
		grp := s.groupChannels[meta.GroupID]
		s.groupMu.Unlock()
		if grp == nil {
			return nil, false
		}
		var err error
		plaintext, err = openGroupFilePayload(grp, peerID, meta.FileID, meta.GroupEpoch, meta.GroupNonce, assembled)
		if err != nil {
			return nil, false
		}
		threadID = strings.ToLower(strings.TrimSpace(meta.GroupID))
	}

	if int64(len(plaintext)) != meta.Size {
		return nil, false
	}
	dag, err := BuildSwarmDAG(plaintext)
	if err != nil || subtle.ConstantTimeCompare([]byte(strings.ToLower(dag.RootHex)), []byte(strings.ToLower(meta.MerkleRootHex))) != 1 {
		return nil, false
	}

	fullAtt := WhisperAttachment{
		FileID:        meta.FileID,
		Name:          meta.Name,
		MimeType:      meta.MimeType,
		Size:          meta.Size,
		MerkleRootHex: meta.MerkleRootHex,
		DataB64:       base64.StdEncoding.EncodeToString(plaintext),
	}
	s.store.PutMedia(fullAtt)

	msgID := meta.MsgID
	if msgID == "" {
		msgID = newWhisperMsgID()
	}
	bodyText := strings.TrimSpace(meta.Caption)
	if bodyText == "" {
		bodyText = meta.Name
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
		PeerIDHex:         threadID,
		SenderIDHex:       peerID,
		Direction:         "in",
		Body:              bodyText,
		ReplyToID:         strings.TrimSpace(meta.ReplyToID),
		AttachmentRootHex: meta.MerkleRootHex,
		AttachmentName:    meta.Name,
		TimestampUnix:     nowUnix,
		DeliveryState:     "delivered",
		Transport:         WhisperP2PStatusRelay,
		Attachment:        msgAtt,
	}
	if err := s.store.AppendMessage(rec); err != nil {
		return nil, false
	}
	s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
	recCopy := rec
	s.publishEvent(WhisperEvent{
		Type:          "message",
		PeerIDHex:     threadID,
		GroupID:       meta.GroupID,
		Message:       &recCopy,
		TimestampUnix: nowUnix,
	})
	s.emitIncomingNotification(threadID, peerID, rec.Body, false, "", nowUnix)
	return &rec, true
}

func (s *WhisperAppService) applyIncomingWirePayload(peerID string, pt []byte, epoch, msgNum uint64, fallbackID, transport string, nowUnix int64) (*WhisperMessageRecord, bool) {
	var wire whisperWirePayload
	isV2 := json.Unmarshal(pt, &wire) == nil && wire.V == 2
	if !isV2 || wire.Kind == "" || wire.Kind == whisperWireKindText {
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
			Epoch:             epoch,
			MsgNum:            msgNum,
			TimestampUnix:     ts,
			ExpiresAtUnix:     expiresAt,
			DeliveryState:     "delivered",
			Transport:         transport,
		}
		if rec.ExpiresAtUnix > 0 && nowUnix >= rec.ExpiresAtUnix {
			return nil, false
		}
		if err := s.store.AppendMessage(rec); err != nil {
			return nil, false
		}
		s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
		recCopy := rec
		s.publishEvent(WhisperEvent{
			Type:          "message",
			PeerIDHex:     peerID,
			Message:       &recCopy,
			TimestampUnix: nowUnix,
		})
		s.emitIncomingNotification(peerID, peerID, rec.Body, false, "", nowUnix)
		return &rec, true
	}

	switch wire.Kind {
	case whisperWireKindChunk:
		if wire.ChunkSetID == "" || wire.ChunkCount <= 0 || wire.ChunkCount > maxWhisperRelayFileChunks || wire.ChunkIndex < 0 || wire.ChunkIndex >= wire.ChunkCount {
			return nil, false
		}
		chunkRaw, err := base64.StdEncoding.DecodeString(wire.ChunkDataB64)
		if err != nil {
			return nil, false
		}
		key := peerID + ":" + wire.ChunkSetID
		var reassembled []byte
		s.chunkMu.Lock()
		cs, ok := s.incomingWireChunks[key]
		if !ok {
			if len(s.incomingWireChunks) >= 256 {
				s.chunkMu.Unlock()
				return nil, false
			}
			cs = &incomingWireChunkSet{
				chunks: make([][]byte, wire.ChunkCount),
				total:  wire.ChunkCount,
			}
			s.incomingWireChunks[key] = cs
		}
		if cs.total == wire.ChunkCount && cs.chunks[wire.ChunkIndex] == nil {
			cs.chunks[wire.ChunkIndex] = chunkRaw
			cs.received++
			cs.updatedAt = nowUnix
		}
		if cs.received == cs.total {
			delete(s.incomingWireChunks, key)
			for _, c := range cs.chunks {
				reassembled = append(reassembled, c...)
			}
		}
		s.chunkMu.Unlock()
		if len(reassembled) > 0 {
			return s.applyIncomingWirePayload(peerID, reassembled, epoch, msgNum, fallbackID, transport, nowUnix)
		}
		return nil, false

	case whisperWireKindGroupInvite:
		if wire.GroupInvite == nil {
			return nil, false
		}
		return nil, s.applyIncomingGroupInvite(*wire.GroupInvite, nowUnix)

	case whisperWireKindGroupMsg:
		if wire.GroupMsg == nil {
			return nil, false
		}
		s.groupMu.Lock()
		grp := s.groupChannels[wire.GroupMsg.GroupID]
		s.groupMu.Unlock()
		if grp == nil {
			return nil, false
		}
		innerPT, err := grp.OpenGroupMessage(peerID, wire.GroupMsg.Epoch, wire.GroupMsg.MsgNum, wire.GroupMsg.Nonce, wire.GroupMsg.Ciphertext)
		if err != nil {
			return nil, false
		}
		s.persistGroupCounters(wire.GroupMsg.GroupID, grp)
		fbID := wire.MsgID
		if fbID == "" {
			fbID = fallbackID
		}
		msgID, body, replyToID, attRoot, attName, ts, expiresAt := decodeWhisperPayload(innerPT, fbID, nowUnix)
		if replyToID == "" {
			replyToID = strings.TrimSpace(wire.ReplyToID)
		}
		rec := WhisperMessageRecord{
			ID:                msgID,
			PeerIDHex:         strings.ToLower(strings.TrimSpace(wire.GroupMsg.GroupID)),
			SenderIDHex:       peerID,
			Direction:         "in",
			Body:              body,
			ReplyToID:         replyToID,
			AttachmentRootHex: attRoot,
			AttachmentName:    attName,
			Epoch:             wire.GroupMsg.Epoch,
			MsgNum:            wire.GroupMsg.MsgNum,
			TimestampUnix:     ts,
			ExpiresAtUnix:     expiresAt,
			DeliveryState:     "delivered",
			Transport:         transport,
		}
		if err := s.store.AppendMessage(rec); err != nil {
			return nil, false
		}
		s.emitSyncDelta(SyncDeltaMessageUpsert, rec)
		recCopy := rec
		s.publishEvent(WhisperEvent{
			Type:          "message",
			PeerIDHex:     rec.PeerIDHex,
			GroupID:       wire.GroupMsg.GroupID,
			Message:       &recCopy,
			TimestampUnix: nowUnix,
		})
		s.emitIncomingNotification(rec.PeerIDHex, peerID, rec.Body, false, "", nowUnix)
		return &rec, true

	case whisperWireKindFileMeta:
		if wire.FileMeta == nil || strings.TrimSpace(wire.FileMeta.FileID) == "" {
			return nil, false
		}
		if wire.FileMeta.ChunkCount <= 0 || wire.FileMeta.ChunkCount > maxWhisperRelayFileChunks || wire.FileMeta.Size <= 0 || wire.FileMeta.Size > whisperP2PDefaultMaxFileBytes {
			return nil, false
		}
		metaCopy := *wire.FileMeta
		key := peerID + ":" + metaCopy.FileID
		s.chunkMu.Lock()
		fs, ok := s.incomingRelayFiles[key]
		if !ok {
			if len(s.incomingRelayFiles) >= 128 {
				s.chunkMu.Unlock()
				return nil, false
			}
			fs = &incomingRelayFileSet{chunks: make(map[int][]byte, metaCopy.ChunkCount)}
			s.incomingRelayFiles[key] = fs
		}
		fs.meta = &metaCopy
		fs.updatedAt = nowUnix
		s.chunkMu.Unlock()
		return s.tryAssembleRelayFile(peerID, metaCopy.FileID, nowUnix)

	case whisperWireKindFileChunk:
		fileID := strings.TrimSpace(wire.FileID)
		if fileID == "" || wire.ChunkCount <= 0 || wire.ChunkCount > maxWhisperRelayFileChunks || wire.ChunkIndex < 0 || wire.ChunkIndex >= wire.ChunkCount {
			return nil, false
		}
		chunkRaw, err := base64.StdEncoding.DecodeString(wire.ChunkDataB64)
		if err != nil {
			return nil, false
		}
		key := peerID + ":" + fileID
		s.chunkMu.Lock()
		fs, ok := s.incomingRelayFiles[key]
		if !ok {
			if len(s.incomingRelayFiles) >= 128 {
				s.chunkMu.Unlock()
				return nil, false
			}
			fs = &incomingRelayFileSet{chunks: make(map[int][]byte, wire.ChunkCount)}
			s.incomingRelayFiles[key] = fs
		}
		if _, exists := fs.chunks[wire.ChunkIndex]; !exists {
			fs.chunks[wire.ChunkIndex] = chunkRaw
		}
		fs.updatedAt = nowUnix
		s.chunkMu.Unlock()
		return s.tryAssembleRelayFile(peerID, fileID, nowUnix)

	case whisperWireKindReact:
		threadID := peerID
		if wire.TargetID != "" {
			if _, ok := s.store.GetGroup(wire.TargetID); ok {
				threadID = strings.ToLower(strings.TrimSpace(wire.TargetID))
			}
		}
		if updated, ok := s.store.ToggleReaction(threadID, wire.MsgID, wire.Emoji, peerID); ok {
			s.emitSyncDelta(SyncDeltaReaction, map[string]any{
				"threadId": threadID, "msgId": wire.MsgID, "emoji": wire.Emoji, "senderId": peerID,
			})
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "reaction",
				PeerIDHex:     threadID,
				MsgID:         wire.MsgID,
				Emoji:         wire.Emoji,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return nil, true
		}
		return nil, false

	case whisperWireKindEdit:
		threadID := peerID
		if wire.TargetID != "" {
			if _, ok := s.store.GetGroup(wire.TargetID); ok {
				threadID = strings.ToLower(strings.TrimSpace(wire.TargetID))
			}
		}
		existing, ok := s.store.GetMessage(threadID, wire.MsgID)
		if !ok || existing.Direction != "in" || (existing.SenderIDHex != "" && existing.SenderIDHex != peerID) {
			return nil, false
		}
		if updated, ok := s.store.EditMessage(threadID, wire.MsgID, wire.Body, nowUnix); ok {
			s.emitSyncDelta(SyncDeltaMessageEdit, updated)
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "edit",
				PeerIDHex:     threadID,
				MsgID:         wire.MsgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return nil, true
		}
		return nil, false

	case whisperWireKindDelete:
		threadID := peerID
		if wire.TargetID != "" {
			if _, ok := s.store.GetGroup(wire.TargetID); ok {
				threadID = strings.ToLower(strings.TrimSpace(wire.TargetID))
			}
		}
		existing, ok := s.store.GetMessage(threadID, wire.MsgID)
		if !ok || existing.Direction != "in" || (existing.SenderIDHex != "" && existing.SenderIDHex != peerID) {
			return nil, false
		}
		if updated, ok := s.store.DeleteMessage(threadID, wire.MsgID); ok {
			s.emitSyncDelta(SyncDeltaMessageDelete, map[string]any{"threadId": threadID, "msgId": wire.MsgID})
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "delete",
				PeerIDHex:     threadID,
				MsgID:         wire.MsgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return nil, true
		}
		return nil, false

	case whisperWireKindReceipt:
		kind := strings.ToLower(strings.TrimSpace(wire.ReceiptKind))
		if kind != "delivered" && kind != "read" {
			return nil, false
		}
		if wire.MsgID != "" {
			if updated, ok := s.store.SetDeliveryState(peerID, wire.MsgID, kind); ok {
				uCopy := updated
				s.publishEvent(WhisperEvent{
					Type:          "receipt",
					PeerIDHex:     peerID,
					MsgID:         wire.MsgID,
					ReceiptKind:   kind,
					Message:       &uCopy,
					TimestampUnix: nowUnix,
				})
				return nil, true
			}
		} else if kind == "read" {
			if s.store.MarkThreadRead(peerID, "") > 0 {
				s.publishEvent(WhisperEvent{
					Type:          "receipt",
					PeerIDHex:     peerID,
					ReceiptKind:   "read",
					TimestampUnix: nowUnix,
				})
				return nil, true
			}
		}
		return nil, false

	case whisperWireKindCallSignal:
		if wire.CallSignal == nil || !isValidCallSignalKind(wire.CallSignal.Kind) || strings.TrimSpace(wire.CallSignal.CallID) == "" {
			return nil, false
		}
		sigCopy := *wire.CallSignal
		sigCopy.Kind = strings.ToLower(strings.TrimSpace(sigCopy.Kind))
		sigCopy.PeerIDHex = peerID
		if sigCopy.TimestampUnix == 0 {
			sigCopy.TimestampUnix = nowUnix
		}
		s.publishEvent(WhisperEvent{
			Type:          "call_signal",
			PeerIDHex:     peerID,
			CallSignal:    &sigCopy,
			TimestampUnix: nowUnix,
		})
		if sigCopy.Kind == "call_offer" {
			s.emitIncomingNotification(peerID, peerID, "", true, sigCopy.MediaMode, nowUnix)
		}
		return nil, true
	}
	return nil, false
}

// Poll fetches incoming envelopes from the dead-drop relay (today and yesterday UTC tags),
// retries due outbox items, handles out-of-order delivery across/within epochs, decrypts and
// applies messages, files, voice notes, group invites/messages, reactions, edits, deletes,
// pulls multi-device sync deltas via OpenDelta(), persists state in WhisperStore, and broadcasts SSE events.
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
	var todayFetchErr error
	anyOK := false

	for idx, tag := range tags {
		items, fErr := s.fetchMailboxItems(ctx, cli, relayURL, tag, true)
		if fErr != nil {
			lastFetchErr = fErr
			if idx == len(tags)-1 {
				todayFetchErr = fErr
			}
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
	if todayFetchErr != nil && len(pending) == 0 {
		return nil, viaVPN, todayFetchErr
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
			var usedSess *WhisperRatchetSession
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
					usedSess = sess
				}
			} else {
				// Non-ratchet envelope without SenderPub: try active sessions (failed AEAD never mutates session state).
				for _, entry := range s.sessionSnapshot() {
					candPT, candErr := entry.sess.Decrypt(&p.env)
					if candErr == nil {
						pt = candPT
						peerID = entry.peerID
						usedSess = entry.sess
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
			if usedSess != nil {
				s.persistSession(peerID, usedSess)
				storeDirty = true
			}
			fallbackID := p.itemID
			if fallbackID == "" {
				fallbackID = newWhisperMsgID()
			}
			if p.itemID != "" {
				s.store.MarkDeadDropIDSeen(p.itemID, now)
				storeDirty = true
			}
			rec, changed := s.applyIncomingWirePayload(peerID, pt, p.env.Epoch, p.env.MsgNum, fallbackID, WhisperP2PStatusRelay, nowUnix)
			if changed {
				storeDirty = true
			}
			if rec != nil {
				received = append(received, *rec)
			}
		}
		pending = remaining
		if len(pending) == 0 || !progressed {
			break
		}
	}

	// Wave 120A (A-4): Pull and apply encrypted multi-device sync deltas from the opaque sync mailbox.
	if appliedSync, syncErr := s.pollSyncDeltasLocked(ctx, cli, relayURL, now); syncErr == nil && appliedSync > 0 {
		storeDirty = true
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

// PollSyncDeltas pulls encrypted multi-device sync deltas from the opaque SyncMailboxID on the relay,
// authenticates & decrypts them via syncEngine.OpenDelta(), and applies them to local WhisperStore.
func (s *WhisperAppService) PollSyncDeltas(ctx context.Context, relayOverride string) (int, error) {
	s.pollMu.Lock()
	defer s.pollMu.Unlock()

	relayURL, err := s.resolveRelayURL(relayOverride)
	if err != nil {
		return 0, err
	}
	cli, _, err := s.httpClient()
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	applied, err := s.pollSyncDeltasLocked(ctx, cli, relayURL, now)
	if err != nil {
		return applied, err
	}
	if applied > 0 {
		if saveErr := s.store.Save(); saveErr != nil {
			return applied, saveErr
		}
	}
	return applied, nil
}

func packSyncDeltaEnvelopes(sealed []byte) ([]json.RawMessage, error) {
	if len(sealed) == 0 {
		return nil, errors.New("empty sealed sync delta")
	}
	totalChunks := (len(sealed) + whisperSyncChunkMaxData - 1) / whisperSyncChunkMaxData
	if totalChunks <= 0 || totalChunks > maxWhisperRelayFileChunks {
		return nil, fmt.Errorf("sync delta size %d exceeds chunk limit", len(sealed))
	}
	var setID [16]byte
	if _, err := io.ReadFull(rand.Reader, setID[:]); err != nil {
		return nil, err
	}
	cellLen := WhisperCellSize + chacha20poly1305.Overhead
	out := make([]json.RawMessage, 0, totalChunks)
	for i := 0; i < totalChunks; i++ {
		start := i * whisperSyncChunkMaxData
		end := start + whisperSyncChunkMaxData
		if end > len(sealed) {
			end = len(sealed)
		}
		chunk := sealed[start:end]
		buf := make([]byte, cellLen)
		off := copy(buf, whisperSyncChunkMagic)
		off += copy(buf[off:], setID[:])
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(i))
		off += 2
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(totalChunks))
		off += 2
		binary.BigEndian.PutUint16(buf[off:off+2], uint16(len(chunk)))
		off += 2
		off += copy(buf[off:], chunk)
		if off < len(buf) {
			_, _ = io.ReadFull(rand.Reader, buf[off:])
		}
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		_, _ = io.ReadFull(rand.Reader, nonce)
		env := WhisperEnvelope{
			Version:    whisperSyncEnvelopeVersion,
			Nonce:      nonce,
			Ciphertext: buf,
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		out = append(out, json.RawMessage(raw))
	}
	return out, nil
}

func (s *WhisperAppService) unpackSyncDeltaItem(raw json.RawMessage, nowUnix int64) ([]byte, bool) {
	// Format 1: Uniform 4112-byte WhisperEnvelope carrying chunked sealed sync delta.
	var env WhisperEnvelope
	if json.Unmarshal(raw, &env) == nil && env.Version == whisperSyncEnvelopeVersion &&
		len(env.Ciphertext) == WhisperCellSize+chacha20poly1305.Overhead &&
		string(env.Ciphertext[:len(whisperSyncChunkMagic)]) == whisperSyncChunkMagic {
		off := len(whisperSyncChunkMagic)
		setIDHex := hex.EncodeToString(env.Ciphertext[off : off+16])
		off += 16
		chunkIdx := int(binary.BigEndian.Uint16(env.Ciphertext[off : off+2]))
		off += 2
		chunkCount := int(binary.BigEndian.Uint16(env.Ciphertext[off : off+2]))
		off += 2
		chunkLen := int(binary.BigEndian.Uint16(env.Ciphertext[off : off+2]))
		off += 2
		if chunkCount <= 0 || chunkCount > maxWhisperRelayFileChunks || chunkIdx < 0 || chunkIdx >= chunkCount || chunkLen <= 0 || off+chunkLen > len(env.Ciphertext) {
			return nil, false
		}
		data := bytes.Clone(env.Ciphertext[off : off+chunkLen])
		if chunkCount == 1 {
			return data, true
		}
		s.chunkMu.Lock()
		cs, ok := s.incomingSyncChunks[setIDHex]
		if !ok {
			if len(s.incomingSyncChunks) >= 256 {
				s.chunkMu.Unlock()
				return nil, false
			}
			cs = &incomingSyncChunkSet{
				chunks: make([][]byte, chunkCount),
				total:  chunkCount,
			}
			s.incomingSyncChunks[setIDHex] = cs
		}
		if cs.total == chunkCount && cs.chunks[chunkIdx] == nil {
			cs.chunks[chunkIdx] = data
			cs.received++
			cs.updatedAt = nowUnix
		}
		var assembled []byte
		if cs.received == cs.total {
			delete(s.incomingSyncChunks, setIDHex)
			for _, c := range cs.chunks {
				assembled = append(assembled, c...)
			}
		}
		s.chunkMu.Unlock()
		if len(assembled) > 0 {
			return assembled, true
		}
		return nil, false
	}

	// Format 2: Legacy {"v":1,"delta":"<base64url>","kind":"sync_delta"} fallback.
	var legacy struct {
		V     int    `json:"v"`
		Delta string `json:"delta"`
		Kind  string `json:"kind"`
	}
	if json.Unmarshal(raw, &legacy) == nil && legacy.Kind == "sync_delta" && legacy.Delta != "" {
		if b, err := base64.RawURLEncoding.DecodeString(legacy.Delta); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

func (s *WhisperAppService) pollSyncDeltasLocked(ctx context.Context, cli *http.Client, relayURL string, now time.Time) (int, error) {
	s.syncMu.Lock()
	eng := s.syncEngine
	if eng == nil {
		s.syncMu.Unlock()
		return 0, nil
	}
	mailboxID := eng.SyncMailboxID()
	localDevID := eng.DeviceID()
	s.syncMu.Unlock()

	if len(mailboxID) != 64 {
		return 0, nil
	}
	// Never pass ?burn=1 on the shared multi-device sync mailbox so all linked devices can pull deltas.
	items, err := s.fetchMailboxItems(ctx, cli, relayURL, mailboxID, false)
	if err != nil {
		return 0, err
	}

	applied := 0
	nowUnix := now.Unix()
	for _, it := range items {
		seenKey := "sync:" + it.ID
		if it.ID != "" && s.store.HasSeenDeadDropID(seenKey) {
			continue
		}
		sealed, ready := s.unpackSyncDeltaItem(it.Envelope, nowUnix)
		if !ready {
			continue
		}
		s.syncMu.Lock()
		delta, openErr := eng.OpenDelta(sealed)
		if openErr == nil {
			s.persistSyncStateLocked()
		}
		s.syncMu.Unlock()

		if errors.Is(openErr, ErrDuplicateSyncDelta) {
			if it.ID != "" {
				s.store.MarkDeadDropIDSeen(seenKey, now)
			}
			continue
		}
		if openErr != nil || delta == nil {
			continue
		}
		if it.ID != "" {
			s.store.MarkDeadDropIDSeen(seenKey, now)
		}
		if delta.OriginDeviceID == localDevID {
			continue
		}
		if s.applySyncDelta(delta, nowUnix) {
			applied++
			s.store.SetSyncCursor(mailboxID, delta.Timestamp)
		}
	}
	return applied, nil
}

func (s *WhisperAppService) applySyncDelta(delta *WhisperSyncDelta, nowUnix int64) bool {
	if delta == nil || len(delta.Payload) == 0 {
		return false
	}
	switch delta.Kind {
	case SyncDeltaMessageUpsert:
		var rec WhisperMessageRecord
		if err := json.Unmarshal(delta.Payload, &rec); err != nil || rec.PeerIDHex == "" {
			return false
		}
		if rec.Direction != "in" && rec.Direction != "out" {
			rec.Direction = "out"
		}
		if err := s.store.AppendMessage(rec); err != nil {
			return false
		}
		recCopy := rec
		s.publishEvent(WhisperEvent{
			Type:          "message",
			PeerIDHex:     rec.PeerIDHex,
			Message:       &recCopy,
			TimestampUnix: nowUnix,
		})
		return true

	case SyncDeltaMessageEdit:
		var p struct {
			ThreadID  string `json:"threadId"`
			PeerIDHex string `json:"peerIdHex"`
			ID        string `json:"id"`
			MsgID     string `json:"msgId"`
			Body      string `json:"body"`
			EditedAt  int64  `json:"editedAt"`
		}
		if err := json.Unmarshal(delta.Payload, &p); err != nil {
			return false
		}
		threadID := strings.TrimSpace(p.ThreadID)
		if threadID == "" {
			threadID = strings.TrimSpace(p.PeerIDHex)
		}
		msgID := strings.TrimSpace(p.MsgID)
		if msgID == "" {
			msgID = strings.TrimSpace(p.ID)
		}
		if threadID == "" || msgID == "" {
			return false
		}
		if updated, ok := s.store.EditMessage(threadID, msgID, p.Body, p.EditedAt); ok {
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "edit",
				PeerIDHex:     threadID,
				MsgID:         msgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return true
		}
		return false

	case SyncDeltaMessageDelete:
		var p struct {
			ThreadID  string `json:"threadId"`
			PeerIDHex string `json:"peerIdHex"`
			ID        string `json:"id"`
			MsgID     string `json:"msgId"`
		}
		if err := json.Unmarshal(delta.Payload, &p); err != nil {
			return false
		}
		threadID := strings.TrimSpace(p.ThreadID)
		if threadID == "" {
			threadID = strings.TrimSpace(p.PeerIDHex)
		}
		msgID := strings.TrimSpace(p.MsgID)
		if msgID == "" {
			msgID = strings.TrimSpace(p.ID)
		}
		if threadID == "" || msgID == "" {
			return false
		}
		if updated, ok := s.store.DeleteMessage(threadID, msgID); ok {
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "delete",
				PeerIDHex:     threadID,
				MsgID:         msgID,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return true
		}
		return false

	case SyncDeltaReaction:
		var p struct {
			ThreadID  string `json:"threadId"`
			PeerIDHex string `json:"peerIdHex"`
			MsgID     string `json:"msgId"`
			ID        string `json:"id"`
			Emoji     string `json:"emoji"`
			SenderID  string `json:"senderId"`
		}
		if err := json.Unmarshal(delta.Payload, &p); err != nil {
			return false
		}
		threadID := strings.TrimSpace(p.ThreadID)
		if threadID == "" {
			threadID = strings.TrimSpace(p.PeerIDHex)
		}
		msgID := strings.TrimSpace(p.MsgID)
		if msgID == "" {
			msgID = strings.TrimSpace(p.ID)
		}
		senderID := strings.TrimSpace(p.SenderID)
		if senderID == "" {
			senderID = strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
		}
		if updated, ok := s.store.ToggleReaction(threadID, msgID, p.Emoji, senderID); ok {
			uCopy := updated
			s.publishEvent(WhisperEvent{
				Type:          "reaction",
				PeerIDHex:     threadID,
				MsgID:         msgID,
				Emoji:         p.Emoji,
				Message:       &uCopy,
				TimestampUnix: nowUnix,
			})
			return true
		}
		return false

	case SyncDeltaContactUpsert:
		var c WhisperContact
		if err := json.Unmarshal(delta.Payload, &c); err != nil || c.IDHex == "" {
			return false
		}
		if err := VerifyPreKeyBundle(c.Bundle); err != nil {
			return false
		}
		if err := s.store.UpsertContact(c); err != nil {
			return false
		}
		if s.p2p != nil && strings.TrimSpace(c.P2PAddr) != "" {
			s.p2p.RegisterPeer(c.IDHex, c.P2PAddr)
		}
		cCopy := cloneWhisperContact(c)
		s.publishEvent(WhisperEvent{
			Type:          "contact",
			PeerIDHex:     c.IDHex,
			Contact:       &cCopy,
			TimestampUnix: nowUnix,
		})
		return true

	case SyncDeltaGroupUpsert:
		var g WhisperGroupRecord
		if err := json.Unmarshal(delta.Payload, &g); err != nil || g.GroupID == "" {
			return false
		}
		if err := s.store.UpsertGroup(g); err != nil {
			return false
		}
		s.rehydrateGroupsFromStore()
		gCopy := cloneWhisperGroup(g)
		s.publishEvent(WhisperEvent{
			Type:          "group",
			GroupID:       g.GroupID,
			Group:         &gCopy,
			TimestampUnix: nowUnix,
		})
		return true

	case SyncDeltaReadCursor:
		var p struct {
			PeerIDHex     string `json:"peerIdHex"`
			ThreadID      string `json:"threadId"`
			MsgID         string `json:"msgId"`
			LastReadMsgID string `json:"lastReadMsgId"`
		}
		if err := json.Unmarshal(delta.Payload, &p); err != nil {
			return false
		}
		peerID := strings.TrimSpace(p.PeerIDHex)
		if peerID == "" {
			peerID = strings.TrimSpace(p.ThreadID)
		}
		msgID := strings.TrimSpace(p.MsgID)
		if msgID == "" {
			msgID = strings.TrimSpace(p.LastReadMsgID)
		}
		if peerID == "" {
			return false
		}
		if s.store.MarkThreadRead(peerID, msgID) > 0 {
			s.publishEvent(WhisperEvent{
				Type:          "receipt",
				PeerIDHex:     peerID,
				MsgID:         msgID,
				ReceiptKind:   "read",
				TimestampUnix: nowUnix,
			})
			return true
		}
		return false

	case SyncDeltaDeviceAdd:
		var dev LinkedDevice
		if err := json.Unmarshal(delta.Payload, &dev); err != nil || dev.DeviceID == "" {
			return false
		}
		s.syncMu.Lock()
		var regErr error
		if s.syncEngine != nil {
			regErr = s.syncEngine.RegisterDevice(dev)
			if regErr == nil {
				s.persistSyncStateLocked()
			}
		}
		s.syncMu.Unlock()
		if regErr != nil {
			return false
		}
		s.publishEvent(WhisperEvent{Type: "devices", TimestampUnix: nowUnix})
		return true

	case SyncDeltaDeviceRevoke:
		s.publishEvent(WhisperEvent{Type: "devices", TimestampUnix: nowUnix})
		return true
	}
	return false
}

const whisperLockedHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Q-Veil Whisper — Authentication Required</title>
<style>body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#06090f;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}.card{max-width:440px;padding:28px;border-radius:14px;background:#0b101a;border:1px solid rgba(148,163,184,0.18)}h1{margin:0 0 10px;font-size:17px;color:#22d3ee}p{margin:0;font-size:13.5px;line-height:1.55;color:#cbd5e1}</style>
</head><body><div class="card"><h1>Q-Veil Whisper Locked</h1><p>Local session authentication is required. Open Whisper via its native launcher or authenticate using <code>/?token=&lt;token&gt;</code>.</p></div></body></html>`

func (s *WhisperAppService) validAuthToken(candidate string) bool {
	if candidate == "" || s.authToken == "" || len(candidate) != len(s.authToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.authToken)) == 1
}

func (s *WhisperAppService) isAuthenticated(r *http.Request) bool {
	if tok := strings.TrimSpace(r.Header.Get("X-QVeil-Token")); tok != "" && s.validAuthToken(tok) {
		return true
	}
	if c, err := r.Cookie(WhisperSessionCookieName); err == nil && c != nil && s.validAuthToken(c.Value) {
		return true
	}
	return false
}

func isLoopbackOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	h := strings.Trim(strings.ToLower(u.Hostname()), "[]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (s *WhisperAppService) requireWhisperAuth(w http.ResponseWriter, r *http.Request) bool {
	if !s.isAuthenticated(r) {
		http.Error(w, "unauthorized: missing or invalid Whisper session token", http.StatusUnauthorized)
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		if !isLoopbackOriginAllowed(r) {
			http.Error(w, "cross-origin request blocked", http.StatusForbidden)
			return false
		}
	}
	return true
}

func (s *WhisperAppService) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *WhisperAppService) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", WhisperUIContentSecurityPolicy)

	if r.URL.Query().Has("token") {
		tok := r.URL.Query().Get("token")
		if !s.validAuthToken(tok) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, whisperLockedHTML)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     WhisperSessionCookieName,
			Value:    s.authToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}

	if !s.isAuthenticated(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, whisperLockedHTML)
		return
	}

	renderedHTML := strings.ReplaceAll(WhisperDashboardHTML, "__QVEIL_CSRF_TOKEN__", s.authToken)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, renderedHTML)
}

func (s *WhisperAppService) forwardToDesktopController(w http.ResponseWriter, r *http.Request, dcHandler http.Handler, forceEphemeralSOCKS bool) {
	if !s.requireWhisperAuth(w, r) {
		return
	}
	reqCopy := r.Clone(r.Context())
	// Ensure DesktopController's X-QVeil-Token check accepts authenticated session-cookie requests.
	if reqCopy.Header.Get("X-QVeil-Token") == "" {
		reqCopy.Header = r.Header.Clone()
		reqCopy.Header.Set("X-QVeil-Token", s.authToken)
	}
	if forceEphemeralSOCKS && r.Method == http.MethodPost {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		if err != nil {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var payload map[string]any
		if len(bytes.TrimSpace(raw)) == 0 {
			payload = make(map[string]any)
		} else if err := json.Unmarshal(raw, &payload); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if cur, _ := payload["socksListen"].(string); strings.TrimSpace(cur) == "" {
			payload["socksListen"] = DefaultWhisperSOCKSListen
		}
		reencoded, err := json.Marshal(payload)
		if err != nil {
			http.Error(w, "encode connect request failed", http.StatusInternalServerError)
			return
		}
		reqCopy.Body = io.NopCloser(bytes.NewReader(reencoded))
		reqCopy.ContentLength = int64(len(reencoded))
	}
	dcHandler.ServeHTTP(w, reqCopy)
}

// Handler returns the standalone loopback HTTP UI + JSON + SSE handler for Q-Veil Whisper
// with strict local authentication on ALL routes (except /healthz and /api/whisper/health)
// and mounts DesktopController's VPN control endpoints (/api/status, /api/connect,
// /api/disconnect, /api/rekey, /api/audit) with ephemeral SOCKS5 default ("127.0.0.1:0").
func (s *WhisperAppService) Handler() http.Handler {
	return s.HandlerWithOptions(s.allowLAN)
}

// HandlerWithOptions builds the Whisper HTTP handler with configurable allowLAN Host checking.
func (s *WhisperAppService) HandlerWithOptions(allowLAN bool) http.Handler {
	mux := http.NewServeMux()
	dcHandler := s.DesktopController.Handler()

	// Unauthenticated readiness endpoints returning strictly {"ok":true} with zero sensitive data.
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/api/whisper/health", s.handleHealth)

	// Authenticated Whisper Web UI & cookie bootstrap (/?token=<tok> -> Set-Cookie + 302 /).
	mux.HandleFunc("/", s.handleRoot)

	// Mount DesktopController VPN Shield routes behind Whisper auth, defaulting /api/connect SOCKSListen to 127.0.0.1:0.
	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		s.forwardToDesktopController(w, r, dcHandler, true)
	})
	for _, route := range []string{"/api/status", "/api/disconnect", "/api/rekey", "/api/audit"} {
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
			s.forwardToDesktopController(w, r, dcHandler, false)
		})
	}

	authed := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.requireWhisperAuth(w, r) {
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/api/whisper/profile", authed(s.handleProfile))
	mux.HandleFunc("/api/whisper/contacts", authed(s.handleContacts))
	mux.HandleFunc("/api/whisper/contacts/verify", authed(s.handleContactVerify))
	mux.HandleFunc("/api/whisper/messages", authed(s.handleMessages))
	mux.HandleFunc("/api/whisper/send", authed(s.handleSend))
	mux.HandleFunc("/api/whisper/poll", authed(s.handlePoll))
	mux.HandleFunc("/api/whisper/events", authed(s.handleEvents))

	// Wave 102B + 120A: P2P, Groups, Rich Messaging, Media, Search & Multi-Device Sync
	mux.HandleFunc("/api/whisper/p2p/status", authed(s.handleP2PStatus))
	mux.HandleFunc("/api/whisper/groups", authed(s.handleGroups))
	mux.HandleFunc("/api/whisper/groups/send", authed(s.handleGroupSend))
	mux.HandleFunc("/api/whisper/react", authed(s.handleReact))
	mux.HandleFunc("/api/whisper/edit", authed(s.handleEdit))
	mux.HandleFunc("/api/whisper/delete", authed(s.handleDelete))
	mux.HandleFunc("/api/whisper/typing", authed(s.handleTyping))
	mux.HandleFunc("/api/whisper/read", authed(s.handleRead))
	mux.HandleFunc("/api/whisper/upload", authed(s.handleUpload))
	mux.HandleFunc("/api/whisper/media/", authed(s.handleMedia))
	mux.HandleFunc("/api/whisper/search", authed(s.handleSearch))
	mux.HandleFunc("/api/whisper/devices", authed(s.handleDevices))
	mux.HandleFunc("/api/whisper/devices/link", authed(s.handleDevicesLink))
	mux.HandleFunc("/api/whisper/devices/redeem", authed(s.handleDevicesRedeem))
	mux.HandleFunc("/api/whisper/devices/revoke", authed(s.handleDevicesRevoke))

	// Wave 124C: 1:1 PQ-Encrypted Voice/Video Calling, Preferences & In-App Update Check
	mux.HandleFunc("/api/whisper/call/signal", authed(s.handleCallSignal))
	mux.HandleFunc("/api/whisper/update-check", authed(s.handleUpdateCheck))
	mux.HandleFunc("/api/whisper/preferences", authed(s.handlePreferences))

	// Background Q-Veil Async File Drop receiver (zero open browser tab required)
	mux.HandleFunc("/api/whisper/drop/receive", authed(s.handleDropReceive))
	mux.HandleFunc("/api/whisper/drop/jobs", authed(s.handleDropJobs))

	// Strict loopback Host-header & anti-framing guard matching DesktopController.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowLAN {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.Trim(strings.ToLower(host), "[]")
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				http.Error(w, "forbidden host (DNS rebinding blocked)", http.StatusForbidden)
				return
			}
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
		"idHex":               s.profile.Identity.IDHex,
		"displayName":         s.displayName,
		"p2pAddr":             s.P2PAddr(),
		"relayUrl":            s.relayURL,
		"bundle":              s.profile.Bundle,
		"mailboxTag":          WhisperMailboxTag(s.profile.Identity.IDHex, time.Now().UTC().Format("2006-01-02")),
		"vpnConnected":        s.vpnConnected(),
		"requireVpn":          s.requireVPN,
		"showMessagePreviews": s.showMessagePreviews.Load(),
	})
}

func (s *WhisperAppService) handleContacts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"contacts": s.store.ListContacts()})

	case http.MethodPost:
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
		Kind:              whisperWireKindText,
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
	s.persistSession(peerID, sess)

	// Wave 102B + 120A: Try direct P2P first when peer has a registered P2PAddr, seamlessly falling back to relay,
	// and queueing encrypted envelopes into the persistent outbox if both P2P and relay fail.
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
				_ = s.store.Save()
				http.Error(w, p2pErr.Error(), http.StatusBadGateway)
				return
			}
		}
	}

	var expiresAt int64
	if req.ExpiresInSeconds > 0 {
		expiresAt = now + req.ExpiresInSeconds
	}
	deliveryState := "sent"
	delivered := sentViaP2P
	var outboxID string
	var sendErr error

	if !sentViaP2P {
		envBytes, mErr := json.Marshal(env)
		if mErr != nil {
			http.Error(w, mErr.Error(), http.StatusInternalServerError)
			return
		}
		relayURL, rErr := s.resolveRelayURL(req.RelayURL)
		if rErr != nil {
			sendErr = rErr
		} else {
			tag, viaVPN, sendErr = s.dropEnvelope(r.Context(), relayURL, peerID, envBytes)
			if sendErr == nil {
				delivered = true
				transport = WhisperP2PStatusRelay
			}
		}
		if !delivered {
			deliveryState = "queued_offline"
			transport = "queued_offline"
			outboxID = s.queueOutboxItem(peerID, peerID, msgID, whisperWireKindText, req.RelayURL, []json.RawMessage{json.RawMessage(envBytes)}, 0, sendErr.Error())
		}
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
		DeliveryState:     deliveryState,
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
	if !delivered {
		w.WriteHeader(http.StatusServiceUnavailable)
		errText := "peer and relay unreachable; encrypted message queued offline"
		if sendErr != nil {
			errText = sendErr.Error()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":     false,
			"delivery":      "queued_offline",
			"deliveryState": deliveryState,
			"queued":        true,
			"outboxId":      outboxID,
			"error":         errText,
			"message":       rec,
			"epoch":         env.Epoch,
			"msgNum":        env.MsgNum,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":     true,
		"delivery":      "sent",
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
	var req struct {
		RelayURL string `json:"relayUrl,omitempty"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
	}
	flushed := s.FlushOutbox(r.Context())
	msgs, viaVPN, err := s.Poll(r.Context(), req.RelayURL)
	if err != nil {
		status := http.StatusBadGateway
		if s.requireVPN && !s.vpnConnected() && s.upstreamSOCKS5 == "" {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"messages":      msgs,
		"count":         len(msgs),
		"viaVpn":        viaVPN,
		"outboxFlushed": flushed,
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
		lastNum := make(map[string]uint64, len(g.LastMsgNum))
		for k, v := range g.LastMsgNum {
			lastNum[k] = v
		}
		s.groupMu.Lock()
		s.groupChannels[g.GroupID] = &WhisperGroupChannel{
			GroupID:    g.GroupID,
			Epoch:      epoch,
			GroupKey:   key,
			MsgNum:     g.MsgNum,
			Members:    members,
			lastMsgNum: lastNum,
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

// emitSyncDelta seals an encrypted WhisperSyncDelta for linked devices, packs it into uniform
// 4112-byte dead-drop envelopes, and enqueues it onto the background sync push worker.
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

	if s.relayURL == "" || (s.requireVPN && !s.vpnConnected() && s.upstreamSOCKS5 == "") {
		return
	}
	envs, err := packSyncDeltaEnvelopes(sealed)
	if err != nil || len(envs) == 0 {
		return
	}
	s.syncPushPending.Add(1)
	select {
	case <-s.stopCh:
		s.syncPushPending.Add(-1)
	case s.syncPushCh <- syncPushJob{mailboxID: mailboxID, envelopes: envs}:
	default:
		s.syncPushPending.Add(-1)
	}
}

func (s *WhisperAppService) resolveThreadTargets(threadID string) (isGroup bool, groupMembers []string) {
	if g, ok := s.store.GetGroup(threadID); ok {
		return true, g.Members
	}
	return false, nil
}

// fanOutControlFrame sends ephemeral low-latency signals (e.g. typing indicators) over P2P.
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

type peerDeliverySummary struct {
	TotalRemote    int
	DeliveredCount int
	Transport      string
	Errors         map[string]string
	OutboxIDs      []string
}

// sendControlToPeer delivers a message/control/group payload to a single remote peer over direct
// PQ P2P first, automatically falling back to E2E-encrypted dead-drop relay envelopes, and queueing
// encrypted envelopes into the persistent outbox if both P2P and relay fail.
func (s *WhisperAppService) sendControlToPeer(ctx context.Context, peerID, relayOverride string, frame WhisperP2PFrame, wire whisperWirePayload, threadID, msgID string, queueOnFailure bool) (transport string, delivered bool, outboxID string, err error) {
	peerID = strings.ToLower(strings.TrimSpace(peerID))
	if peerID == "" || peerID == strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex)) {
		return "", true, "", nil
	}

	if s.p2p != nil {
		if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
			s.p2p.RegisterPeer(peerID, contact.P2PAddr)
			f := frame
			if f.TargetID == "" {
				f.TargetID = peerID
			}
			p2pErr := s.p2p.SendFrame(ctx, peerID, f)
			if p2pErr == nil {
				st := s.p2p.PeerStatus(peerID)
				if st == WhisperP2PStatusRelay {
					st = WhisperP2PStatusDirect
				}
				return st, true, "", nil
			}
			if !errors.Is(p2pErr, ErrWhisperP2PFallback) {
				// Fail closed on cryptographic identity mismatch or non-fallback transport security errors.
				return "", false, "", p2pErr
			}
		}
	}

	envs, _, encErr := s.encryptWireEnvelopesForPeer(peerID, wire, false)
	if encErr != nil {
		return "", false, "", encErr
	}

	relayURL, rErr := s.resolveRelayURL(relayOverride)
	if rErr != nil {
		if queueOnFailure {
			obID := s.queueOutboxItem(peerID, threadID, msgID, wire.Kind, relayOverride, envs, 0, rErr.Error())
			return "queued_offline", false, obID, rErr
		}
		return "", false, "", rErr
	}

	_, _, sentCount, dropErr := s.dropEnvelopesToRelay(ctx, relayURL, peerID, envs)
	if dropErr == nil {
		return WhisperP2PStatusRelay, true, "", nil
	}
	if queueOnFailure {
		obID := s.queueOutboxItem(peerID, threadID, msgID, wire.Kind, relayOverride, envs, sentCount, dropErr.Error())
		return "queued_offline", false, obID, dropErr
	}
	return "", false, "", dropErr
}

// deliverToPeers fans out a control or group message to all remote targets (skipping self)
// using P2P first with automatic E2E dead-drop relay fallback and persistent outbox queueing.
func (s *WhisperAppService) deliverToPeers(ctx context.Context, targets []string, relayOverride string, frame WhisperP2PFrame, wire whisperWirePayload, threadID, msgID string, queueOnFailure bool) peerDeliverySummary {
	selfID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))
	seen := map[string]bool{selfID: true}
	var remotePeers []string
	for _, raw := range targets {
		pid := strings.ToLower(strings.TrimSpace(raw))
		if pid != "" && !seen[pid] {
			seen[pid] = true
			remotePeers = append(remotePeers, pid)
		}
	}
	sum := peerDeliverySummary{TotalRemote: len(remotePeers)}
	for _, pid := range remotePeers {
		tr, ok, obID, err := s.sendControlToPeer(ctx, pid, relayOverride, frame, wire, threadID, msgID, queueOnFailure)
		if ok {
			sum.DeliveredCount++
			if sum.Transport == "" {
				sum.Transport = tr
			} else if sum.Transport != tr {
				sum.Transport = "mixed"
			}
		} else {
			if sum.Errors == nil {
				sum.Errors = make(map[string]string)
			}
			if err != nil {
				sum.Errors[pid] = err.Error()
			} else {
				sum.Errors[pid] = "delivery failed"
			}
			if obID != "" {
				sum.OutboxIDs = append(sum.OutboxIDs, obID)
			}
		}
	}
	if sum.Transport == "" {
		if sum.TotalRemote == 0 {
			sum.Transport = "local"
		} else {
			sum.Transport = "queued_offline"
		}
	}
	return sum
}

func (s *WhisperAppService) deliverToThread(ctx context.Context, threadID, relayOverride string, frame WhisperP2PFrame, wire whisperWirePayload, msgID string, queueOnFailure bool) peerDeliverySummary {
	isGroup, members := s.resolveThreadTargets(threadID)
	if isGroup {
		frame.TargetID = threadID
		wire.TargetID = threadID
		return s.deliverToPeers(ctx, members, relayOverride, frame, wire, threadID, msgID, queueOnFailure)
	}
	peerID := strings.ToLower(strings.TrimSpace(threadID))
	frame.TargetID = peerID
	return s.deliverToPeers(ctx, []string{peerID}, relayOverride, frame, wire, peerID, msgID, queueOnFailure)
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
		usedSess := sess
		pt, err := sess.Decrypt(frame.Envelope)
		if err != nil {
			// Fallback: try existing session in case we initiated first.
			s.mu.Lock()
			existing := s.sessions[peerID]
			s.mu.Unlock()
			if existing != nil && existing != sess {
				pt, err = existing.Decrypt(frame.Envelope)
				if err == nil {
					usedSess = existing
				}
			}
			if err != nil {
				return
			}
		}
		s.persistSession(peerID, usedSess)
		fallbackID := frame.MsgID
		if fallbackID == "" {
			fallbackID = newWhisperMsgID()
		}
		var probeWire whisperWirePayload
		if json.Unmarshal(pt, &probeWire) == nil && probeWire.V == 2 &&
			(probeWire.Kind == whisperWireKindCallSignal || probeWire.Kind == whisperWireKindChunk) {
			if _, changed := s.applyIncomingWirePayload(peerID, pt, frame.Envelope.Epoch, frame.Envelope.MsgNum, fallbackID, transport, nowUnix); changed {
				_ = s.store.Save()
			}
			return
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
			_ = s.store.Save()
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
		s.emitIncomingNotification(peerID, peerID, rec.Body, false, "", nowUnix)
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
				if s.applyIncomingGroupInvite(inv, nowUnix) {
					_ = s.store.Save()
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
		s.persistGroupCounters(frame.GroupMsg.GroupID, grp)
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
		s.emitIncomingNotification(rec.PeerIDHex, peerID, rec.Body, false, "", nowUnix)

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

	plaintext := data
	threadID := peerID
	merkleRoot := meta.MerkleRootHex
	plainSize := meta.Size

	if meta.GroupID != "" {
		s.groupMu.Lock()
		grp := s.groupChannels[meta.GroupID]
		s.groupMu.Unlock()
		if grp == nil {
			return
		}
		pt, err := openGroupFilePayload(grp, peerID, meta.FileID, meta.GroupEpoch, meta.GroupNonce, data)
		if err != nil {
			return
		}
		if meta.PlaintextSize > 0 && int64(len(pt)) != meta.PlaintextSize {
			return
		}
		dag, err := BuildSwarmDAG(pt)
		if err != nil {
			return
		}
		if meta.PlaintextMerkleRootHex != "" &&
			subtle.ConstantTimeCompare([]byte(strings.ToLower(dag.RootHex)), []byte(strings.ToLower(meta.PlaintextMerkleRootHex))) != 1 {
			return
		}
		plaintext = pt
		plainSize = int64(len(pt))
		merkleRoot = dag.RootHex
		threadID = strings.ToLower(strings.TrimSpace(meta.GroupID))
	}

	fullAtt := WhisperAttachment{
		FileID:        meta.FileID,
		Name:          meta.Name,
		MimeType:      meta.MimeType,
		Size:          plainSize,
		MerkleRootHex: merkleRoot,
		DataB64:       base64.StdEncoding.EncodeToString(plaintext),
	}
	s.store.PutMedia(fullAtt)

	msgID := meta.MsgID
	if msgID == "" {
		msgID = newWhisperMsgID()
	}
	bodyText := strings.TrimSpace(meta.Caption)
	if bodyText == "" {
		bodyText = meta.Name
	}
	msgAtt := &WhisperAttachment{
		FileID:        meta.FileID,
		Name:          meta.Name,
		MimeType:      meta.MimeType,
		Size:          plainSize,
		MerkleRootHex: merkleRoot,
	}
	rec := WhisperMessageRecord{
		ID:                msgID,
		PeerIDHex:         threadID,
		SenderIDHex:       peerID,
		Direction:         "in",
		Body:              bodyText,
		ReplyToID:         strings.TrimSpace(meta.ReplyToID),
		AttachmentRootHex: merkleRoot,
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
		PeerIDHex:     threadID,
		GroupID:       meta.GroupID,
		Message:       &recCopy,
		TimestampUnix: nowUnix,
	})
	s.emitIncomingNotification(threadID, peerID, rec.Body, false, "", nowUnix)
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
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			GroupID  string   `json:"groupId,omitempty"`
			Name     string   `json:"name"`
			Members  []string `json:"members"`
			RelayURL string   `json:"relayUrl,omitempty"`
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

		// Fan out group invite + key over Triple-Family PQ P2P first, with automatic E2E relay fallback.
		invPayload := whisperGroupInvitePayload{
			Kind:        "group_invite",
			GroupID:     rec.GroupID,
			Name:        rec.Name,
			Members:     rec.Members,
			Epoch:       rec.Epoch,
			GroupKeyHex: rec.GroupKeyHex,
			CreatedAt:   rec.CreatedAt,
		}
		invBytes, _ := json.Marshal(invPayload)
		sum := s.deliverToPeers(
			r.Context(),
			members,
			req.RelayURL,
			WhisperP2PFrame{
				Type:      WhisperFrameGroupMsg,
				TargetID:  groupID,
				Body:      string(invBytes),
				Timestamp: nowUnix * 1000,
			},
			whisperWirePayload{
				V:             2,
				Kind:          whisperWireKindGroupInvite,
				TargetID:      groupID,
				GroupInvite:   &invPayload,
				TimestampUnix: nowUnix,
			},
			groupID,
			"",
			true,
		)

		s.emitSyncDelta(SyncDeltaGroupUpsert, rec)
		if err := s.store.Save(); err != nil {
			http.Error(w, "failed to persist store: "+err.Error(), http.StatusInternalServerError)
			return
		}

		gCopy := cloneWhisperGroup(rec)
		s.publishEvent(WhisperEvent{
			Type:          "group",
			GroupID:       rec.GroupID,
			Group:         &gCopy,
			TimestampUnix: nowUnix,
		})
		w.Header().Set("Content-Type", "application/json")
		if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"delivered":    false,
				"delivery":     "queued_offline",
				"group":        rec,
				"transport":    sum.Transport,
				"inviteErrors": sum.Errors,
				"outboxIds":    sum.OutboxIDs,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":    len(sum.Errors) == 0,
			"delivery":     "sent",
			"transport":    sum.Transport,
			"group":        rec,
			"inviteErrors": sum.Errors,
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
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		GroupID   string `json:"groupId"`
		Body      string `json:"body"`
		ReplyToID string `json:"replyToId,omitempty"`
		RelayURL  string `json:"relayUrl,omitempty"`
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
		Kind:          whisperWireKindText,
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
	s.persistGroupCounters(groupID, grp)

	groupMsg := &WhisperP2PGroupMessage{
		GroupID:    groupID,
		Epoch:      epoch,
		MsgNum:     msgNum,
		Nonce:      nonce,
		Ciphertext: ct,
	}
	sum := s.deliverToPeers(
		r.Context(),
		gRec.Members,
		req.RelayURL,
		WhisperP2PFrame{
			Type:      WhisperFrameGroupMsg,
			TargetID:  groupID,
			MsgID:     msgID,
			ReplyToID: wire.ReplyToID,
			GroupMsg:  groupMsg,
			Timestamp: now * 1000,
		},
		whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindGroupMsg,
			TargetID:      groupID,
			MsgID:         msgID,
			ReplyToID:     wire.ReplyToID,
			GroupMsg:      groupMsg,
			TimestampUnix: now,
		},
		strings.ToLower(groupID),
		msgID,
		true,
	)

	deliveryState := "sent"
	if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
		deliveryState = "queued_offline"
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
		DeliveryState: deliveryState,
		Transport:     sum.Transport,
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
	if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":      false,
			"delivery":       "queued_offline",
			"transport":      sum.Transport,
			"message":        rec,
			"deliveryErrors": sum.Errors,
			"outboxIds":      sum.OutboxIDs,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":      len(sum.Errors) == 0,
		"delivery":       "sent",
		"transport":      sum.Transport,
		"message":        rec,
		"deliveryErrors": sum.Errors,
	})
}

func (s *WhisperAppService) handleReact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
		Emoji     string `json:"emoji"`
		RelayURL  string `json:"relayUrl,omitempty"`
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
	nowUnix := time.Now().UTC().Unix()
	sum := s.deliverToThread(
		r.Context(),
		threadID,
		req.RelayURL,
		WhisperP2PFrame{
			Type:  WhisperFrameReact,
			MsgID: req.MsgID,
			Emoji: req.Emoji,
		},
		whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindReact,
			MsgID:         req.MsgID,
			Emoji:         req.Emoji,
			TimestampUnix: nowUnix,
		},
		"",
		true,
	)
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
	if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":      false,
			"delivery":       "queued_offline",
			"transport":      sum.Transport,
			"message":        updated,
			"deliveryErrors": sum.Errors,
			"outboxIds":      sum.OutboxIDs,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":      len(sum.Errors) == 0,
		"delivery":       "sent",
		"transport":      sum.Transport,
		"message":        updated,
		"deliveryErrors": sum.Errors,
	})
}

func (s *WhisperAppService) handleEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
		Body      string `json:"body"`
		RelayURL  string `json:"relayUrl,omitempty"`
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
	sum := s.deliverToThread(
		r.Context(),
		threadID,
		req.RelayURL,
		WhisperP2PFrame{
			Type:  WhisperFrameEdit,
			MsgID: req.MsgID,
			Body:  req.Body,
		},
		whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindEdit,
			MsgID:         req.MsgID,
			Body:          req.Body,
			TimestampUnix: nowUnix,
		},
		"",
		true,
	)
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
	if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":      false,
			"delivery":       "queued_offline",
			"transport":      sum.Transport,
			"message":        updated,
			"deliveryErrors": sum.Errors,
			"outboxIds":      sum.OutboxIDs,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":      len(sum.Errors) == 0,
		"delivery":       "sent",
		"transport":      sum.Transport,
		"message":        updated,
		"deliveryErrors": sum.Errors,
	})
}

func (s *WhisperAppService) handleDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		GroupID   string `json:"groupId,omitempty"`
		MsgID     string `json:"msgId"`
		RelayURL  string `json:"relayUrl,omitempty"`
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
	nowUnix := time.Now().UTC().Unix()
	sum := s.deliverToThread(
		r.Context(),
		threadID,
		req.RelayURL,
		WhisperP2PFrame{
			Type:  WhisperFrameDelete,
			MsgID: req.MsgID,
		},
		whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindDelete,
			MsgID:         req.MsgID,
			TimestampUnix: nowUnix,
		},
		"",
		true,
	)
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
	if sum.TotalRemote > 0 && sum.DeliveredCount == 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":      false,
			"delivery":       "queued_offline",
			"transport":      sum.Transport,
			"message":        updated,
			"deliveryErrors": sum.Errors,
			"outboxIds":      sum.OutboxIDs,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":      len(sum.Errors) == 0,
		"delivery":       "sent",
		"transport":      sum.Transport,
		"message":        updated,
		"deliveryErrors": sum.Errors,
	})
}

func (s *WhisperAppService) handleTyping(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	var req struct {
		PeerIDHex string `json:"peerIdHex"`
		MsgID     string `json:"msgId,omitempty"`
		RelayURL  string `json:"relayUrl,omitempty"`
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
	// Best-effort P2P with relay fallback for read receipts.
	_, _, _, _ = s.sendControlToPeer(
		r.Context(),
		peerID,
		req.RelayURL,
		WhisperP2PFrame{
			Type:        WhisperFrameReceipt,
			TargetID:    peerID,
			MsgID:       req.MsgID,
			ReceiptKind: "read",
		},
		whisperWirePayload{
			V:             2,
			Kind:          whisperWireKindReceipt,
			MsgID:         req.MsgID,
			ReceiptKind:   "read",
			TimestampUnix: time.Now().UTC().Unix(),
		},
		peerID,
		"",
		false,
	)
	s.emitSyncDelta(SyncDeltaReadCursor, map[string]any{
		"peerIdHex": peerID, "msgId": req.MsgID, "readAt": time.Now().UTC().Unix(),
	})
	_ = s.store.Save()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func inferWhisperUploadMIME(fileName, provided string, raw []byte) string {
	cleaned := strings.TrimSpace(provided)
	if cleaned != "" {
		if mediaType, _, err := mime.ParseMediaType(cleaned); err == nil && mediaType != "" {
			cleaned = strings.ToLower(mediaType)
		} else {
			cleaned = strings.ToLower(strings.TrimSpace(strings.Split(cleaned, ";")[0]))
		}
	}
	if cleaned != "" && cleaned != "application/octet-stream" {
		return cleaned
	}
	switch strings.ToLower(filepath.Ext(strings.TrimSpace(fileName))) {
	case ".m4a", ".mp4":
		return "audio/mp4"
	case ".aac":
		return "audio/aac"
	case ".webm":
		return "audio/webm"
	case ".ogg", ".oga", ".opus":
		return "audio/ogg"
	case ".mp3":
		return "audio/mpeg"
	case ".wav":
		return "audio/wav"
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	case ".txt":
		return "text/plain"
	}
	if cleaned != "" {
		return cleaned
	}
	return http.DetectContentType(raw)
}

func (s *WhisperAppService) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var (
		peerID    string
		groupID   string
		fileName  string
		mimeType  string
		caption   string
		replyToID string
		relayURL  string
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
		groupID = strings.TrimSpace(r.FormValue("groupId"))
		caption = strings.TrimSpace(r.FormValue("caption"))
		replyToID = strings.TrimSpace(r.FormValue("replyToId"))
		mimeType = strings.TrimSpace(r.FormValue("mimeType"))
		relayURL = strings.TrimSpace(r.FormValue("relayUrl"))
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
			GroupID   string `json:"groupId,omitempty"`
			Name      string `json:"name"`
			MimeType  string `json:"mimeType,omitempty"`
			DataB64   string `json:"dataB64"`
			Caption   string `json:"caption,omitempty"`
			ReplyToID string `json:"replyToId,omitempty"`
			RelayURL  string `json:"relayUrl,omitempty"`
		}
		if err = json.NewDecoder(io.LimitReader(r.Body, 36*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		peerID = strings.ToLower(strings.TrimSpace(req.PeerIDHex))
		groupID = strings.TrimSpace(req.GroupID)
		fileName = strings.TrimSpace(req.Name)
		mimeType = strings.TrimSpace(req.MimeType)
		caption = strings.TrimSpace(req.Caption)
		replyToID = strings.TrimSpace(req.ReplyToID)
		relayURL = strings.TrimSpace(req.RelayURL)
		rawBytes, err = base64.StdEncoding.DecodeString(strings.TrimSpace(req.DataB64))
		if err != nil {
			http.Error(w, "invalid base64 dataB64", http.StatusBadRequest)
			return
		}
	}

	// Auto-detect group uploads whether passed in groupId or peerIdHex.
	if groupID == "" && peerID != "" {
		if _, isGrp := s.store.GetGroup(peerID); isGrp {
			groupID = peerID
		}
	}
	if groupID == "" && peerID == "" {
		http.Error(w, "peerIdHex or groupId is required", http.StatusBadRequest)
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
	mimeType = inferWhisperUploadMIME(fileName, mimeType, rawBytes)

	dag, dErr := BuildSwarmDAG(rawBytes)
	if dErr != nil {
		http.Error(w, dErr.Error(), http.StatusInternalServerError)
		return
	}
	merkleRootHex := dag.RootHex

	nowUnix := time.Now().UTC().Unix()
	msgID := newWhisperMsgID()
	fileID := newWhisperMsgID()
	selfID := strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex))

	var (
		threadID       string
		transport      string
		delivered      bool
		deliveryErrors map[string]string
		outboxIDs      []string
		groupEpoch     uint64
	)

	if groupID != "" {
		gRec, ok := s.store.GetGroup(groupID)
		if !ok {
			http.Error(w, "group not found", http.StatusNotFound)
			return
		}
		s.groupMu.Lock()
		grp := s.groupChannels[gRec.GroupID]
		s.groupMu.Unlock()
		if grp == nil {
			http.Error(w, "group channel not initialized", http.StatusInternalServerError)
			return
		}
		epoch, gNonce, gCiphertext, sErr := sealGroupFilePayload(grp, selfID, fileID, rawBytes)
		if sErr != nil {
			http.Error(w, sErr.Error(), http.StatusForbidden)
			return
		}
		groupEpoch = epoch
		threadID = strings.ToLower(gRec.GroupID)

		seen := map[string]bool{selfID: true}
		var remoteMembers []string
		for _, m := range gRec.Members {
			id := strings.ToLower(strings.TrimSpace(m))
			if id != "" && !seen[id] {
				seen[id] = true
				remoteMembers = append(remoteMembers, id)
			}
		}

		deliveredCount := 0
		for _, memberID := range remoteMembers {
			sentP2P := false
			if s.p2p != nil {
				if contact, hasC := s.store.GetContact(memberID); hasC && strings.TrimSpace(contact.P2PAddr) != "" {
					s.p2p.RegisterPeer(memberID, contact.P2PAddr)
					_, pErr := s.p2p.SendEncryptedFileWithMeta(r.Context(), memberID, WhisperP2PFileMeta{
						FileID:                 fileID,
						MsgID:                  msgID,
						GroupID:                gRec.GroupID,
						GroupEpoch:             epoch,
						GroupNonce:             gNonce,
						Caption:                caption,
						ReplyToID:              replyToID,
						Name:                   fileName,
						MimeType:               mimeType,
						PlaintextSize:          int64(len(rawBytes)),
						PlaintextMerkleRootHex: merkleRootHex,
					}, gCiphertext)
					if pErr == nil {
						sentP2P = true
						deliveredCount++
						st := s.p2p.PeerStatus(memberID)
						if st == WhisperP2PStatusRelay {
							st = WhisperP2PStatusDirect
						}
						if transport == "" {
							transport = st
						} else if transport != st {
							transport = "mixed"
						}
					} else if !errors.Is(pErr, ErrWhisperP2PFallback) {
						if deliveryErrors == nil {
							deliveryErrors = make(map[string]string)
						}
						deliveryErrors[memberID] = pErr.Error()
						continue
					}
				}
			}
			if sentP2P {
				continue
			}

			// Dead-drop relay fallback for unreachable group member (group-encrypted bytes inside pairwise PQ ratchet!).
			envs, encErr := s.encryptFileRelayEnvelopesForPeer(memberID, whisperRelayFileMeta{
				FileID:        fileID,
				MsgID:         msgID,
				GroupID:       gRec.GroupID,
				GroupEpoch:    epoch,
				GroupNonce:    gNonce,
				Name:          fileName,
				MimeType:      mimeType,
				Size:          int64(len(rawBytes)),
				MerkleRootHex: merkleRootHex,
				Caption:       caption,
				ReplyToID:     replyToID,
			}, gCiphertext)
			if encErr != nil {
				if deliveryErrors == nil {
					deliveryErrors = make(map[string]string)
				}
				deliveryErrors[memberID] = encErr.Error()
				continue
			}
			resolvedRelay, rErr := s.resolveRelayURL(relayURL)
			if rErr != nil {
				obID := s.queueOutboxItem(memberID, threadID, msgID, whisperWireKindFileMeta, relayURL, envs, 0, rErr.Error())
				if obID != "" {
					outboxIDs = append(outboxIDs, obID)
				}
				if deliveryErrors == nil {
					deliveryErrors = make(map[string]string)
				}
				deliveryErrors[memberID] = rErr.Error()
				continue
			}
			_, _, sentNow, dropErr := s.dropEnvelopesToRelay(r.Context(), resolvedRelay, memberID, envs)
			if dropErr != nil {
				obID := s.queueOutboxItem(memberID, threadID, msgID, whisperWireKindFileMeta, relayURL, envs, sentNow, dropErr.Error())
				if obID != "" {
					outboxIDs = append(outboxIDs, obID)
				}
				if deliveryErrors == nil {
					deliveryErrors = make(map[string]string)
				}
				deliveryErrors[memberID] = dropErr.Error()
				continue
			}
			deliveredCount++
			if transport == "" {
				transport = WhisperP2PStatusRelay
			} else if transport != WhisperP2PStatusRelay {
				transport = "mixed"
			}
		}

		if len(remoteMembers) == 0 {
			delivered = true
			transport = "local"
		} else if deliveredCount > 0 {
			delivered = true
		} else {
			delivered = false
			transport = "queued_offline"
		}
	} else {
		threadID = peerID
		sentP2P := false
		if s.p2p != nil {
			if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
				s.p2p.RegisterPeer(peerID, contact.P2PAddr)
				meta, pErr := s.p2p.SendEncryptedFileWithMeta(r.Context(), peerID, WhisperP2PFileMeta{
					FileID:    fileID,
					MsgID:     msgID,
					Caption:   caption,
					ReplyToID: replyToID,
					Name:      fileName,
					MimeType:  mimeType,
				}, rawBytes)
				if pErr == nil && meta != nil {
					fileID = meta.FileID
					merkleRootHex = meta.MerkleRootHex
					sentP2P = true
					delivered = true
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

		if !sentP2P {
			envs, encErr := s.encryptFileRelayEnvelopesForPeer(peerID, whisperRelayFileMeta{
				FileID:        fileID,
				MsgID:         msgID,
				Name:          fileName,
				MimeType:      mimeType,
				Size:          int64(len(rawBytes)),
				MerkleRootHex: merkleRootHex,
				Caption:       caption,
				ReplyToID:     replyToID,
			}, rawBytes)
			if encErr != nil {
				http.Error(w, encErr.Error(), http.StatusBadRequest)
				return
			}
			resolvedRelay, rErr := s.resolveRelayURL(relayURL)
			if rErr != nil {
				obID := s.queueOutboxItem(peerID, threadID, msgID, whisperWireKindFileMeta, relayURL, envs, 0, rErr.Error())
				if obID != "" {
					outboxIDs = append(outboxIDs, obID)
				}
				deliveryErrors = map[string]string{peerID: rErr.Error()}
				transport = "queued_offline"
				delivered = false
			} else {
				_, _, sentNow, dropErr := s.dropEnvelopesToRelay(r.Context(), resolvedRelay, peerID, envs)
				if dropErr != nil {
					obID := s.queueOutboxItem(peerID, threadID, msgID, whisperWireKindFileMeta, relayURL, envs, sentNow, dropErr.Error())
					if obID != "" {
						outboxIDs = append(outboxIDs, obID)
					}
					deliveryErrors = map[string]string{peerID: dropErr.Error()}
					transport = "queued_offline"
					delivered = false
				} else {
					transport = WhisperP2PStatusRelay
					delivered = true
				}
			}
		}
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
	deliveryState := "sent"
	if !delivered {
		deliveryState = "queued_offline"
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
		PeerIDHex:         threadID,
		SenderIDHex:       selfID,
		Direction:         "out",
		Body:              bodyText,
		ReplyToID:         replyToID,
		AttachmentRootHex: merkleRootHex,
		AttachmentName:    fileName,
		Epoch:             groupEpoch,
		TimestampUnix:     nowUnix,
		DeliveryState:     deliveryState,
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
		PeerIDHex:     threadID,
		GroupID:       groupID,
		Message:       &recCopy,
		TimestampUnix: nowUnix,
	})
	w.Header().Set("Content-Type", "application/json")
	if !delivered {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"delivered":      false,
			"delivery":       "queued_offline",
			"deliveryState":  deliveryState,
			"transport":      transport,
			"message":        rec,
			"attachment":     msgAtt,
			"deliveryErrors": deliveryErrors,
			"outboxIds":      outboxIDs,
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":      len(deliveryErrors) == 0,
		"delivery":       "sent",
		"deliveryState":  deliveryState,
		"message":        rec,
		"attachment":     msgAtt,
		"transport":      transport,
		"deliveryErrors": deliveryErrors,
	})
}

func safeWhisperMediaMIME(rawMime string) (contentType string, inline bool) {
	base := strings.ToLower(strings.TrimSpace(rawMime))
	if parsed, _, err := mime.ParseMediaType(base); err == nil && parsed != "" {
		base = strings.ToLower(parsed)
	} else {
		base = strings.ToLower(strings.TrimSpace(strings.Split(base, ";")[0]))
	}
	switch base {
	case "audio/mp4", "audio/aac", "audio/x-m4a", "audio/mpeg", "audio/ogg", "audio/wav", "audio/webm":
		return base, true
	case "image/png", "image/jpeg", "image/webp", "image/gif":
		return base, true
	case "text/plain", "application/pdf":
		return base, false
	default:
		return "application/octet-stream", false
	}
}

func (s *WhisperAppService) handleMedia(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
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
	safeMime, inline := safeWhisperMediaMIME(att.MimeType)
	w.Header().Set("Content-Type", safeMime)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	if !inline {
		cleanName := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(att.Name)
		if cleanName == "" {
			cleanName = "download.bin"
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, cleanName))
	}
	// http.ServeContent handles Range / 206 Partial Content required by Safari/WKWebView audio playback.
	http.ServeContent(w, r, att.Name, time.Time{}, bytes.NewReader(raw))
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
	qrToken := token
	if len(qrToken) > 1400 {
		if compact, cErr := eng.CreateLinkBundle(req.Passcode, WhisperSyncSnapshot{}, ttl); cErr == nil && len(compact) < len(qrToken) {
			qrToken = compact
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"linkBundle":       token,
		"qrLinkBundle":     qrToken,
		"accountId":        eng.AccountID(),
		"syncEpoch":        eng.SyncEpoch(),
		"syncMailboxId":    eng.SyncMailboxID(),
		"expiresInSeconds": int64(ttl.Seconds()),
	})
}

func (s *WhisperAppService) handleDevicesRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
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
	var selfCert *LinkedDevice
	for _, d := range newEng.ListDevices() {
		if d.DeviceID == devID {
			dc := d
			selfCert = &dc
			break
		}
	}
	s.syncMu.Unlock()
	if oldEng != nil {
		oldEng.Close()
	}

	if selfCert != nil {
		s.emitSyncDelta(SyncDeltaDeviceAdd, *selfCert)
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

// ============================================================================
// WAVE 124C: 1:1 PQ-ENCRYPTED CALL SIGNALING, NOTIFICATIONS & AUTO-UPDATE
// ============================================================================

func isValidCallSignalKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "call_offer", "call_answer", "call_ice", "call_hangup", "call_reject":
		return true
	default:
		return false
	}
}

func (s *WhisperAppService) resolveContactDisplayName(peerID string) string {
	pid := strings.ToLower(strings.TrimSpace(peerID))
	if pid == "" {
		return "Whisper Contact"
	}
	if s.store != nil {
		if c, ok := s.store.GetContact(pid); ok && strings.TrimSpace(c.DisplayName) != "" {
			return strings.TrimSpace(c.DisplayName)
		}
	}
	if len(pid) > 8 {
		return "peer-" + pid[:8]
	}
	return "peer-" + pid
}

func sanitizeNotificationPreview(raw string) string {
	clean := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if clean == "" {
		return "New encrypted Whisper message"
	}
	runes := []rune(clean)
	if len(runes) > 80 {
		return string(runes[:79]) + "…"
	}
	return clean
}

func (s *WhisperAppService) emitIncomingNotification(threadID, senderID, rawBody string, isCall bool, callMediaMode string, nowUnix int64) {
	if nowUnix == 0 {
		nowUnix = time.Now().UTC().Unix()
	}
	senderName := s.resolveContactDisplayName(senderID)
	preview := "New encrypted Whisper message"
	if isCall {
		mode := "voice"
		if strings.EqualFold(strings.TrimSpace(callMediaMode), "video") {
			mode = "video"
		}
		preview = "Incoming encrypted Whisper " + mode + " call"
	} else if s.showMessagePreviews.Load() {
		preview = sanitizeNotificationPreview(rawBody)
	}
	s.publishEvent(WhisperEvent{
		Type:          "notification",
		PeerIDHex:     threadID,
		SenderID:      strings.ToLower(strings.TrimSpace(senderID)),
		SenderName:    senderName,
		Preview:       preview,
		IsCall:        isCall,
		Timestamp:     nowUnix,
		TimestampUnix: nowUnix,
	})
}

func (s *WhisperAppService) handlePreferences(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"showMessagePreviews": s.showMessagePreviews.Load(),
		})
	case http.MethodPost:
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			ShowMessagePreviews *bool `json:"showMessagePreviews"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.ShowMessagePreviews != nil {
			s.showMessagePreviews.Store(*req.ShowMessagePreviews)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"showMessagePreviews": s.showMessagePreviews.Load(),
		})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *WhisperAppService) handleCallSignal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		PeerIDHex    string `json:"peerIdHex"`
		Kind         string `json:"kind"`
		CallID       string `json:"callId"`
		MediaMode    string `json:"mediaMode,omitempty"`
		SDP          string `json:"sdp,omitempty"`
		Candidate    string `json:"candidate,omitempty"`
		PQCallKeyB64 string `json:"pqCallKeyB64,omitempty"`
		SASCode      string `json:"sasCode,omitempty"`
		RelayURL     string `json:"relayUrl,omitempty"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	peerID := strings.ToLower(strings.TrimSpace(req.PeerIDHex))
	if peerID == "" {
		http.Error(w, "peerIdHex is required", http.StatusBadRequest)
		return
	}
	if peerID == strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex)) {
		http.Error(w, "cannot place call to local identity", http.StatusBadRequest)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if !isValidCallSignalKind(kind) {
		http.Error(w, "invalid call signal kind", http.StatusBadRequest)
		return
	}
	callID := strings.TrimSpace(req.CallID)
	if callID == "" || len(callID) > 128 {
		http.Error(w, "valid callId is required", http.StatusBadRequest)
		return
	}
	mediaMode := strings.ToLower(strings.TrimSpace(req.MediaMode))
	if mediaMode != "" && mediaMode != "audio" && mediaMode != "video" {
		http.Error(w, "mediaMode must be audio or video", http.StatusBadRequest)
		return
	}
	if kind == "call_offer" && mediaMode == "" {
		mediaMode = "audio"
	}
	if (kind == "call_offer" || kind == "call_answer") && strings.TrimSpace(req.SDP) == "" {
		http.Error(w, "sdp is required for call_offer/call_answer", http.StatusBadRequest)
		return
	}
	if len(req.SDP) > 65536 || len(req.Candidate) > 8192 {
		http.Error(w, "call signaling payload exceeds safety limit", http.StatusBadRequest)
		return
	}
	if kind == "call_ice" && strings.TrimSpace(req.Candidate) == "" {
		http.Error(w, "candidate is required for call_ice", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC().Unix()
	sig := WhisperCallSignal{
		Kind:          kind,
		CallID:        callID,
		PeerIDHex:     strings.ToLower(strings.TrimSpace(s.profile.Identity.IDHex)),
		MediaMode:     mediaMode,
		SDP:           req.SDP,
		Candidate:     req.Candidate,
		PQCallKeyB64:  strings.TrimSpace(req.PQCallKeyB64),
		SASCode:       strings.TrimSpace(req.SASCode),
		TimestampUnix: now,
	}
	wire := whisperWirePayload{
		V:             2,
		Kind:          whisperWireKindCallSignal,
		ID:            callID,
		CallSignal:    &sig,
		TimestampUnix: now,
	}

	// Encrypt once under the peer's Triple-Family PQ Ratchet Session (fresh SPQR ratchet on call_offer).
	envs, firstEnv, err := s.encryptWireEnvelopesForPeer(peerID, wire, kind == "call_offer")
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	transport := WhisperP2PStatusRelay
	var tag string
	var viaVPN bool
	sentViaP2P := false

	if s.p2p != nil {
		if contact, ok := s.store.GetContact(peerID); ok && strings.TrimSpace(contact.P2PAddr) != "" {
			s.p2p.RegisterPeer(peerID, contact.P2PAddr)
			p2pOK := true
			for i, rawEnv := range envs {
				var env WhisperEnvelope
				if uErr := json.Unmarshal(rawEnv, &env); uErr != nil {
					p2pOK = false
					break
				}
				p2pErr := s.p2p.SendFrame(r.Context(), peerID, WhisperP2PFrame{
					Type:      WhisperFrameMsg,
					TargetID:  peerID,
					MsgID:     callID,
					Envelope:  &env,
					Timestamp: now * 1000,
				})
				if p2pErr != nil {
					if !errors.Is(p2pErr, ErrWhisperP2PFallback) {
						_ = s.store.Save()
						http.Error(w, p2pErr.Error(), http.StatusBadGateway)
						return
					}
					if i > 0 {
						// Partial chunk sent over P2P before disconnect: fall back to relay for full re-delivery.
						p2pOK = false
						break
					}
					p2pOK = false
					break
				}
			}
			if p2pOK {
				sentViaP2P = true
				transport = s.p2p.PeerStatus(peerID)
				if transport == WhisperP2PStatusRelay {
					transport = WhisperP2PStatusDirect
				}
			}
		}
	}

	if !sentViaP2P {
		relayURL, rErr := s.resolveRelayURL(req.RelayURL)
		if rErr != nil {
			_ = s.store.Save()
			http.Error(w, rErr.Error(), http.StatusServiceUnavailable)
			return
		}
		var dropErr error
		tag, viaVPN, _, dropErr = s.dropEnvelopesToRelay(r.Context(), relayURL, peerID, envs)
		if dropErr != nil {
			_ = s.store.Save()
			http.Error(w, dropErr.Error(), http.StatusServiceUnavailable)
			return
		}
		transport = WhisperP2PStatusRelay
	}

	_ = s.store.Save()

	var epoch, msgNum uint64
	if firstEnv != nil {
		epoch = firstEnv.Epoch
		msgNum = firstEnv.MsgNum
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"delivered":  true,
		"kind":       kind,
		"callId":     callID,
		"peerIdHex":  peerID,
		"transport":  transport,
		"mailboxTag": tag,
		"viaVpn":     viaVPN,
		"chunks":     len(envs),
		"epoch":      epoch,
		"msgNum":     msgNum,
	})
}

func (s *WhisperAppService) fetchUpdateCheckFromURL(ctx context.Context, cli *http.Client, endpoint string) (*WhisperUpdateCheckResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Q-Veil-Whisper/"+QVeilCurrentVersion)

	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release endpoint HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&rel); err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(rel.TagName)
	if tag == "" {
		return nil, errors.New("empty release tag")
	}
	sumsURL := "https://github.com/Tsotchke-Corporation/tsotchke-workbench/releases/download/" + tag + "/SHA256SUMS.txt"
	return &WhisperUpdateCheckResponse{
		CurrentVersion:  QVeilCurrentVersion,
		LatestVersion:   tag,
		UpdateAvailable: CompareSemver(tag, QVeilCurrentVersion) > 0,
		ReleaseURL:      strings.TrimSpace(rel.HTMLURL),
		SHA256SumsURL:   sumsURL,
		ChecksumsURL:    sumsURL,
		CheckedAtUnix:   time.Now().UTC().Unix(),
	}, nil
}

func (s *WhisperAppService) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	s.updateMu.Lock()
	if s.updateCache != nil && time.Since(s.updateCacheAt) < 10*time.Minute {
		cached := *s.updateCache
		s.updateMu.Unlock()
		_ = json.NewEncoder(w).Encode(cached)
		return
	}
	s.updateMu.Unlock()

	offlineResp := WhisperUpdateCheckResponse{
		CurrentVersion:  QVeilCurrentVersion,
		LatestVersion:   QVeilCurrentVersion,
		UpdateAvailable: false,
		ReleaseURL:      "",
		SHA256SumsURL:   "",
		ChecksumsURL:    "",
		CheckedAtUnix:   time.Now().UTC().Unix(),
		Offline:         true,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	cli, _, err := s.httpClient()
	if err != nil {
		// Fail-closed VPN mode when disconnected or client unavailable: graceful offline response.
		_ = json.NewEncoder(w).Encode(offlineResp)
		return
	}

	var result *WhisperUpdateCheckResponse
	if s.updateCheckURL != "" {
		result, err = s.fetchUpdateCheckFromURL(ctx, cli, s.updateCheckURL)
	} else {
		var upd *UpdateCheckResult
		upd, err = CheckForClientUpdate(ctx, cli)
		if err == nil && upd != nil {
			result = &WhisperUpdateCheckResponse{
				CurrentVersion:  upd.CurrentVersion,
				LatestVersion:   upd.LatestVersion,
				UpdateAvailable: upd.UpdateAvailable,
				ReleaseURL:      upd.ReleaseURL,
				SHA256SumsURL:   upd.ChecksumsURL,
				ChecksumsURL:    upd.ChecksumsURL,
				CheckedAtUnix:   upd.CheckedAtUnix,
			}
		}
	}
	if err != nil || result == nil {
		_ = json.NewEncoder(w).Encode(offlineResp)
		return
	}

	s.updateMu.Lock()
	cp := *result
	s.updateCache = &cp
	s.updateCacheAt = time.Now().UTC()
	s.updateMu.Unlock()

	_ = json.NewEncoder(w).Encode(result)
}

func (s *WhisperAppService) handleDropJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.dropJobsMu.Lock()
	jobs := make([]WhisperDropJob, 0, len(s.dropJobOrder))
	for i := len(s.dropJobOrder) - 1; i >= 0; i-- {
		id := s.dropJobOrder[i]
		if j, ok := s.dropJobs[id]; ok && j != nil {
			jobs = append(jobs, *j)
		}
	}
	s.dropJobsMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jobs": jobs,
	})
}

func (s *WhisperAppService) handleDropReceive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req struct {
		URL    string `json:"url"`
		PIN    string `json:"pin"`
		OutDir string `json:"outDir"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	parsed, err := ParseDropURL(req.URL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if parsed.Mode != "async" {
		http.Error(w, "only #async=... offline drop URLs are supported for background download", http.StatusBadRequest)
		return
	}
	// Validate scheme, port, loopback, and literal IPs locally WITHOUT leaking DNS on clearnet.
	// When outbound HTTP is direct (not proxied via VPN/SOCKS5), full local DNS validation runs below.
	if err := validateSafeRemoteURLWithOptions(parsed.BaseURL, s.allowLoopbackDropHTTP, true); err != nil {
		http.Error(w, "unsafe drop server URL: "+err.Error(), http.StatusBadRequest)
		return
	}
	if parsed.PinRequired && strings.TrimSpace(req.PIN) == "" {
		http.Error(w, "pairing PIN is required for this drop", http.StatusBadRequest)
		return
	}

	// H-4: Strictly confine Whisper drop downloads to ~/Downloads (never allow API callers to write
	// to arbitrary paths like ~/Library/LaunchAgents or ~/.ssh/authorized_keys).
	downloadsDir, err := ResolveDefaultDownloadsDir()
	if err != nil {
		http.Error(w, "failed to resolve ~/Downloads directory: "+err.Error(), http.StatusInternalServerError)
		return
	}
	cleanDownloads, err := filepath.Abs(filepath.Clean(downloadsDir))
	if err != nil {
		http.Error(w, "failed to resolve ~/Downloads directory: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if strings.TrimSpace(req.OutDir) != "" {
		expandedReqDir, expErr := ExpandDropOutputDir(req.OutDir)
		if expErr != nil {
			http.Error(w, "custom outDir outside ~/Downloads is forbidden", http.StatusBadRequest)
			return
		}
		absReqDir, absErr := filepath.Abs(filepath.Clean(expandedReqDir))
		if absErr != nil || absReqDir != cleanDownloads {
			http.Error(w, "custom outDir outside ~/Downloads is forbidden", http.StatusBadRequest)
			return
		}
	}
	outDir := cleanDownloads

	baseCli, usingProxy, cliErr := s.httpClient()
	if cliErr != nil {
		http.Error(w, cliErr.Error(), http.StatusServiceUnavailable)
		return
	}
	if !usingProxy {
		// Direct mode: enforce full local DNS resolution + SSRF IP checks before spawning download.
		if err := validateSafeRemoteURLWithOptions(parsed.BaseURL, s.allowLoopbackDropHTTP, false); err != nil {
			http.Error(w, "unsafe drop server URL: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	var dropTransport http.RoundTripper
	if usingProxy {
		dropTransport = baseCli.Transport
	} else {
		dropTransport = NewSafeDropTransport(s.allowLoopbackDropHTTP)
	}
	dlClient := &http.Client{
		Transport:     dropTransport,
		Timeout:       60 * time.Second,
		CheckRedirect: baseCli.CheckRedirect,
	}

	var idRand [8]byte
	_, _ = rand.Read(idRand[:])
	jobID := "dj-" + hex.EncodeToString(idRand[:])
	nowUnix := time.Now().UTC().Unix()
	job := &WhisperDropJob{
		ID:        jobID,
		DropID:    parsed.DropID,
		Status:    "running",
		StartedAt: nowUnix,
	}

	s.dropJobsMu.Lock()
	if s.dropJobs == nil {
		s.dropJobs = make(map[string]*WhisperDropJob)
	}
	activeRunning := 0
	for _, existing := range s.dropJobs {
		if existing != nil && existing.Status == "running" {
			activeRunning++
		}
	}
	if activeRunning >= maxConcurrentDropJobs {
		s.dropJobsMu.Unlock()
		http.Error(w, fmt.Sprintf("too many concurrent drop downloads (limit %d)", maxConcurrentDropJobs), http.StatusTooManyRequests)
		return
	}
	s.dropJobs[jobID] = job
	s.dropJobOrder = append(s.dropJobOrder, jobID)
	// Keep at most 50 recent jobs in memory
	for len(s.dropJobOrder) > 50 {
		evictIdx := -1
		for idx, oldID := range s.dropJobOrder {
			if oldJob, ok := s.dropJobs[oldID]; ok && oldJob.Status != "running" {
				evictIdx = idx
				break
			}
		}
		if evictIdx == -1 {
			break
		}
		evictID := s.dropJobOrder[evictIdx]
		s.dropJobOrder = append(s.dropJobOrder[:evictIdx], s.dropJobOrder[evictIdx+1:]...)
		delete(s.dropJobs, evictID)
	}
	snapshot := *job
	s.dropJobsMu.Unlock()

	s.wg.Add(1)
	go func(rawURL, pin, targetDir string, allowLoopbackDrop, skipLocalDNS bool) {
		defer s.wg.Done()
		dlCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-s.stopCh:
				cancel()
			case <-dlCtx.Done():
			}
		}()

		res, dlErr := ReceiveAsyncDrop(dlCtx, AsyncDropReceiveOptions{
			URL:               rawURL,
			PIN:               pin,
			OutputDir:         targetDir,
			HTTPClient:        dlClient,
			Concurrency:       4,
			AllowLoopbackHTTP: allowLoopbackDrop,
			SkipLocalDNSCheck: skipLocalDNS,
			OnProgress: func(p AsyncDropProgress) {
				s.dropJobsMu.Lock()
				if cur, ok := s.dropJobs[jobID]; ok {
					cur.Filename = p.Filename
					cur.DoneChunks = p.DoneChunks
					cur.TotalChunks = p.TotalChunks
					cur.BytesDone = p.BytesDone
					cur.TotalBytes = p.TotalBytes
				}
				s.dropJobsMu.Unlock()
			},
		})

		doneAt := time.Now().UTC().Unix()
		if dlErr != nil {
			s.dropJobsMu.Lock()
			if cur, ok := s.dropJobs[jobID]; ok {
				cur.Status = "failed"
				cur.Error = dlErr.Error()
				cur.CompletedAt = doneAt
			}
			s.dropJobsMu.Unlock()
			s.publishEvent(WhisperEvent{
				Type:          "notification",
				SenderName:    "Q-Veil File Drop",
				Preview:       "Background file drop failed: " + sanitizeNotificationPreview(dlErr.Error()),
				Timestamp:     doneAt,
				TimestampUnix: doneAt,
			})
			return
		}

		s.dropJobsMu.Lock()
		if cur, ok := s.dropJobs[jobID]; ok {
			cur.Status = "completed"
			cur.Filename = res.Filename
			cur.DoneChunks = res.TotalChunks
			cur.TotalChunks = res.TotalChunks
			cur.BytesDone = res.Size
			cur.TotalBytes = res.Size
			cur.SavedPath = res.SavedPath
			cur.SHA256 = res.SHA256
			cur.CompletedAt = doneAt
		}
		s.dropJobsMu.Unlock()

		s.publishEvent(WhisperEvent{
			Type:          "notification",
			SenderName:    "Q-Veil File Drop",
			Preview:       sanitizeNotificationPreview("Downloaded " + res.Filename + " to " + res.SavedPath),
			Timestamp:     doneAt,
			TimestampUnix: doneAt,
		})
	}(req.URL, req.PIN, outDir, s.allowLoopbackDropHTTP, usingProxy)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(snapshot)
}
