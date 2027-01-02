package qveil

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ============================================================================
// Q-VEIL POST-QUANTUM IRC BOUNCER (RFC 1459 + IRCv3)
//
// Strictly loopback-only (127.0.0.1 / ::1 fail-closed) interoperable IRC bouncer
// compatible with irssi, weechat, HexChat, Halloy, mIRC, and qveil-tui:
//
//   Mode 1 — Clean Clearnet IRC over Q-Veil Multi-Hop SOCKS5 (ATYP=0x03, zero DNS leaks)
//   Mode 2 — Transparent Post-Quantum E2EE Overlay (+QV1 AES-256-GCM / HKDF-SHA3-256)
//   Mode 3 — Native `.qveil` Hidden IRCd (DialHiddenService / Multi-Hop Blind Rendezvous)
//            + `#whisper/` Virtual Channel Bridge (isolated from clearnet upstream)
// ============================================================================

const (
	defaultIRCListenAddr = "127.0.0.1:6667"
	maxIRCLineReadBytes  = 16 * 1024
	maxDecryptedIRCLines = 16
	whisperChannelPrefix = "#whisper/"
)

// ValidateIRCNick enforces strict RFC 1459 / RFC 2812 nickname character rules,
// rejecting whitespace, ':', ',', control characters, and hostmask separators.
func ValidateIRCNick(nick string) error {
	if len(nick) == 0 || len(nick) > 64 {
		return fmt.Errorf("invalid IRC nickname length (%d)", len(nick))
	}
	for i := 0; i < len(nick); i++ {
		c := nick[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		isSpecial := c == '[' || c == ']' || c == '\\' || c == '`' || c == '_' || c == '^' || c == '{' || c == '|' || c == '}'
		if i == 0 {
			if !isLetter && !isSpecial {
				return fmt.Errorf("invalid IRC nickname %q: illegal leading character", nick)
			}
		} else {
			if !isLetter && !isDigit && !isSpecial && c != '-' {
				return fmt.Errorf("invalid IRC nickname %q: illegal character 0x%02x", nick, c)
			}
		}
	}
	return nil
}

// ValidateIRCChannelName enforces strict RFC 1459 channel names starting with '#' or '&'
// while rejecting whitespace, ':', ',', and all control characters.
func ValidateIRCChannelName(ch string) error {
	if len(ch) < 2 || len(ch) > 200 {
		return fmt.Errorf("invalid IRC channel length (%d)", len(ch))
	}
	if ch[0] != '#' && ch[0] != '&' {
		return fmt.Errorf("invalid IRC channel %q: must start with # or &", ch)
	}
	for i := 1; i < len(ch); i++ {
		c := ch[i]
		if c <= 0x20 || c >= 0x7f || c == ',' || c == ':' {
			return fmt.Errorf("invalid IRC channel %q: illegal character 0x%02x", ch, c)
		}
	}
	return nil
}

// ValidateIRCTarget validates either an RFC 1459 channel name or nickname.
func ValidateIRCTarget(target string) error {
	if len(target) == 0 {
		return errors.New("empty IRC target")
	}
	if target[0] == '#' || target[0] == '&' {
		return ValidateIRCChannelName(target)
	}
	return ValidateIRCNick(target)
}

func isValidIRCCommand(cmd string) bool {
	if len(cmd) == 0 || len(cmd) > 32 {
		return false
	}
	if len(cmd) == 3 && cmd[0] >= '0' && cmd[0] <= '9' && cmd[1] >= '0' && cmd[1] <= '9' && cmd[2] >= '0' && cmd[2] <= '9' {
		return true
	}
	for i := 0; i < len(cmd); i++ {
		if cmd[i] < 'A' || cmd[i] > 'Z' {
			return false
		}
	}
	return true
}

func stripIRCControlBytes(s string) string {
	if !strings.ContainsAny(s, "\r\n\x00") {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, s)
}

func stripIRCFieldBytes(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

func sanitizeSingleOutboundIRCLine(line string) (string, error) {
	body := line
	if strings.HasSuffix(body, "\r\n") {
		body = body[:len(body)-2]
	} else if strings.HasSuffix(body, "\n") {
		body = body[:len(body)-1]
	}
	if strings.ContainsAny(body, "\r\n\x00") {
		return "", errors.New("FAIL-CLOSED: refused to send IRC line containing embedded CR, LF, or NUL")
	}
	if strings.TrimSpace(body) == "" {
		return "", errors.New("FAIL-CLOSED: refused to send empty IRC line")
	}
	return body + "\r\n", nil
}

func splitSafeDecryptedLines(plaintext string, maxLines int) []string {
	if maxLines <= 0 {
		maxLines = maxDecryptedIRCLines
	}
	clean := strings.ReplaceAll(plaintext, "\x00", "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	rawLines := strings.Split(clean, "\n")
	if len(rawLines) == 1 {
		return rawLines
	}
	out := make([]string, 0, min(len(rawLines), maxLines))
	for _, line := range rawLines {
		if line == "" {
			continue
		}
		out = append(out, line)
		if len(out) >= maxLines {
			break
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// IRCMessage represents a parsed RFC 1459 / IRCv3 wire line.
type IRCMessage struct {
	Tags        string // Optional IRCv3 "@key=val;..." without leading '@'
	Prefix      string // Optional ":nick!user@host" without leading ':'
	Command     string // Normalized uppercase command or 3-digit numeric
	Params      []string
	HasTrailing bool
}

// ParseIRCMessage parses a single RFC 1459 / IRCv3 line, stripping at most one
// trailing CRLF or LF terminator and rejecting bare CR, embedded LF, or NUL fail-closed.
func ParseIRCMessage(raw string) (IRCMessage, error) {
	line := raw
	if strings.HasSuffix(line, "\r\n") {
		line = line[:len(line)-2]
	} else if strings.HasSuffix(line, "\n") {
		line = line[:len(line)-1]
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		return IRCMessage{}, errors.New("FAIL-CLOSED: IRC line contains bare CR, embedded LF, or NUL byte")
	}
	if strings.TrimSpace(line) == "" {
		return IRCMessage{}, errors.New("empty IRC line")
	}

	var msg IRCMessage
	rest := line

	// Optional IRCv3 @tags
	if strings.HasPrefix(rest, "@") {
		sp := strings.IndexByte(rest, ' ')
		if sp <= 1 {
			return IRCMessage{}, errors.New("malformed IRCv3 tags")
		}
		msg.Tags = rest[1:sp]
		rest = strings.TrimLeft(rest[sp+1:], " ")
	}

	// Optional :prefix
	if strings.HasPrefix(rest, ":") {
		sp := strings.IndexByte(rest, ' ')
		if sp <= 1 {
			return IRCMessage{}, errors.New("malformed IRC prefix")
		}
		msg.Prefix = rest[1:sp]
		rest = strings.TrimLeft(rest[sp+1:], " ")
	}

	if rest == "" {
		return IRCMessage{}, errors.New("missing IRC command")
	}

	// Command
	if sp := strings.IndexByte(rest, ' '); sp < 0 {
		msg.Command = strings.ToUpper(rest)
		if !isValidIRCCommand(msg.Command) {
			return IRCMessage{}, fmt.Errorf("FAIL-CLOSED: invalid IRC command %q", msg.Command)
		}
		return msg, nil
	} else {
		msg.Command = strings.ToUpper(rest[:sp])
		if !isValidIRCCommand(msg.Command) {
			return IRCMessage{}, fmt.Errorf("FAIL-CLOSED: invalid IRC command %q", msg.Command)
		}
		rest = strings.TrimLeft(rest[sp+1:], " ")
	}

	// Parameters + optional :trailing
	for len(rest) > 0 {
		if strings.HasPrefix(rest, ":") {
			msg.Params = append(msg.Params, rest[1:])
			msg.HasTrailing = true
			break
		}
		if sp := strings.IndexByte(rest, ' '); sp < 0 {
			msg.Params = append(msg.Params, rest)
			break
		} else {
			msg.Params = append(msg.Params, rest[:sp])
			rest = strings.TrimLeft(rest[sp+1:], " ")
		}
	}

	return msg, nil
}

// Nick returns the nickname portion of msg.Prefix (before '!' or '@').
func (m IRCMessage) Nick() string {
	p := m.Prefix
	if idx := strings.IndexByte(p, '!'); idx >= 0 {
		p = p[:idx]
	}
	if idx := strings.IndexByte(p, '@'); idx >= 0 {
		p = p[:idx]
	}
	return p
}

// Trailing returns the final parameter (usually message text), or "" if none.
func (m IRCMessage) Trailing() string {
	if len(m.Params) == 0 {
		return ""
	}
	return m.Params[len(m.Params)-1]
}

// Format serializes the IRCMessage to a single safe CRLF-terminated wire line,
// stripping any embedded CR, LF, or NUL bytes so protocol injection is impossible.
func (m IRCMessage) Format() string {
	var b strings.Builder
	tags := stripIRCFieldBytes(m.Tags)
	prefix := stripIRCFieldBytes(m.Prefix)
	cmd := stripIRCFieldBytes(m.Command)
	if tags != "" {
		b.WriteByte('@')
		b.WriteString(tags)
		b.WriteByte(' ')
	}
	if prefix != "" {
		b.WriteByte(':')
		b.WriteString(prefix)
		b.WriteByte(' ')
	}
	b.WriteString(cmd)
	for i, p := range m.Params {
		b.WriteByte(' ')
		isLast := i == len(m.Params)-1
		if isLast {
			clean := stripIRCControlBytes(p)
			if m.HasTrailing || clean == "" || strings.ContainsRune(clean, ' ') || strings.HasPrefix(clean, ":") {
				b.WriteByte(':')
			}
			b.WriteString(clean)
		} else {
			clean := strings.TrimLeft(stripIRCFieldBytes(p), ":")
			b.WriteString(clean)
		}
	}
	b.WriteString("\r\n")
	return b.String()
}

// ============================================================================
// #whisper/ VIRTUAL CHANNEL BRIDGE
// ============================================================================

// WhisperBridgeEvent represents a message or lifecycle event in a `#whisper/<room>` channel.
type WhisperBridgeEvent struct {
	Room      string
	Sender    string
	Kind      string // "PRIVMSG", "JOIN", "PART", "NOTICE"
	Text      string
	Timestamp time.Time
}

// WhisperBridgeHandler bridges `#whisper/<room>` IRC channels to a Whisper transport or local relay.
type WhisperBridgeHandler interface {
	Join(room, nick string, deliver func(WhisperBridgeEvent)) error
	Part(room, nick string) error
	Send(room, nick, text string) error
	Members(room string) []string
}

type whisperSub struct {
	nick    string
	deliver func(WhisperBridgeEvent)
}

// InMemoryWhisperBridge is the default thread-safe loopback relay for `#whisper/` virtual IRC channels.
type InMemoryWhisperBridge struct {
	mu    sync.RWMutex
	rooms map[string]map[string]*whisperSub // lower(room) -> lower(nick) -> sub
}

// NewInMemoryWhisperBridge constructs a thread-safe in-memory `#whisper/` bridge.
func NewInMemoryWhisperBridge() *InMemoryWhisperBridge {
	return &InMemoryWhisperBridge{
		rooms: make(map[string]map[string]*whisperSub),
	}
}

func normalizeWhisperRoom(room string) string {
	return strings.ToLower(strings.TrimSpace(room))
}

func (w *InMemoryWhisperBridge) Join(room, nick string, deliver func(WhisperBridgeEvent)) error {
	if err := ValidateIRCChannelName(room); err != nil {
		return fmt.Errorf("invalid whisper room %q: %w", room, err)
	}
	if err := ValidateIRCNick(nick); err != nil {
		return fmt.Errorf("invalid whisper nick %q: %w", nick, err)
	}
	rKey := normalizeWhisperRoom(room)
	nKey := strings.ToLower(nick)
	if !strings.HasPrefix(rKey, whisperChannelPrefix) || len(rKey) <= len(whisperChannelPrefix) {
		return fmt.Errorf("invalid whisper room %q", room)
	}

	w.mu.Lock()
	members := w.rooms[rKey]
	if members == nil {
		members = make(map[string]*whisperSub)
		w.rooms[rKey] = members
	}
	members[nKey] = &whisperSub{nick: nick, deliver: deliver}
	peers := make([]*whisperSub, 0, len(members))
	for k, sub := range members {
		if k != nKey {
			peers = append(peers, sub)
		}
	}
	w.mu.Unlock()

	ev := WhisperBridgeEvent{Room: room, Sender: nick, Kind: "JOIN", Timestamp: time.Now().UTC()}
	for _, p := range peers {
		p.deliver(ev)
	}
	return nil
}

func (w *InMemoryWhisperBridge) Part(room, nick string) error {
	if err := ValidateIRCChannelName(room); err != nil {
		return fmt.Errorf("invalid whisper room %q: %w", room, err)
	}
	if err := ValidateIRCNick(nick); err != nil {
		return fmt.Errorf("invalid whisper nick %q: %w", nick, err)
	}
	rKey := normalizeWhisperRoom(room)
	nKey := strings.ToLower(nick)

	w.mu.Lock()
	members := w.rooms[rKey]
	if members == nil {
		w.mu.Unlock()
		return nil
	}
	delete(members, nKey)
	peers := make([]*whisperSub, 0, len(members))
	for _, sub := range members {
		peers = append(peers, sub)
	}
	if len(members) == 0 {
		delete(w.rooms, rKey)
	}
	w.mu.Unlock()

	ev := WhisperBridgeEvent{Room: room, Sender: nick, Kind: "PART", Timestamp: time.Now().UTC()}
	for _, p := range peers {
		p.deliver(ev)
	}
	return nil
}

func (w *InMemoryWhisperBridge) Send(room, nick, text string) error {
	if err := ValidateIRCChannelName(room); err != nil {
		return fmt.Errorf("invalid whisper room %q: %w", room, err)
	}
	if err := ValidateIRCNick(nick); err != nil {
		return fmt.Errorf("invalid whisper nick %q: %w", nick, err)
	}
	rKey := normalizeWhisperRoom(room)
	nKey := strings.ToLower(nick)

	w.mu.RLock()
	members := w.rooms[rKey]
	if members == nil || members[nKey] == nil {
		w.mu.RUnlock()
		return fmt.Errorf("not joined to %s", room)
	}
	peers := make([]*whisperSub, 0, len(members))
	for k, sub := range members {
		if k != nKey {
			peers = append(peers, sub)
		}
	}
	w.mu.RUnlock()

	ev := WhisperBridgeEvent{
		Room:      room,
		Sender:    nick,
		Kind:      "PRIVMSG",
		Text:      stripIRCControlBytes(text),
		Timestamp: time.Now().UTC(),
	}
	for _, p := range peers {
		p.deliver(ev)
	}
	return nil
}

func (w *InMemoryWhisperBridge) Members(room string) []string {
	rKey := normalizeWhisperRoom(room)
	w.mu.RLock()
	defer w.mu.RUnlock()
	members := w.rooms[rKey]
	out := make([]string, 0, len(members))
	for _, sub := range members {
		out = append(out, sub.nick)
	}
	sort.Strings(out)
	return out
}

// ============================================================================
// IRC BOUNCER CONFIGURATION & LIFECYCLE
// ============================================================================

// IRCBouncerConfig configures a Q-Veil Post-Quantum IRC Bouncer instance.
type IRCBouncerConfig struct {
	ListenAddr            string                                              // Strictly loopback (default "127.0.0.1:6667")
	UpstreamAddr          string                                              // Clearnet "host:port", "<64-hex>.qveil", or "" (whisper-only)
	UpstreamTLS           bool                                                // Enable TLS for clearnet upstream (ignored for .qveil E2E PQ)
	UpstreamTLSServerName string                                              // Optional SNI override
	UpstreamTLSConfig     *tls.Config                                         // Optional TLS config (e.g. custom RootCAs for tests)
	SOCKS5Addr            string                                              // Optional Q-Veil SOCKS5 proxy ("127.0.0.1:1080", ATYP=0x03)
	RendezvousAddr        string                                              // Rendezvous relay host:port for `.qveil` upstream
	GuardAddr             string                                              // Optional Guard relay for multi-hop blind `.qveil` rendezvous
	Voucher               *AccessVoucher                                      // Optional Guard voucher
	PinnedGuardIDHex      string                                              // Optional pinned Guard ID
	DialRendezvous        func(context.Context) (net.Conn, error)             // Optional custom blind Rendezvous dialer
	DialUpstream          func(ctx context.Context, addr string) (net.Conn, error) // Optional custom upstream dialer
	PadCells              bool                                                // Uniform 4096 B cell padding for `.qveil` upstream
	ClientPass            string                                              // Optional local bouncer PASS auth (never leaked upstream)
	DecryptTag            string                                              // Prefix for decrypted PQ messages (default "[PQ] ")
	DropBaseURL           string                                              // Base URL for Q-Veil Drop notices
	WhisperBridge         WhisperBridgeHandler                                // Pluggable `#whisper/` bridge (defaults to InMemoryWhisperBridge)
	SharedOverlay         *IRCPQOverlay                                       // Optional shared overlay (default: per-client isolated overlay)
}

// IRCBouncer is a live loopback Post-Quantum IRC bouncer server.
type IRCBouncer struct {
	Config   IRCBouncerConfig
	Addr     string
	Listener net.Listener
	Whisper  WhisperBridgeHandler

	closed        atomic.Bool
	activeClients atomic.Int64
	mu            sync.Mutex
	conns         map[net.Conn]struct{}
}

// StartIRCBouncer validates strict loopback binding fail-closed and launches the IRC bouncer.
func StartIRCBouncer(cfg IRCBouncerConfig) (*IRCBouncer, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = defaultIRCListenAddr
	}
	if err := ValidateLoopbackListenAddr(cfg.ListenAddr); err != nil {
		return nil, err
	}
	if cfg.DecryptTag == "" {
		cfg.DecryptTag = "[PQ] "
	}
	if cfg.WhisperBridge == nil {
		cfg.WhisperBridge = NewInMemoryWhisperBridge()
	}

	// Validate `.qveil` upstream syntax up front fail-closed if configured.
	if qvHost, isQV := extractQVeilUpstreamHost(cfg.UpstreamAddr); isQV {
		if _, err := ParseQVeilAddress(qvHost); err != nil {
			return nil, fmt.Errorf("FAIL-CLOSED: invalid .qveil upstream %q: %w", cfg.UpstreamAddr, err)
		}
		if cfg.DialRendezvous == nil && strings.TrimSpace(cfg.RendezvousAddr) == "" && cfg.DialUpstream == nil {
			return nil, errors.New("FAIL-CLOSED: .qveil upstream requires RendezvousAddr or DialRendezvous")
		}
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen IRC bouncer on %s: %w", cfg.ListenAddr, err)
	}

	b := &IRCBouncer{
		Config:   cfg,
		Addr:     ln.Addr().String(),
		Listener: ln,
		Whisper:  cfg.WhisperBridge,
		conns:    make(map[net.Conn]struct{}),
	}
	go b.acceptLoop()
	return b, nil
}

// Close shuts down the bouncer listener and closes active client connections.
func (b *IRCBouncer) Close() error {
	b.closed.Store(true)
	err := b.Listener.Close()
	b.mu.Lock()
	for c := range b.conns {
		_ = c.Close()
	}
	b.mu.Unlock()
	return err
}

// ActiveClients returns the number of currently connected local IRC clients.
func (b *IRCBouncer) ActiveClients() int64 {
	return b.activeClients.Load()
}

func (b *IRCBouncer) acceptLoop() {
	for {
		conn, err := b.Listener.Accept()
		if err != nil {
			if b.closed.Load() {
				return
			}
			continue
		}
		b.mu.Lock()
		b.conns[conn] = struct{}{}
		b.mu.Unlock()
		b.activeClients.Add(1)
		go func(c net.Conn) {
			defer func() {
				b.activeClients.Add(-1)
				b.mu.Lock()
				delete(b.conns, c)
				b.mu.Unlock()
				_ = c.Close()
			}()
			b.serveClient(c)
		}(conn)
	}
}

func extractQVeilUpstreamHost(upstream string) (string, bool) {
	u := strings.TrimSpace(upstream)
	if u == "" {
		return "", false
	}
	host := u
	if h, _, err := net.SplitHostPort(u); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasSuffix(host, ".qveil") {
		return host, true
	}
	return "", false
}

func (b *IRCBouncer) dialUpstream(ctx context.Context) (net.Conn, error) {
	upstream := strings.TrimSpace(b.Config.UpstreamAddr)
	if upstream == "" {
		return nil, nil // Standalone local `#whisper/` mode
	}
	if b.Config.DialUpstream != nil {
		return b.Config.DialUpstream(ctx, upstream)
	}

	// Mode 3: Native `.qveil` Hidden IRCd!
	if qvHost, isQV := extractQVeilUpstreamHost(upstream); isQV {
		switch {
		case b.Config.DialRendezvous != nil:
			return DialHiddenServiceViaDialer(b.Config.DialRendezvous, qvHost, b.Config.PadCells)
		case strings.TrimSpace(b.Config.GuardAddr) != "":
			return DialHiddenServiceViaGuard(b.Config.GuardAddr, b.Config.RendezvousAddr, qvHost, b.Config.PadCells, b.Config.Voucher, b.Config.PinnedGuardIDHex)
		case strings.TrimSpace(b.Config.SOCKS5Addr) != "":
			return DialHiddenServiceViaSOCKS5(b.Config.SOCKS5Addr, b.Config.RendezvousAddr, qvHost, b.Config.PadCells)
		default:
			return DialHiddenService(b.Config.RendezvousAddr, qvHost, b.Config.PadCells)
		}
	}

	// Mode 1: Clearnet IRC (via Q-Veil SOCKS5 ATYP=0x03 when configured, zero DNS leaks!)
	var (
		conn net.Conn
		err  error
	)
	if strings.TrimSpace(b.Config.SOCKS5Addr) != "" {
		conn, err = DialSOCKS5RemoteDNS(ctx, b.Config.SOCKS5Addr, upstream)
	} else {
		conn, err = (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", upstream)
	}
	if err != nil {
		return nil, err
	}

	if b.Config.UpstreamTLS {
		host, _, _ := net.SplitHostPort(upstream)
		sni := strings.TrimSpace(b.Config.UpstreamTLSServerName)
		if sni == "" {
			sni = host
		}
		var tlsCfg *tls.Config
		if b.Config.UpstreamTLSConfig != nil {
			tlsCfg = b.Config.UpstreamTLSConfig.Clone()
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = sni
			}
		} else {
			tlsCfg = &tls.Config{
				ServerName: sni,
				MinVersion: tls.VersionTLS12,
			}
		}
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream IRC TLS handshake: %w", err)
		}
		return tlsConn, nil
	}
	return conn, nil
}

type ircClientSession struct {
	bouncer       *IRCBouncer
	clientConn    net.Conn
	upstreamConn  net.Conn
	overlay       *IRCPQOverlay
	clientWriteMu sync.Mutex
	upWriteMu     sync.Mutex

	stateMu      sync.Mutex
	nick         string
	user         string
	passOK       bool
	capNegotiate bool
	welcomed     bool
	whisperRooms map[string]string // lower(room) -> display room name
}

func (s *ircClientSession) currentNick() string {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if s.nick == "" {
		return "*"
	}
	return s.nick
}

func (s *ircClientSession) sendClientLine(line string) error {
	safeLine, err := sanitizeSingleOutboundIRCLine(line)
	if err != nil {
		return err
	}
	s.clientWriteMu.Lock()
	defer s.clientWriteMu.Unlock()
	_, err = io.WriteString(s.clientConn, safeLine)
	return err
}

func (s *ircClientSession) sendUpstreamLine(line string) error {
	if s.upstreamConn == nil {
		return nil
	}
	safeLine, err := sanitizeSingleOutboundIRCLine(line)
	if err != nil {
		return err
	}
	s.upWriteMu.Lock()
	defer s.upWriteMu.Unlock()
	_, err = io.WriteString(s.upstreamConn, safeLine)
	return err
}

func (s *ircClientSession) sendQVeilNotice(target, text string) {
	if target == "" {
		target = s.currentNick()
	}
	msg := IRCMessage{
		Prefix:      "QVEIL!qveil@127.0.0.1",
		Command:     "NOTICE",
		Params:      []string{target, text},
		HasTrailing: true,
	}
	_ = s.sendClientLine(msg.Format())
}

func (b *IRCBouncer) serveClient(clientConn net.Conn) {
	overlay := b.Config.SharedOverlay
	if overlay == nil {
		overlay = NewIRCPQOverlay(b.Config.DecryptTag, b.Config.DropBaseURL)
	}
	sess := &ircClientSession{
		bouncer:      b,
		clientConn:   clientConn,
		overlay:      overlay,
		passOK:       b.Config.ClientPass == "",
		whisperRooms: make(map[string]string),
	}

	defer sess.cleanupWhisperRooms()

	// Dial upstream if configured
	if strings.TrimSpace(b.Config.UpstreamAddr) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		up, err := b.dialUpstream(ctx)
		cancel()
		if err != nil {
			sess.sendQVeilNotice("*", fmt.Sprintf("[QVEIL-ERR] Failed to dial upstream %s: %v", b.Config.UpstreamAddr, err))
			return
		}
		sess.upstreamConn = up
		defer up.Close()
	}

	done := make(chan struct{})
	var closeOnce sync.Once
	stopAll := func() {
		closeOnce.Do(func() {
			close(done)
			_ = clientConn.Close()
			if sess.upstreamConn != nil {
				_ = sess.upstreamConn.Close()
			}
		})
	}
	defer stopAll()

	// Upstream -> Local Client pump (Mode 2 PQ decryption + anti-replay + tamper warnings)
	if sess.upstreamConn != nil {
		go func() {
			defer stopAll()
			sess.pumpUpstreamToClient()
		}()
	}

	// Local Client -> Bouncer / Overlay / Whisper / Upstream loop
	reader := bufio.NewReaderSize(clientConn, maxIRCLineReadBytes)
	for {
		line, err := readBoundedLine(reader, maxIRCLineReadBytes)
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		msg, err := ParseIRCMessage(line)
		if err != nil {
			continue
		}
		if quit := sess.handleClientMessage(msg); quit {
			return
		}
	}
}

func readBoundedLine(r *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > limit+2 {
			return "", errors.New("IRC line exceeds maximum length")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(buf) > 0 {
				break
			}
			return "", err
		}
		break
	}
	if len(buf) > 0 && buf[len(buf)-1] == '\n' {
		buf = buf[:len(buf)-1]
		if len(buf) > 0 && buf[len(buf)-1] == '\r' {
			buf = buf[:len(buf)-1]
		}
	}
	if len(buf) > limit {
		return "", errors.New("IRC line exceeds maximum length")
	}
	for _, b := range buf {
		if b == '\r' || b == '\n' || b == 0x00 {
			return "", errors.New("FAIL-CLOSED: IRC line contains forbidden bare CR, embedded LF, or NUL byte")
		}
	}
	return string(buf), nil
}

func (s *ircClientSession) cleanupWhisperRooms() {
	s.stateMu.Lock()
	nick := s.nick
	rooms := make([]string, 0, len(s.whisperRooms))
	for _, r := range s.whisperRooms {
		rooms = append(rooms, r)
	}
	s.whisperRooms = make(map[string]string)
	s.stateMu.Unlock()

	if nick != "" && s.bouncer.Whisper != nil {
		for _, r := range rooms {
			_ = s.bouncer.Whisper.Part(r, nick)
		}
	}
}

func (s *ircClientSession) handleLocalOverlayCommand(cmdText string) {
	res := s.overlay.HandleLocalCommand(cmdText)
	nick := s.currentNick()
	for _, line := range res.ReplyLines {
		s.sendQVeilNotice(nick, line)
	}
	if res.BroadcastTarget != "" && len(res.BroadcastFrames) > 0 {
		for _, frame := range res.BroadcastFrames {
			if isWhisperChannel(res.BroadcastTarget) {
				_ = s.bouncer.Whisper.Send(res.BroadcastTarget, nick, frame)
			} else if s.upstreamConn != nil {
				out := IRCMessage{
					Command:     "PRIVMSG",
					Params:      []string{res.BroadcastTarget, frame},
					HasTrailing: true,
				}
				_ = s.sendUpstreamLine(out.Format())
			}
		}
	}
}

func isWhisperChannel(target string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), whisperChannelPrefix)
}

func (s *ircClientSession) maybeCompleteLocalRegistration() {
	if s.upstreamConn != nil {
		return // Upstream server issues 001 RPL_WELCOME
	}
	s.stateMu.Lock()
	ready := s.passOK && s.nick != "" && s.user != "" && !s.capNegotiate && !s.welcomed
	nick := s.nick
	if ready {
		s.welcomed = true
	}
	s.stateMu.Unlock()
	if ready {
		_ = s.sendClientLine(fmt.Sprintf(":qveil-ircd.local 001 %s :Welcome to Q-Veil Post-Quantum IRC (%s!qveil@127.0.0.1)\r\n", nick, nick))
		_ = s.sendClientLine(fmt.Sprintf(":qveil-ircd.local 005 %s CHANTYPES=#& PREFIX=(ov)@+ :are supported by this server\r\n", nick))
	}
}

func (s *ircClientSession) handleClientMessage(msg IRCMessage) (shouldQuit bool) {
	// Enforce optional local ClientPass before processing non-PASS/CAP/QUIT commands
	if msg.Command == "PASS" {
		if s.bouncer.Config.ClientPass != "" {
			supplied := msg.Trailing()
			if len(supplied) == len(s.bouncer.Config.ClientPass) &&
				subtle.ConstantTimeCompare([]byte(supplied), []byte(s.bouncer.Config.ClientPass)) == 1 {
				s.stateMu.Lock()
				s.passOK = true
				s.stateMu.Unlock()
				s.maybeCompleteLocalRegistration()
				return false
			}
			_ = s.sendClientLine(":qveil-ircd.local 464 * :Password incorrect\r\n")
			return true
		}
		// No local bouncer password configured: forward PASS to upstream IRC server.
		_ = s.sendUpstreamLine(msg.Format())
		return false
	}

	s.stateMu.Lock()
	authed := s.passOK
	s.stateMu.Unlock()
	if !authed && msg.Command != "CAP" && msg.Command != "QUIT" {
		_ = s.sendClientLine(":qveil-ircd.local 464 * :Password required\r\n")
		return true
	}

	switch msg.Command {
	case "CAP":
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
			return false
		}
		s.handleLocalCAP(msg)
		return false

	case "AUTHENTICATE":
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		} else {
			_ = s.sendClientLine(":qveil-ircd.local 904 * :SASL not configured in local-only mode\r\n")
		}
		return false

	case "NICK":
		if len(msg.Params) < 1 {
			return false
		}
		candidateNick := msg.Params[0]
		if err := ValidateIRCNick(candidateNick); err != nil {
			_ = s.sendClientLine(IRCMessage{
				Prefix:      "qveil-ircd.local",
				Command:     "432",
				Params:      []string{s.currentNick(), "Erroneous nickname: " + err.Error()},
				HasTrailing: true,
			}.Format())
			return false
		}
		s.stateMu.Lock()
		s.nick = candidateNick
		s.stateMu.Unlock()
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		} else {
			s.maybeCompleteLocalRegistration()
		}
		return false

	case "USER":
		if len(msg.Params) < 1 {
			return false
		}
		candidateUser := msg.Params[0]
		if candidateUser == "" || strings.ContainsAny(candidateUser, " \t\r\n\x00:,") {
			s.sendQVeilNotice(s.currentNick(), "[QVEIL-ERR] Invalid IRC username rejected")
			return false
		}
		s.stateMu.Lock()
		s.user = candidateUser
		s.stateMu.Unlock()
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		} else {
			s.maybeCompleteLocalRegistration()
		}
		return false

	case "PING":
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		} else {
			token := msg.Trailing()
			if token == "" {
				token = "qveil-ircd.local"
			}
			_ = s.sendClientLine(IRCMessage{
				Prefix:      "qveil-ircd.local",
				Command:     "PONG",
				Params:      []string{"qveil-ircd.local", token},
				HasTrailing: true,
			}.Format())
		}
		return false

	case "PONG":
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return false

	case "QUIT":
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return true

	case "QVEIL":
		s.handleLocalOverlayCommand(strings.Join(msg.Params, " "))
		return false

	case "JOIN":
		if len(msg.Params) == 0 {
			return false
		}
		rawChannels := strings.Split(msg.Params[0], ",")
		var upstreamChans []string
		for _, ch := range rawChannels {
			if ch == "" {
				continue
			}
			if err := ValidateIRCChannelName(ch); err != nil {
				s.sendQVeilNotice(s.currentNick(), fmt.Sprintf("[QVEIL-ERR] Rejected invalid channel name: %v", err))
				continue
			}
			if isWhisperChannel(ch) {
				s.handleWhisperJoin(ch)
			} else {
				upstreamChans = append(upstreamChans, ch)
			}
		}
		if len(upstreamChans) > 0 && s.upstreamConn != nil {
			out := msg
			out.Params = append([]string(nil), msg.Params...)
			out.Params[0] = strings.Join(upstreamChans, ",")
			_ = s.sendUpstreamLine(out.Format())
		}
		return false

	case "PART":
		if len(msg.Params) == 0 {
			return false
		}
		rawChannels := strings.Split(msg.Params[0], ",")
		var upstreamChans []string
		for _, ch := range rawChannels {
			if ch == "" {
				continue
			}
			if err := ValidateIRCChannelName(ch); err != nil {
				s.sendQVeilNotice(s.currentNick(), fmt.Sprintf("[QVEIL-ERR] Rejected invalid channel name: %v", err))
				continue
			}
			if isWhisperChannel(ch) {
				s.handleWhisperPart(ch)
			} else {
				upstreamChans = append(upstreamChans, ch)
			}
		}
		if len(upstreamChans) > 0 && s.upstreamConn != nil {
			out := msg
			out.Params = append([]string(nil), msg.Params...)
			out.Params[0] = strings.Join(upstreamChans, ",")
			_ = s.sendUpstreamLine(out.Format())
		}
		return false

	case "NAMES":
		if len(msg.Params) >= 1 {
			if err := ValidateIRCChannelName(msg.Params[0]); err != nil {
				s.sendQVeilNotice(s.currentNick(), fmt.Sprintf("[QVEIL-ERR] Rejected invalid channel name: %v", err))
				return false
			}
			if isWhisperChannel(msg.Params[0]) {
				s.sendWhisperNames(msg.Params[0])
				return false
			}
		}
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return false

	case "WHO":
		if len(msg.Params) >= 1 {
			if err := ValidateIRCTarget(msg.Params[0]); err != nil {
				s.sendQVeilNotice(s.currentNick(), fmt.Sprintf("[QVEIL-ERR] Rejected invalid WHO target: %v", err))
				return false
			}
			if isWhisperChannel(msg.Params[0]) {
				s.sendWhisperWho(msg.Params[0])
				return false
			}
		}
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return false

	case "PRIVMSG", "NOTICE":
		if len(msg.Params) < 2 {
			return false
		}
		target := msg.Params[0]
		text := msg.Params[1]

		if err := ValidateIRCTarget(target); err != nil {
			s.sendQVeilNotice(s.currentNick(), fmt.Sprintf("[QVEIL-ERR] Rejected invalid IRC target: %v", err))
			return false
		}

		// Intercept local `PRIVMSG QVEIL :...` commands BEFORE upstream!
		if strings.EqualFold(target, "QVEIL") {
			s.handleLocalOverlayCommand(text)
			return false
		}
		// Safety guard: never leak accidental `/qveil <cmd>` commands to clearnet IRC!
		if trimmed := strings.TrimSpace(text); strings.HasPrefix(strings.ToLower(trimmed), "/qveil ") {
			s.handleLocalOverlayCommand(strings.TrimSpace(trimmed[len("/qveil "):]))
			return false
		}

		// Mode 3: `#whisper/` virtual channel routing (NEVER leaks to clearnet upstream!)
		if isWhisperChannel(target) {
			nick := s.currentNick()
			payloads := []string{text}
			if s.overlay.IsEncrypted(target) {
				frames, err := s.overlay.EncryptMessage(target, text)
				if err != nil {
					s.sendQVeilNotice(target, "[PQ-ERR] "+err.Error())
					return false
				}
				payloads = frames
			}
			for _, p := range payloads {
				if err := s.bouncer.Whisper.Send(target, nick, p); err != nil {
					s.sendQVeilNotice(target, "[WHISPER-ERR] "+err.Error())
					return false
				}
			}
			return false
		}

		// Mode 2 (M7): Transparent PQ E2EE encryption for BOTH PRIVMSG and NOTICE on enabled channels/targets!
		if s.overlay.IsEncrypted(target) {
			frames, err := s.overlay.EncryptMessage(target, text)
			if err != nil {
				s.sendQVeilNotice(target, "[PQ-ERR] "+err.Error())
				return false
			}
			for _, frame := range frames {
				out := IRCMessage{
					Command:     msg.Command,
					Params:      []string{target, frame},
					HasTrailing: true,
				}
				_ = s.sendUpstreamLine(out.Format())
			}
			return false
		}

		// Plaintext pass-through
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return false

	default:
		if s.upstreamConn != nil {
			_ = s.sendUpstreamLine(msg.Format())
		}
		return false
	}
}

func (s *ircClientSession) handleLocalCAP(msg IRCMessage) {
	if len(msg.Params) == 0 {
		return
	}
	sub := strings.ToUpper(msg.Params[0])
	nick := s.currentNick()
	switch sub {
	case "LS":
		s.stateMu.Lock()
		s.capNegotiate = true
		s.stateMu.Unlock()
		_ = s.sendClientLine(IRCMessage{
			Prefix:      "qveil-ircd.local",
			Command:     "CAP",
			Params:      []string{nick, "LS", "multi-prefix message-tags server-time sasl"},
			HasTrailing: true,
		}.Format())
	case "LIST":
		_ = s.sendClientLine(IRCMessage{
			Prefix:      "qveil-ircd.local",
			Command:     "CAP",
			Params:      []string{nick, "LIST", ""},
			HasTrailing: true,
		}.Format())
	case "REQ":
		req := msg.Trailing()
		_ = s.sendClientLine(IRCMessage{
			Prefix:      "qveil-ircd.local",
			Command:     "CAP",
			Params:      []string{nick, "ACK", req},
			HasTrailing: true,
		}.Format())
	case "END":
		s.stateMu.Lock()
		s.capNegotiate = false
		s.stateMu.Unlock()
		s.maybeCompleteLocalRegistration()
	}
}

func (s *ircClientSession) handleWhisperJoin(room string) {
	nick := s.currentNick()
	if nick == "*" {
		s.sendQVeilNotice("*", "[WHISPER-ERR] Set NICK before joining "+room)
		return
	}
	deliver := func(ev WhisperBridgeEvent) {
		switch ev.Kind {
		case "JOIN":
			_ = s.sendClientLine(IRCMessage{
				Prefix:      fmt.Sprintf("%s!whisper@qveil.local", ev.Sender),
				Command:     "JOIN",
				Params:      []string{ev.Room},
				HasTrailing: true,
			}.Format())
		case "PART":
			_ = s.sendClientLine(IRCMessage{
				Prefix:  fmt.Sprintf("%s!whisper@qveil.local", ev.Sender),
				Command: "PART",
				Params:  []string{ev.Room},
			}.Format())
		case "PRIVMSG":
			s.deliverInboundMessage(IRCMessage{
				Prefix:      fmt.Sprintf("%s!whisper@qveil.local", ev.Sender),
				Command:     "PRIVMSG",
				Params:      []string{ev.Room, ev.Text},
				HasTrailing: true,
			})
		case "NOTICE":
			s.deliverInboundMessage(IRCMessage{
				Prefix:      fmt.Sprintf("%s!whisper@qveil.local", ev.Sender),
				Command:     "NOTICE",
				Params:      []string{ev.Room, ev.Text},
				HasTrailing: true,
			})
		}
	}
	if err := s.bouncer.Whisper.Join(room, nick, deliver); err != nil {
		s.sendQVeilNotice(nick, "[WHISPER-ERR] "+err.Error())
		return
	}
	s.stateMu.Lock()
	s.whisperRooms[normalizeWhisperRoom(room)] = room
	s.stateMu.Unlock()

	_ = s.sendClientLine(IRCMessage{
		Prefix:      fmt.Sprintf("%s!whisper@qveil.local", nick),
		Command:     "JOIN",
		Params:      []string{room},
		HasTrailing: true,
	}.Format())
	s.sendWhisperNames(room)
}

func (s *ircClientSession) handleWhisperPart(room string) {
	nick := s.currentNick()
	_ = s.bouncer.Whisper.Part(room, nick)
	s.stateMu.Lock()
	delete(s.whisperRooms, normalizeWhisperRoom(room))
	s.stateMu.Unlock()
	_ = s.sendClientLine(IRCMessage{
		Prefix:  fmt.Sprintf("%s!whisper@qveil.local", nick),
		Command: "PART",
		Params:  []string{room},
	}.Format())
}

func (s *ircClientSession) sendWhisperNames(room string) {
	nick := s.currentNick()
	members := s.bouncer.Whisper.Members(room)
	_ = s.sendClientLine(IRCMessage{
		Prefix:      "qveil-ircd.local",
		Command:     "353",
		Params:      []string{nick, "=", room, strings.Join(members, " ")},
		HasTrailing: true,
	}.Format())
	_ = s.sendClientLine(IRCMessage{
		Prefix:      "qveil-ircd.local",
		Command:     "366",
		Params:      []string{nick, room, "End of /NAMES list."},
		HasTrailing: true,
	}.Format())
}

func (s *ircClientSession) sendWhisperWho(room string) {
	nick := s.currentNick()
	for _, m := range s.bouncer.Whisper.Members(room) {
		_ = s.sendClientLine(IRCMessage{
			Prefix:      "qveil-ircd.local",
			Command:     "352",
			Params:      []string{nick, room, "whisper", "qveil.local", "qveil-ircd.local", m, "H", "0 Q-Veil Whisper Peer"},
			HasTrailing: true,
		}.Format())
	}
	_ = s.sendClientLine(IRCMessage{
		Prefix:      "qveil-ircd.local",
		Command:     "315",
		Params:      []string{nick, room, "End of /WHO list."},
		HasTrailing: true,
	}.Format())
}

func (s *ircClientSession) pumpUpstreamToClient() {
	reader := bufio.NewReaderSize(s.upstreamConn, maxIRCLineReadBytes)
	for {
		line, err := readBoundedLine(reader, maxIRCLineReadBytes)
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		msg, err := ParseIRCMessage(line)
		if err != nil {
			// Fail-closed: drop malformed/unparseable upstream frames instead of forwarding raw bytes.
			continue
		}
		s.deliverInboundMessage(msg)
	}
}

func (s *ircClientSession) deliverInboundMessage(msg IRCMessage) {
	if (msg.Command == "PRIVMSG" || msg.Command == "NOTICE") && len(msg.Params) >= 2 {
		target := msg.Params[0]
		text := msg.Params[1]
		if IsQV1Frame(text) {
			senderNick := msg.Nick()
			channelKey := target
			if !strings.HasPrefix(target, "#") && !strings.HasPrefix(target, "&") {
				// Direct message: key is stored under the remote sender's nick (or target fallback).
				if s.overlay.IsEncrypted(senderNick) {
					channelKey = senderNick
				}
			}

			res, err := s.overlay.DecryptFrame(senderNick, channelKey, text)
			if err != nil {
				noticeTarget := target
				if !strings.HasPrefix(noticeTarget, "#") && !strings.HasPrefix(noticeTarget, "&") {
					noticeTarget = s.currentNick()
				}
				s.sendQVeilNotice(noticeTarget, fmt.Sprintf("[PQ-SECURITY-WARNING] Dropped +QV1 frame from %s on %s: %v", senderNick, channelKey, err))
				return
			}
			if !res.Complete {
				return // Multi-chunk frame still reassembling; wait for remaining parts
			}
			if res.IsRatchet {
				noticeTarget := target
				if !strings.HasPrefix(noticeTarget, "#") && !strings.HasPrefix(noticeTarget, "&") {
					noticeTarget = s.currentNick()
				}
				s.sendQVeilNotice(noticeTarget, fmt.Sprintf("[PQ] %s (ratcheted by %s)", res.Plaintext, senderNick))
				return
			}

			// H2: Strip NUL bytes and split multiline decrypted plaintext into individual safe
			// IRC frames (bounded to maxDecryptedIRCLines) so a malicious peer inside an
			// encrypted channel can NEVER forge raw IRC protocol lines (e.g. :QVEIL NOTICE).
			safeLines := splitSafeDecryptedLines(res.Plaintext, maxDecryptedIRCLines)
			for _, safeLine := range safeLines {
				delivered := msg
				delivered.Params = append([]string(nil), msg.Params...)
				delivered.Params[1] = s.overlay.DecryptTag + safeLine
				delivered.HasTrailing = true
				_ = s.sendClientLine(delivered.Format())
			}
			return
		}
	}

	_ = s.sendClientLine(msg.Format())
}
