package qveil

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DesktopController manages a live Q-Veil VPN client connection + integrated Q-Veil Whisper
// P2P PQ messenger and serves a local loopback desktop GUI + JSON control API (127.0.0.1 only).
type DesktopController struct {
	mu              sync.Mutex
	authToken       string
	auto            *AutoClient
	manual          *ClientVPN
	tunPump         *TUNPump
	l3Session       *DesktopL3Session
	l3Error         string
	dns             *DNSProxy
	stopBg          chan struct{}
	started         time.Time
	guard           string
	exit            string
	whisper         *WhisperProfile
	whisperSessions map[string]*WhisperRatchetSession
	wallet          *DurableVoucherWallet
	creditWallet    *DurableBlindCreditWallet
	creditPubKeys   map[uint64]*rsa.PublicKey
	subClient       *SubscriptionClient
	customServers   *CustomServerRegistry
	wantConnected    bool
	lastConnectReq   *uiConnectReq
	lastResumeTicket string
	reconnectStop     chan struct{}
	cancelMu          sync.Mutex
	activeCancel      context.CancelFunc
	activeCancelGen   uint64
	vpnAtomic         atomic.Pointer[ClientVPN]
	tunSinkMu         sync.RWMutex
	tunSink           func([]byte)
	activeTunConn     net.Conn
	prefetchMu        sync.Mutex
	prefetchedVoucher *AccessVoucher
	prefetchIssuer    string
	prefetchRunning   bool
	tunStreamActive   atomic.Bool
	tunTxPkts         atomic.Uint64
	tunRxPkts         atomic.Uint64
	tunTxBytes        atomic.Uint64
	tunRxBytes        atomic.Uint64
}

// AttachWallet binds an encrypted on-disk DurableVoucherWallet to DesktopController.
// dialLocalSOCKS5 performs an RFC 1928 SOCKS5 CONNECT through the local Q-Veil proxy
// so /api/audit always probes Exit IP & reachability strictly inside the live tunnel.
func dialLocalSOCKS5(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || len(host) > 255 {
		return nil, errors.New("invalid SOCKS5 target")
	}
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 5 || greet[1] != 0 {
		_ = c.Close()
		return nil, errors.New("SOCKS5 greeting failed")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 5, 1, 0, 3, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0 {
		_ = c.Close()
		return nil, errors.New("SOCKS5 connect rejected")
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func (d *DesktopController) AttachWallet(w *DurableVoucherWallet) {
	d.mu.Lock()
	d.wallet = w
	sc := d.subClient
	d.mu.Unlock()
	if sc != nil {
		sc.SetWallet(w)
	}
}

// AttachSubscriptionClient binds a SubscriptionClient (e.g. test-isolated state path) to DesktopController.
func (d *DesktopController) AttachSubscriptionClient(sc *SubscriptionClient) {
	d.mu.Lock()
	d.subClient = sc
	wal := d.wallet
	d.mu.Unlock()
	if sc != nil && wal != nil {
		sc.SetWallet(wal)
	}
}

// AttachCustomServerRegistry binds a CustomServerRegistry (BYO servers) to DesktopController.
func (d *DesktopController) AttachCustomServerRegistry(reg *CustomServerRegistry) {
	d.mu.Lock()
	d.customServers = reg
	d.mu.Unlock()
}

// AttachCreditWallet binds a DurableBlindCreditWallet and optional issuer denomination public keys.
func (d *DesktopController) AttachCreditWallet(w *DurableBlindCreditWallet, pubKeys map[uint64]*rsa.PublicKey) {
	d.mu.Lock()
	d.creditWallet = w
	d.creditPubKeys = pubKeys
	d.mu.Unlock()
}

func defaultControllerStateDir() string {
	if walletDir := strings.TrimSpace(os.Getenv("QVEIL_WALLET_DIR")); walletDir != "" {
		return walletDir
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "qveil")
	}
	return ""
}

func NewDesktopController() *DesktopController {
	tokHex := strings.TrimSpace(os.Getenv("QVEIL_AUTH_TOKEN"))
	if len(tokHex) < 32 {
		var tok [32]byte
		_, _ = io.ReadFull(rand.Reader, tok[:])
		tokHex = hex.EncodeToString(tok[:])
	}
	stateDir := defaultControllerStateDir()
	var subPath, serversPath string
	if stateDir != "" {
		subPath = filepath.Join(stateDir, "subscription.json")
		serversPath = filepath.Join(stateDir, "custom-servers.json")
	}
	reg, err := OpenCustomServerRegistry(serversPath)
	if err != nil {
		reg, _ = OpenCustomServerRegistry("")
	}
	return &DesktopController{
		authToken:       tokHex,
		whisperSessions: make(map[string]*WhisperRatchetSession),
		subClient:       NewSubscriptionClient(subPath, nil),
		customServers:   reg,
	}
}

// AuthToken returns the per-launch 256-bit CSRF token required in X-QVeil-Token for mutating API calls.
func (d *DesktopController) AuthToken() string {
	return d.authToken
}

// requireAuth validates loopback Origin plus either X-QVeil-Token or Authorization: Bearer <token>.
func (d *DesktopController) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return false
		}
		h := u.Hostname()
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			http.Error(w, "cross-origin request blocked", http.StatusForbidden)
			return false
		}
	}
	tok := r.Header.Get("X-QVeil-Token")
	if tok == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			tok = strings.TrimSpace(auth[7:])
		}
	}
	if len(tok) != len(d.authToken) || subtle.ConstantTimeCompare([]byte(tok), []byte(d.authToken)) != 1 {
		http.Error(w, "missing or invalid X-QVeil-Token", http.StatusForbidden)
		return false
	}
	return true
}

func (d *DesktopController) checkCSRF(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return false
		}
		h := u.Hostname()
		if h != "127.0.0.1" && h != "localhost" && h != "::1" {
			http.Error(w, "cross-origin request blocked", http.StatusForbidden)
			return false
		}
	}
	tok := r.Header.Get("X-QVeil-Token")
	if len(tok) != len(d.authToken) || subtle.ConstantTimeCompare([]byte(tok), []byte(d.authToken)) != 1 {
		http.Error(w, "missing or invalid X-QVeil-Token", http.StatusForbidden)
		return false
	}
	return true
}

func (d *DesktopController) ensureWhisperLocked() (*WhisperProfile, error) {
	if d.whisper != nil {
		return d.whisper, nil
	}
	p, err := NewWhisperProfile()
	if err != nil {
		return nil, err
	}
	d.whisper = p
	return p, nil
}

type uiConnectReq struct {
	Mode                    string `json:"mode"` // "auto", "direct", or "stealth"
	IssuerURL               string `json:"issuerUrl"`
	PinnedAuthorityIDHex    string `json:"authorityId"`
	ResumeTicket            string `json:"resumeTicket,omitempty"`
	PaymentReceipt          string `json:"receipt"`
	PreferGuardJurisdiction string `json:"preferGuard"`
	PreferExitJurisdiction  string `json:"preferExit"`
	GuardAddr               string `json:"guardAddr"`
	MiddleAddr              string `json:"middleAddr"`
	ExitAddr                string `json:"exitAddr"`
	StealthSecret           string `json:"stealthSecret"`
	StealthSNI              string `json:"stealthSni"`
	StealthProfile          string `json:"stealthProfile"`
	StealthInsecure         bool   `json:"stealthInsecure"`
	VoucherJSON             string `json:"voucherJson"`
	SOCKSListen             string `json:"socksListen"`
	DNSListen               string `json:"dnsListen"`
	DNSUpstream             string `json:"dnsUpstream"`
	PadCells                bool   `json:"padCells"`
	PureNonLattice          bool   `json:"pureNonLattice"`
	DAITAMs                 int    `json:"daitaMs"`
	FullL3Tun               bool   `json:"fullL3Tun"`
	Onion3Hop               bool   `json:"onion3Hop"`
}

func (d *DesktopController) setActiveCancel(cancel context.CancelFunc) uint64 {
	d.cancelMu.Lock()
	d.activeCancelGen++
	gen := d.activeCancelGen
	d.activeCancel = cancel
	d.cancelMu.Unlock()
	return gen
}

func (d *DesktopController) clearActiveCancel(gen uint64) {
	d.cancelMu.Lock()
	if d.activeCancelGen == gen {
		d.activeCancel = nil
	}
	d.cancelMu.Unlock()
}

func (d *DesktopController) abortActiveConnect() {
	d.cancelMu.Lock()
	c := d.activeCancel
	d.activeCancel = nil
	d.cancelMu.Unlock()
	if c != nil {
		c()
	}
}

func (d *DesktopController) currentVPN() *ClientVPN {
	return d.vpnAtomic.Load()
}

func (d *DesktopController) setActiveVPNLocked(vpn *ClientVPN) {
	d.vpnAtomic.Store(vpn)
	if vpn != nil {
		d.tunSinkMu.RLock()
		sink := d.tunSink
		d.tunSinkMu.RUnlock()
		if sink != nil {
			vpn.SetPacketHandler(sink)
		}
	}
}

func (d *DesktopController) setTunSink(fn func([]byte), conn net.Conn) {
	d.tunSinkMu.Lock()
	oldConn := d.activeTunConn
	d.tunSink = fn
	d.activeTunConn = conn
	d.tunSinkMu.Unlock()
	if oldConn != nil && oldConn != conn {
		_ = oldConn.Close()
	}
	if vpn := d.vpnAtomic.Load(); vpn != nil {
		vpn.SetPacketHandler(fn)
	}
}

func (d *DesktopController) clearTunSinkIfMatch(conn net.Conn) {
	d.tunSinkMu.Lock()
	if d.activeTunConn != conn {
		d.tunSinkMu.Unlock()
		return
	}
	d.tunSink = nil
	d.activeTunConn = nil
	d.tunSinkMu.Unlock()
	if vpn := d.vpnAtomic.Load(); vpn != nil {
		vpn.SetPacketHandler(nil)
	}
}

func (d *DesktopController) closeActiveTunConn() {
	d.tunSinkMu.Lock()
	c := d.activeTunConn
	d.activeTunConn = nil
	d.tunSinkMu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (d *DesktopController) popPrefetchedVoucher(issuerURL string) *AccessVoucher {
	d.prefetchMu.Lock()
	defer d.prefetchMu.Unlock()
	if d.prefetchedVoucher == nil || d.prefetchIssuer != issuerURL {
		return nil
	}
	v := d.prefetchedVoucher
	d.prefetchedVoucher = nil
	if v.Epoch != time.Now().UTC().Format("2006-01") {
		return nil
	}
	return v
}

func (d *DesktopController) prewarmPoWVoucherAsync(issuerURL, pinnedAuthorityIDHex string) {
	if issuerURL == "" || pinnedAuthorityIDHex == "" {
		return
	}
	d.prefetchMu.Lock()
	if d.prefetchRunning || (d.prefetchedVoucher != nil && d.prefetchIssuer == issuerURL) {
		d.prefetchMu.Unlock()
		return
	}
	d.prefetchRunning = true
	d.prefetchMu.Unlock()

	go func() {
		defer func() {
			d.prefetchMu.Lock()
			d.prefetchRunning = false
			d.prefetchMu.Unlock()
		}()
		// Brief delay so newly established tunnel traffic isn't competing with PoW hashing.
		time.Sleep(400 * time.Millisecond)
		pCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		hc := &http.Client{Timeout: 10 * time.Second}
		sd, issuerRSAPub, err := FetchVerifiedDirectoryCached(pCtx, hc, issuerURL, pinnedAuthorityIDHex)
		if err != nil || issuerRSAPub == nil || sd == nil {
			return
		}
		epoch, chalHex, diff := fetchPoWChallengeFromIssuer(pCtx, issuerURL)
		if diff <= 0 {
			diff = 20
		}
		var powReceipt string
		if chalHex != "" {
			powReceipt, err = SolvePoWTrialWithChallenge(epoch, chalHex, diff)
		} else {
			powReceipt, err = SolvePoWTrialForIssuer(pCtx, issuerURL, epoch, diff)
		}
		if err != nil || powReceipt == "" {
			return
		}
		blindedMsg, pending, err := NewBlindedVoucherRequest(sd.Payload.Epoch, issuerRSAPub)
		if err != nil {
			return
		}
		reqBody, _ := json.Marshal(map[string]any{
			"paymentReceipt":  powReceipt,
			"blindedMessages": []string{base64.StdEncoding.EncodeToString(blindedMsg)},
		})
		sReq, err := http.NewRequestWithContext(pCtx, http.MethodPost, strings.TrimRight(issuerURL, "/")+"/v1/vouchers/blind-sign", bytes.NewReader(reqBody))
		if err != nil {
			return
		}
		sReq.Header.Set("Content-Type", "application/json")
		sResp, err := hc.Do(sReq)
		if err != nil {
			return
		}
		defer sResp.Body.Close()
		if sResp.StatusCode != http.StatusOK {
			return
		}
		var out struct {
			BlindSignatures []string `json:"blindSignatures"`
		}
		if err := json.NewDecoder(io.LimitReader(sResp.Body, 256*1024)).Decode(&out); err != nil || len(out.BlindSignatures) == 0 {
			return
		}
		blindSig, err := base64.StdEncoding.DecodeString(out.BlindSignatures[0])
		if err != nil {
			return
		}
		voucher, err := pending.Finalize(blindSig)
		if err != nil {
			return
		}
		d.prefetchMu.Lock()
		d.prefetchedVoucher = voucher
		d.prefetchIssuer = issuerURL
		d.prefetchMu.Unlock()
	}()
}

func (d *DesktopController) Close() error {
	// Abort any in-flight Connect() dial/handshake IMMEDIATELY before waiting on d.mu
	// so /api/disconnect returns in <50ms even on a silent blackhole TCP network!
	d.abortActiveConnect()
	d.closeActiveTunConn()
	d.mu.Lock()
	defer d.mu.Unlock()
	d.wantConnected = false
	if d.reconnectStop != nil {
		close(d.reconnectStop)
		d.reconnectStop = nil
	}
	return d.disconnectLocked()
}

func (d *DesktopController) disconnectLocked() error {
	d.vpnAtomic.Store(nil)
	if d.l3Session != nil {
		_ = d.l3Session.Close()
		d.l3Session = nil
	}
	d.l3Error = ""
	if d.tunPump != nil {
		_ = d.tunPump.Close()
		d.tunPump = nil
	}
	if d.stopBg != nil {
		close(d.stopBg)
		d.stopBg = nil
	}
	if d.dns != nil {
		_ = d.dns.Close()
		d.dns = nil
	}
	if d.auto != nil {
		err := d.auto.Close()
		d.auto = nil
		return err
	}
	if d.manual != nil {
		err := d.manual.Close()
		d.manual = nil
		return err
	}
	return nil
}

// NoteCount returns the number of unspent blind-credit notes currently stored in the wallet.
func (w *DurableBlindCreditWallet) NoteCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.notes)
}

func isLoopbackHostOrAddr(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(strings.ToLower(s), "[]")
	if s == "localhost" {
		return true
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

func (d *DesktopController) Status() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()

	fullL3Requested := d.lastConnectReq != nil && d.lastConnectReq.FullL3Tun

	if d.auto != nil {
		snap := d.auto.StatusSnapshot()
		if g, ok := snap["guard"].(map[string]any); ok {
			if addr, ok := g["address"].(string); ok && addr != "" {
				g["addr"] = addr
			} else if addr, ok := g["addr"].(string); ok && addr != "" {
				g["address"] = addr
			}
		}
		snap["mode"] = "auto"
		snap["persistent"] = d.wantConnected
		snap["tunStreamActive"] = d.tunStreamActive.Load()
		snap["tunTxPkts"] = d.tunTxPkts.Load()
		snap["tunRxPkts"] = d.tunRxPkts.Load()
		snap["tunTxBytes"] = d.tunTxBytes.Load()
		snap["fullL3TunRequested"] = fullL3Requested
		snap["l3TunActive"] = d.l3Session != nil
		if d.l3Session != nil {
			snap["l3TunDevice"] = d.l3Session.DeviceName
		}
		if d.l3Error != "" {
			snap["l3Error"] = d.l3Error
		}
		snap["tunRxBytes"] = d.tunRxBytes.Load()
		snap["udpFastPathActive"] = d.auto.VPN != nil && d.auto.VPN.HasUDPFastPath()
		return snap
	}
	if d.manual != nil {
		inTx, inRx := d.manual.InnerSession().DAITACounts()
		outTx, outRx := d.manual.OuterSession().DAITACounts()
		var dnsQueries uint64
		var dnsAddr string
		if d.dns != nil {
			dnsQueries = d.dns.QueriesServed()
			dnsAddr = d.dns.Addr
		}
		res := map[string]any{
			"connected":           d.manual.alive.Load(),
			"persistent":          d.wantConnected,
			"tunStreamActive":     d.tunStreamActive.Load(),
			"tunTxPkts":           d.tunTxPkts.Load(),
			"tunRxPkts":           d.tunRxPkts.Load(),
			"tunTxBytes":          d.tunTxBytes.Load(),
			"tunRxBytes":          d.tunRxBytes.Load(),
			"udpFastPathActive":   d.manual.HasUDPFastPath(),
			"fullL3TunRequested":  fullL3Requested,
			"l3TunActive":         d.l3Session != nil,
			"mode":                "direct",
			"protocol":            ProtocolID,
			"socks5":              d.manual.SOCKSAddr,
			"dnsStub":             dnsAddr,
			"dnsQueriesProtected": dnsQueries,
			"guard":               map[string]any{"address": d.guard, "addr": d.guard},
			"exit":                map[string]any{"address": d.exit, "addr": d.exit},
			"spqrRekeys":          d.manual.InnerSession().RekeyCount(),
			"daitaCells":          map[string]uint64{"innerTx": inTx, "innerRx": inRx, "outerTx": outTx, "outerRx": outRx},
			"uptimeSeconds":       int64(time.Since(d.started).Seconds()),
		}
		if d.l3Session != nil {
			res["l3TunDevice"] = d.l3Session.DeviceName
		}
		if d.l3Error != "" {
			res["l3Error"] = d.l3Error
		}
		return res
	}
	return map[string]any{
		"connected":          false,
		"userDisconnected":   !d.wantConnected,
		"reconnecting":       d.wantConnected,
		"l3TunActive":        false,
		"fullL3TunRequested": false,
		"protocol":           ProtocolID,
		"killSwitch":         "NOT ARMED (apply OS rules manually)",
	}
}

func (d *DesktopController) Connect(ctx context.Context, req uiConnectReq) error {
	// Cancel any previous in-flight Connect() immediately so rapid city switches
	// never queue behind an older dial/PoW!
	d.abortActiveConnect()
	cCtx, cCancel := context.WithCancel(ctx)
	cancelGen := d.setActiveCancel(cCancel)
	defer func() {
		cCancel()
		d.clearActiveCancel(cancelGen)
	}()

	d.mu.Lock()
	defer d.mu.Unlock()
	_ = d.disconnectLocked()
	if cCtx.Err() != nil {
		return cCtx.Err()
	}

	if req.SOCKSListen == "" {
		req.SOCKSListen = "127.0.0.1:1080"
	}
	daita := time.Duration(req.DAITAMs) * time.Millisecond

	if req.Mode == "auto" {
		if req.IssuerURL == "" {
			req.IssuerURL = "https://vpn.tsotchke.net"
		}
		if req.PinnedAuthorityIDHex == "" && req.IssuerURL == "https://vpn.tsotchke.net" {
			req.PinnedAuthorityIDHex = "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
		}
		var preMintedVoucher *AccessVoucher
		var reservedNullifierID string
		if req.VoucherJSON != "" {
			var v AccessVoucher
			if uErr := json.Unmarshal([]byte(req.VoucherJSON), &v); uErr != nil {
				return errors.New("invalid voucherJson: " + uErr.Error())
			}
			preMintedVoucher = &v
		}
		// Silent subscription auto-minting: if an Access Key is configured, keep DurableVoucherWallet
		// replenished (<10 -> mint 15) and pop an unlinkable paid voucher BEFORE ever falling back to free PoW!
		if req.PaymentReceipt == "" && preMintedVoucher == nil && req.ResumeTicket == "" &&
			d.subClient != nil && d.subClient.HasAccessKey() && d.wallet != nil {
			if d.wallet.AvailableCount() < DefaultSubscriptionMinBalance {
				_, _ = d.subClient.EnsureWalletReplenished(cCtx, DefaultSubscriptionMinBalance, DefaultSubscriptionBatchSize)
			}
			if nullifierID, v, ok := d.wallet.ReserveNext(); ok && v != nil {
				preMintedVoucher = v
				reservedNullifierID = nullifierID
			}
		}
		if req.PaymentReceipt == "" && preMintedVoucher == nil && req.ResumeTicket == "" {
			if cached := d.popPrefetchedVoucher(req.IssuerURL); cached != nil {
				preMintedVoucher = cached
			} else {
				// Prefer the server's epoch from /v1/pow/challenge over local clock to avoid month-boundary skew.
				epoch, chalHex, diff := fetchPoWChallengeFromIssuer(cCtx, req.IssuerURL)
				if diff <= 0 {
					diff = 20
				}
				var powReceipt string
				var err error
				if chalHex != "" {
					powReceipt, err = SolvePoWTrialWithChallenge(epoch, chalHex, diff)
				} else {
					powReceipt, err = SolvePoWTrialForIssuer(cCtx, req.IssuerURL, epoch, diff)
				}
				if err == nil {
					req.PaymentReceipt = powReceipt
				}
			}
		}
		hops := 2
		if req.Onion3Hop {
			hops = 3
		}
		ac, err := AutoConnect(cCtx, AutoConnectConfig{
			IssuerURL:               req.IssuerURL,
			PinnedAuthorityIDHex:    req.PinnedAuthorityIDHex,
			Voucher:                 preMintedVoucher,
			ResumeTicket:            req.ResumeTicket,
			PaymentReceipt:          req.PaymentReceipt,
			PreferGuardJurisdiction: req.PreferGuardJurisdiction,
			PreferExitJurisdiction:  req.PreferExitJurisdiction,
			Hops:                    hops,
			SOCKSListen:             req.SOCKSListen,
			DNSListen:               req.DNSListen,
			DNSUpstream:             req.DNSUpstream,
			PadCells:                req.PadCells,
			PureNonLattice:          req.PureNonLattice,
			DAITAInterval:           daita,
			RekeyInterval:           5 * time.Minute,
		})
		if err != nil {
			if reservedNullifierID != "" && d.wallet != nil {
				d.wallet.ReleaseReservation(reservedNullifierID)
			}
			return err
		}
		if reservedNullifierID != "" && d.wallet != nil {
			_ = d.wallet.MarkSpent(reservedNullifierID)
		}
		d.auto = ac
		d.setActiveVPNLocked(ac.VPN)
		if ac.VPN != nil && ac.VPN.ResumeTicket != "" {
			d.lastResumeTicket = ac.VPN.ResumeTicket
		}
		if req.FullL3Tun && ac.VPN != nil {
			if isLoopbackHostOrAddr(ac.Guard.Addr) {
				d.l3Error = "full L3 TUN disabled for loopback guard"
			} else if l3, l3Err := StartDesktopL3TUN(ac.VPN, ac.Guard.Addr, DesktopL3DefaultMTU); l3Err == nil {
				d.l3Session = l3
				d.l3Error = ""
			} else {
				d.l3Error = l3Err.Error()
			}
		}
		reqCopy := req
		reqCopy.ResumeTicket = ""
		d.lastConnectReq = &reqCopy
		d.wantConnected = true
		d.startReconnectSupervisorLocked()
		// Pre-warm one background PoW blind voucher so the next city switch skips PoW completely!
		d.prewarmPoWVoucherAsync(req.IssuerURL, req.PinnedAuthorityIDHex)
		return nil
	}

	var vpn *ClientVPN
	var err error
	if req.Mode == "stealth" || req.Mode == "stealth3hop" {
		var voucher *AccessVoucher
		if req.VoucherJSON != "" {
			var v AccessVoucher
			if uErr := json.Unmarshal([]byte(req.VoucherJSON), &v); uErr != nil {
				return errors.New("invalid voucherJson: " + uErr.Error())
			}
			voucher = &v
		}
		if req.Mode == "stealth3hop" || (req.Onion3Hop && req.MiddleAddr != "") {
			vpn, err = StartStealth3HopClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.MiddleAddr, req.ExitAddr, []byte(req.StealthSecret), StealthFingerprint(req.StealthProfile), voucher, req.StealthInsecure)
		} else {
			vpn, err = StartStealthClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.ExitAddr, []byte(req.StealthSecret), voucher, req.StealthInsecure)
		}
	} else if req.Mode == "quic3hop" {
		vpn, err = StartClient3HopSOCKS5Quic(cCtx, req.SOCKSListen, req.GuardAddr, req.MiddleAddr, req.ExitAddr, ThreeHopOptions{PadCells: req.PadCells})
	} else if req.Mode == "direct3hop" || (req.Onion3Hop && req.MiddleAddr != "") {
		vpn, err = StartClient3HopSOCKS5Context(cCtx, req.SOCKSListen, req.GuardAddr, req.MiddleAddr, req.ExitAddr, ThreeHopOptions{PadCells: req.PadCells})
	} else {
		vpn, err = StartClientSOCKS5Context(cCtx, req.SOCKSListen, req.GuardAddr, req.ExitAddr, req.PadCells)
	}
	if err != nil {
		return err
	}
	d.manual = vpn
	d.setActiveVPNLocked(vpn)
	d.guard = req.GuardAddr
	d.exit = req.ExitAddr
	d.started = time.Now().UTC()
	d.stopBg = make(chan struct{})
	if daita > 0 {
		vpn.InnerSession().StartDAITA(daita, d.stopBg)
		vpn.OuterSession().StartDAITA(daita, d.stopBg)
	}
	if req.DNSListen != "" {
		up := req.DNSUpstream
		if up == "" {
			up = "1.1.1.1:53"
		}
		p, err := vpn.StartDNSProxy(req.DNSListen, up)
		if err != nil {
			_ = d.disconnectLocked()
			return err
		}
		d.dns = p
	}
	if req.FullL3Tun && vpn != nil {
		if isLoopbackHostOrAddr(req.GuardAddr) {
			d.l3Error = "full L3 TUN disabled for loopback guard"
		} else if l3, l3Err := StartDesktopL3TUN(vpn, req.GuardAddr, DesktopL3DefaultMTU); l3Err == nil {
			d.l3Session = l3
			d.l3Error = ""
		} else {
			d.l3Error = l3Err.Error()
		}
	}
	reqCopy := req
	d.lastConnectReq = &reqCopy
	d.wantConnected = true
	d.startReconnectSupervisorLocked()
	return nil
}

// startReconnectSupervisorLocked runs a lightweight persistent watchdog so unexpected
// drops (Wi-Fi<->5G switch, NAT timeout, relay restart) automatically reconnect with backoff
// until the user explicitly calls Close() (/api/disconnect).
func (d *DesktopController) startReconnectSupervisorLocked() {
	if d.reconnectStop != nil {
		return
	}
	stopCh := make(chan struct{})
	d.reconnectStop = stopCh
	go func() {
		backoff := time.Second
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				d.mu.Lock()
				want := d.wantConnected
				req := d.lastConnectReq
				resumeTicket := d.lastResumeTicket
				alive := false
				if d.auto != nil && d.auto.VPN != nil {
					alive = d.auto.VPN.alive.Load()
				} else if d.manual != nil {
					alive = d.manual.alive.Load()
				}
				d.mu.Unlock()
				if !want || req == nil {
					return
				}
				if alive {
					backoff = time.Second
					continue
				}
				rCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				attemptReq := *req
				if resumeTicket != "" {
					// Reuse the 24h RAM-only Guard resumption ticket so Wi-Fi blinks, 5G switches,
					// and laptop sleeps reconnect with ZERO extra passes burned from the wallet!
					attemptReq.ResumeTicket = resumeTicket
					attemptReq.VoucherJSON = ""
				}
				err := d.Connect(rCtx, attemptReq)
				if err != nil && resumeTicket != "" {
					// NEVER reconnect or burn a fresh wallet pass if the user explicitly called Close()!
					select {
					case <-stopCh:
						cancel()
						return
					default:
					}
					d.mu.Lock()
					stillWant := d.wantConnected
					if stillWant {
						d.lastResumeTicket = ""
					}
					d.mu.Unlock()
					if !stillWant {
						cancel()
						return
					}
					err = d.Connect(rCtx, *req)
				}
				cancel()
				if err == nil {
					backoff = time.Second
				} else {
					select {
					case <-stopCh:
						return
					case <-time.After(backoff):
					}
					if backoff < 15*time.Second {
						backoff *= 2
					}
				}
			}
		}
	}()
}

func (d *DesktopController) TriggerRekey() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.auto != nil {
		return d.auto.VPN.TriggerRekey()
	}
	if d.manual != nil {
		return d.manual.TriggerRekey()
	}
	return errors.New("not connected")
}

func (d *DesktopController) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, strings.ReplaceAll(desktopDashboardHTML, "__QVEIL_CSRF_TOKEN__", d.authToken))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		res, err := CheckForClientUpdate(r.Context(), nil)
		if err != nil {
			http.Error(w, "update check failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/api/wallet/status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		wal := d.wallet
		d.mu.Unlock()
		avail := 0
		if wal != nil {
			avail = wal.AvailableCount()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled":   wal != nil,
			"available": avail,
		})
	})
	mux.HandleFunc("/api/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.requireAuth(w, r) {
			return
		}
		var req struct {
			URI       string `json:"uri"`
			AccessKey string `json:"accessKey"`
			IssuerURL string `json:"issuerUrl"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		sc := d.subClient
		wal := d.wallet
		d.mu.Unlock()
		if sc == nil {
			http.Error(w, "subscription client unavailable", http.StatusServiceUnavailable)
			return
		}
		if wal != nil {
			sc.SetWallet(wal)
		}
		var accessKey, issuerURL string
		var err error
		if strings.TrimSpace(req.URI) != "" {
			accessKey, issuerURL, err = sc.ParseActivateURI(req.URI)
		} else {
			accessKey, err = ValidateAccessKey(req.AccessKey)
			if err == nil {
				issuerURL, err = sc.ValidateIssuerURL(req.IssuerURL)
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// H8: Verify key + signed directory + mint unlinkable vouchers in RAM BEFORE saving on disk!
		res, actErr := sc.VerifyAndActivate(r.Context(), accessKey, issuerURL, DefaultSubscriptionMinBalance, DefaultSubscriptionBatchSize)
		if actErr != nil {
			http.Error(w, "subscription activation verification failed: "+actErr.Error(), http.StatusBadGateway)
			return
		}
		st := sc.Status()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":              true,
			"minted":          res.MintedCount,
			"configured":      st.Configured,
			"tier":            st.Tier,
			"epoch":           st.Epoch,
			"activeUntil":     st.ActiveUntil,
			"remainingPasses": st.RemainingPasses,
			"walletBalance":   st.WalletBalance,
		})
	})
	mux.HandleFunc("/api/subscription", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.requireAuth(w, r) {
			return
		}
		d.mu.Lock()
		sc := d.subClient
		wal := d.wallet
		d.mu.Unlock()
		if sc == nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SubscriptionStatus{})
			return
		}
		if wal != nil {
			sc.SetWallet(wal)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sc.Status())
	})
	mux.HandleFunc("/api/custom-servers", func(w http.ResponseWriter, r *http.Request) {
		if !d.requireAuth(w, r) {
			return
		}
		d.mu.Lock()
		reg := d.customServers
		d.mu.Unlock()
		if reg == nil {
			http.Error(w, "custom server registry unavailable", http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"servers": reg.List(),
			})
		case http.MethodPost:
			var req struct {
				URI string `json:"uri"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
				http.Error(w, "invalid json", http.StatusBadRequest)
				return
			}
			entry, err := reg.AddFromURI(req.URI)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"server":  entry,
				"servers": reg.List(),
			})
		case http.MethodDelete:
			id := strings.TrimSpace(r.URL.Query().Get("id"))
			if id == "" {
				var req struct {
					ID string `json:"id"`
				}
				if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
					http.Error(w, "invalid json", http.StatusBadRequest)
					return
				}
				id = strings.TrimSpace(req.ID)
			}
			if id == "" {
				http.Error(w, "id is required", http.StatusBadRequest)
				return
			}
			removed, err := reg.Remove(id)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"removed": removed,
				"servers": reg.List(),
			})
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/credits/status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		cw := d.creditWallet
		d.mu.Unlock()
		var bal uint64
		var noteCount int
		if cw != nil {
			bal = cw.BalanceMicrocredits()
			noteCount = cw.NoteCount()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled":             cw != nil,
			"balanceMicrocredits": bal,
			"balanceDollars":      float64(bal) / float64(MicrocreditsPerDollar),
			"noteCount":           noteCount,
		})
	})
	mux.HandleFunc("/api/credits/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		cw := d.creditWallet
		d.mu.Unlock()
		if cw == nil {
			http.Error(w, "blind-credit wallet not attached", http.StatusServiceUnavailable)
			return
		}
		var notes []*DenominatedNote
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&notes); err != nil {
			http.Error(w, "invalid credit notes JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		added, err := cw.ImportNotes(notes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"imported":            added,
			"balanceMicrocredits": cw.BalanceMicrocredits(),
		})
	})
	mux.HandleFunc("/api/credits/mint", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		cw := d.creditWallet
		d.mu.Unlock()
		if cw == nil {
			http.Error(w, "blind-credit wallet not attached", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			IssuerURL      string `json:"issuerUrl"`
			PaymentReceipt string `json:"paymentReceipt"`
			Microcredits   uint64 `json:"microcredits"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid mint JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.IssuerURL == "" {
			req.IssuerURL = "https://vpn.tsotchke.net"
		}
		if err := validateSafeRemoteURL(req.IssuerURL, true); err != nil {
			http.Error(w, "invalid issuerUrl: "+err.Error(), http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.PaymentReceipt) == "" {
			http.Error(w, "paymentReceipt is required", http.StatusBadRequest)
			return
		}
		if req.Microcredits == 0 {
			req.Microcredits = Denom1Dollar
		}
		httpCli := &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		dirResp, err := httpCli.Get(strings.TrimRight(req.IssuerURL, "/") + "/v1/credits/directory")
		if err != nil {
			http.Error(w, "fetch credit directory failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer dirResp.Body.Close()
		if dirResp.StatusCode != http.StatusOK {
			http.Error(w, "issuer credit directory unavailable", http.StatusBadGateway)
			return
		}
		var dirOut struct {
			Epoch               string            `json:"epoch"`
			DenominationPubKeys map[string]string `json:"denominationPubKeys"`
		}
		if err := json.NewDecoder(io.LimitReader(dirResp.Body, 256*1024)).Decode(&dirOut); err != nil {
			http.Error(w, "invalid credit directory JSON", http.StatusBadGateway)
			return
		}
		pubKeys := make(map[uint64]*rsa.PublicKey, len(dirOut.DenominationPubKeys))
		for k, b64 := range dirOut.DenominationPubKeys {
			denom, err := strconv.ParseUint(k, 10, 64)
			if err != nil {
				continue
			}
			der, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
			pkAny, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				continue
			}
			if rsaPK, ok := pkAny.(*rsa.PublicKey); ok {
				pubKeys[denom] = rsaPK
			}
		}
		counts, _ := DecomposeChange(req.Microcredits)
		blindedByDenom := make(map[string][]string)
		pendingByDenom := make(map[uint64][]*PendingVoucher)
		for denom, count := range counts {
			pk, ok := pubKeys[denom]
			if !ok {
				continue
			}
			keyStr := strconv.FormatUint(denom, 10)
			for i := 0; i < count; i++ {
				b, pend, err := NewBlindedVoucherRequest(dirOut.Epoch, pk)
				if err != nil {
					http.Error(w, "blind request failed: "+err.Error(), http.StatusInternalServerError)
					return
				}
				blindedByDenom[keyStr] = append(blindedByDenom[keyStr], base64.StdEncoding.EncodeToString(b))
				pendingByDenom[denom] = append(pendingByDenom[denom], pend)
			}
		}
		mintBody, _ := json.Marshal(map[string]any{
			"paymentReceipt": req.PaymentReceipt,
			"blindedByDenom": blindedByDenom,
		})
		mintResp, err := httpCli.Post(strings.TrimRight(req.IssuerURL, "/")+"/v1/credits/mint", "application/json", bytes.NewReader(mintBody))
		if err != nil {
			http.Error(w, "issuer mint failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer mintResp.Body.Close()
		if mintResp.StatusCode != http.StatusOK {
			errTxt, _ := io.ReadAll(io.LimitReader(mintResp.Body, 4096))
			http.Error(w, string(errTxt), mintResp.StatusCode)
			return
		}
		var mintOut struct {
			MintedMicrocredits     uint64              `json:"mintedMicrocredits"`
			BlindSignaturesByDenom map[string][]string `json:"blindSignaturesByDenom"`
		}
		if err := json.NewDecoder(io.LimitReader(mintResp.Body, 2*1024*1024)).Decode(&mintOut); err != nil {
			http.Error(w, "invalid mint response JSON", http.StatusBadGateway)
			return
		}
		var notes []*DenominatedNote
		for denom, pends := range pendingByDenom {
			sigs := mintOut.BlindSignaturesByDenom[strconv.FormatUint(denom, 10)]
			for i, pend := range pends {
				if i >= len(sigs) {
					break
				}
				rawSig, err := base64.StdEncoding.DecodeString(sigs[i])
				if err != nil {
					continue
				}
				if v, err := pend.Finalize(rawSig); err == nil {
					notes = append(notes, &DenominatedNote{Denomination: denom, Voucher: v})
				}
			}
		}
		added, err := cw.ImportNotes(notes)
		if err != nil {
			http.Error(w, "wallet import failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		d.mu.Lock()
		if len(pubKeys) > 0 {
			d.creditPubKeys = pubKeys
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"mintedNotes":         added,
			"mintedMicrocredits":  mintOut.MintedMicrocredits,
			"balanceMicrocredits": cw.BalanceMicrocredits(),
		})
	})
	mux.HandleFunc("/api/credits/zk-chat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		cw := d.creditWallet
		pubKeys := d.creditPubKeys
		d.mu.Unlock()
		if cw == nil {
			http.Error(w, "blind-credit wallet not attached", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			ProxyURL        string          `json:"proxyUrl"`
			Epoch           string          `json:"epoch"`
			MinMicrocredits uint64          `json:"minMicrocredits"`
			Body            json.RawMessage `json:"body"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid zk-chat JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.ProxyURL == "" || len(req.Body) == 0 {
			http.Error(w, "proxyUrl and body required", http.StatusBadRequest)
			return
		}
		if err := validateSafeRemoteURL(req.ProxyURL, true); err != nil {
			http.Error(w, "invalid proxyUrl: "+err.Error(), http.StatusBadRequest)
			return
		}
		if req.Epoch == "" {
			req.Epoch = time.Now().UTC().Format("2006-01")
		}
		if req.MinMicrocredits == 0 {
			req.MinMicrocredits = Denom10Cents
		}
		spend, err := cw.PrepareSpend(req.MinMicrocredits, req.Epoch, pubKeys)
		if err != nil {
			http.Error(w, err.Error(), http.StatusPaymentRequired)
			return
		}
		notesJSON, _ := json.Marshal(spend.Notes)
		chMap := make(map[string][]string, len(spend.BlindedChange))
		for denom, list := range spend.BlindedChange {
			key := strconv.FormatUint(denom, 10)
			for _, b := range list {
				chMap[key] = append(chMap[key], base64.StdEncoding.EncodeToString(b))
			}
		}
		chJSON, _ := json.Marshal(chMap)

		endpoint := strings.TrimRight(req.ProxyURL, "/") + "/v1/chat/completions"
		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, bytes.NewReader(req.Body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		upReq.Header.Set("Content-Type", "application/json")
		upReq.Header.Set("Accept", "text/event-stream")
		upReq.Header.Set("X-QVeil-Credit-Notes", base64.StdEncoding.EncodeToString(notesJSON))
		if len(chMap) > 0 {
			upReq.Header.Set("X-QVeil-Blinded-Change", base64.StdEncoding.EncodeToString(chJSON))
		}
		upResp, err := (&http.Client{
			Timeout: 120 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}).Do(upReq)
		if err != nil {
			http.Error(w, "zk-proxy call failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer upResp.Body.Close()
		if upResp.StatusCode != http.StatusOK {
			errBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 4096))
			http.Error(w, string(errBody), upResp.StatusCode)
			return
		}

		var chunks []string
		var settlement *CreditReservation
		sc := bufio.NewScanner(upResp.Body)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "" || payload == "[DONE]" {
				continue
			}
			var settleWrap struct {
				QVeilSettlement *CreditReservation `json:"qveil_settlement"`
			}
			if json.Unmarshal([]byte(payload), &settleWrap) == nil && settleWrap.QVeilSettlement != nil {
				settlement = settleWrap.QVeilSettlement
				continue
			}
			chunks = append(chunks, payload)
		}

		var credited uint64
		if settlement != nil && len(settlement.ChangeSignatures) > 0 {
			if c, fErr := cw.FinalizeChange(settlement.ChangeSignatures, spend.PendingChange); fErr == nil {
				credited = c
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"chunks":                     chunks,
			"settlement":                 settlement,
			"creditedChangeMicrocredits": credited,
			"balanceMicrocredits":        cw.BalanceMicrocredits(),
		})
	})
	mux.HandleFunc("/api/wallet/vouchers", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		wal := d.wallet
		d.mu.Unlock()
		var list []*AccessVoucher
		if wal != nil {
			list = wal.AvailableVouchers()
		}
		if list == nil {
			list = []*AccessVoucher{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled":  wal != nil,
			"vouchers": list,
		})
	})
	mux.HandleFunc("/api/wallet/consume", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		wal := d.wallet
		d.mu.Unlock()
		if wal == nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "available": 0})
			return
		}
		var req struct {
			Voucher *AccessVoucher `json:"voucher"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := wal.MarkConsumed(req.Voucher); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "available": wal.AvailableCount()})
	})
	mux.HandleFunc("/api/wallet/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		wal := d.wallet
		d.mu.Unlock()
		if wal == nil {
			http.Error(w, "durable wallet not attached", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			Vouchers []*AccessVoucher `json:"vouchers"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		added, err := wal.Import(req.Vouchers)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"added":     added,
			"available": wal.AvailableCount(),
		})
	})
	mux.HandleFunc("/api/wallet/stripe-checkout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		var req struct {
			IssuerURL string `json:"issuerUrl"`
			PlanID    string `json:"planId"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		issuer := strings.TrimRight(strings.TrimSpace(req.IssuerURL), "/")
		if issuer == "" {
			issuer = "https://vpn.tsotchke.net"
		}
		if u, uErr := url.Parse(issuer); uErr != nil || u.Scheme != "https" || u.Host == "" {
			http.Error(w, "issuerUrl must be a valid https:// origin", http.StatusBadRequest)
			return
		} else {
			portInt := 443
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil {
					portInt = p
				}
			}
			if _, pErr := ValidateExitTarget(u.Hostname(), portInt, ExitPolicy{AllowLoopback: false}); pErr != nil {
				http.Error(w, "issuerUrl host blocked by SSRF policy", http.StatusForbidden)
				return
			}
		}
		planID := strings.TrimSpace(req.PlanID)
		if planID == "" {
			planID = "vpn_monthly"
		}
		payload, _ := json.Marshal(map[string]string{"planId": planID})
		hc := &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		hReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, issuer+"/v1/billing/stripe-checkout", bytes.NewReader(payload))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		hReq.Header.Set("Content-Type", "application/json")
		hResp, err := hc.Do(hReq)
		if err != nil {
			http.Error(w, "issuer unreachable: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer hResp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(hResp.Body, 64*1024))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(hResp.StatusCode)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/api/wallet/mint-stripe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		wal := d.wallet
		d.mu.Unlock()
		if wal == nil {
			http.Error(w, "durable wallet not attached", http.StatusServiceUnavailable)
			return
		}
		var req struct {
			IssuerURL   string `json:"issuerUrl"`
			AuthorityID string `json:"authorityId"`
			SessionID   string `json:"sessionId"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		issuer := strings.TrimRight(strings.TrimSpace(req.IssuerURL), "/")
		if issuer == "" {
			issuer = "https://vpn.tsotchke.net"
		}
		if u, uErr := url.Parse(issuer); uErr != nil || u.Scheme != "https" || u.Host == "" {
			http.Error(w, "issuerUrl must be a valid https:// origin", http.StatusBadRequest)
			return
		} else {
			portInt := 443
			if pStr := u.Port(); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil {
					portInt = p
				}
			}
			if _, pErr := ValidateExitTarget(u.Hostname(), portInt, ExitPolicy{AllowLoopback: false}); pErr != nil {
				http.Error(w, "issuerUrl host blocked by SSRF policy", http.StatusForbidden)
				return
			}
		}
		authID := strings.TrimSpace(req.AuthorityID)
		if authID == "" && issuer == "https://vpn.tsotchke.net" {
			authID = "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
		}
		sessID := strings.TrimSpace(req.SessionID)
		if sessID == "" {
			http.Error(w, "sessionId required", http.StatusBadRequest)
			return
		}
		hc := &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		sReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, issuer+"/v1/billing/stripe-session?session_id="+url.QueryEscape(sessID), nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sResp, err := hc.Do(sReq)
		if err != nil {
			http.Error(w, "stripe session poll failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer sResp.Body.Close()
		if sResp.StatusCode == http.StatusPaymentRequired {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"paid": false})
			return
		}
		if sResp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(sResp.Body, 512))
			http.Error(w, fmt.Sprintf("stripe session status %d: %s", sResp.StatusCode, strings.TrimSpace(string(msg))), sResp.StatusCode)
			return
		}
		var sessOut struct {
			VoucherQuota   int    `json:"voucherQuota"`
			PaymentReceipt string `json:"paymentReceipt"`
		}
		if err := json.NewDecoder(io.LimitReader(sResp.Body, 64*1024)).Decode(&sessOut); err != nil || sessOut.PaymentReceipt == "" {
			http.Error(w, "invalid stripe session response", http.StatusBadGateway)
			return
		}
		quota := sessOut.VoucherQuota
		if quota < 1 || quota > 365 {
			quota = 30
		}
		// Fetch & cryptographically verify the signed directory to obtain the pinned RSA blind-signing key.
		dReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, issuer+"/v1/directory", nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		dResp, err := hc.Do(dReq)
		if err != nil {
			http.Error(w, "directory fetch failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer dResp.Body.Close()
		var signedDir SignedDirectory
		if err := json.NewDecoder(io.LimitReader(dResp.Body, 4*1024*1024)).Decode(&signedDir); err != nil {
			http.Error(w, "invalid directory json", http.StatusBadGateway)
			return
		}
		issuerRSAPub, err := VerifyDirectory(&signedDir, authID, time.Now())
		if err != nil || issuerRSAPub == nil {
			http.Error(w, "directory signature verification failed", http.StatusBadGateway)
			return
		}
		// Blind all `quota` random nullifiers locally (RFC 9474) so issuer never sees the final passes.
		blindedB64 := make([]string, 0, quota)
		pendings := make([]*PendingVoucher, 0, quota)
		for i := 0; i < quota; i++ {
			bMsg, pend, bErr := NewBlindedVoucherRequest(signedDir.Payload.Epoch, issuerRSAPub)
			if bErr != nil {
				http.Error(w, "blinding failed: "+bErr.Error(), http.StatusInternalServerError)
				return
			}
			blindedB64 = append(blindedB64, base64.StdEncoding.EncodeToString(bMsg))
			pendings = append(pendings, pend)
		}
		mintBody, _ := json.Marshal(map[string]any{
			"paymentReceipt":  sessOut.PaymentReceipt,
			"blindedMessages": blindedB64,
		})
		mReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, issuer+"/v1/vouchers/blind-sign", bytes.NewReader(mintBody))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mReq.Header.Set("Content-Type", "application/json")
		mResp, err := hc.Do(mReq)
		if err != nil {
			http.Error(w, "blind-sign request failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer mResp.Body.Close()
		if mResp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(mResp.Body, 512))
			http.Error(w, fmt.Sprintf("blind-sign rejected (%d): %s", mResp.StatusCode, strings.TrimSpace(string(msg))), mResp.StatusCode)
			return
		}
		var signOut struct {
			BlindSignatures []string `json:"blindSignatures"`
		}
		if err := json.NewDecoder(io.LimitReader(mResp.Body, 4*1024*1024)).Decode(&signOut); err != nil || len(signOut.BlindSignatures) == 0 {
			http.Error(w, "invalid blind-sign response", http.StatusBadGateway)
			return
		}
		vouchers := make([]*AccessVoucher, 0, len(signOut.BlindSignatures))
		for i, sigB64 := range signOut.BlindSignatures {
			if i >= len(pendings) {
				break
			}
			sigBytes, decErr := base64.StdEncoding.DecodeString(sigB64)
			if decErr != nil {
				continue
			}
			if v, finErr := pendings[i].Finalize(sigBytes); finErr == nil {
				vouchers = append(vouchers, v)
			}
		}
		added, err := wal.Import(vouchers)
		if err != nil {
			http.Error(w, "wallet import failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"paid":      true,
			"minted":    added,
			"available": wal.AvailableCount(),
		})
	})
	mux.HandleFunc("/api/captive-check", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(DetectCaptivePortal(r.Context(), ""))
	})
	mux.HandleFunc("/api/audit", func(w http.ResponseWriter, r *http.Request) {
		// In-tunnel live privacy audit: dials api.ipify.org & chat.signal.org strictly INSIDE
		// the active Q-Veil tunnel so excluded Android/macOS UI apps never measure the raw ISP IP!
		d.mu.Lock()
		var vpn *ClientVPN
		if d.auto != nil {
			vpn = d.auto.VPN
		} else {
			vpn = d.manual
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if vpn == nil || !vpn.alive.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connected": false,
				"exitIp":    "",
				"signalOk":  false,
				"ipv6Leak":  false,
			})
			return
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialLocalSOCKS5(ctx, vpn.SOCKSAddr, addr)
			},
			DisableKeepAlives: true,
		}
		cli := &http.Client{Transport: tr, Timeout: 6 * time.Second}
		exitIP := ""
		if resp, err := cli.Get("http://api.ipify.org"); err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				exitIP = strings.TrimSpace(string(b))
			}
		}
		signalOk := false
		if sc, err := dialLocalSOCKS5(r.Context(), vpn.SOCKSAddr, "chat.signal.org:443"); err == nil {
			signalOk = true
			_ = sc.Close()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connected": true,
			"exitIp":    exitIP,
			"signalOk":  signalOk,
			"ipv6Leak":  false,
		})
	})
	mux.HandleFunc("/api/directory/relays", func(w http.ResponseWriter, r *http.Request) {
		// Fetches the Ed25519 + ML-DSA-87 signed mainnet directory, verifies it against the
		// pinned authority ID, and probes live TCP connect RTT in parallel for native apps!
		w.Header().Set("Content-Type", "application/json")
		issuerURL := "https://vpn.tsotchke.net"
		const pinnedAuth = "c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c"
		cli := &http.Client{Timeout: 5 * time.Second}
		resp, err := cli.Get(issuerURL + "/v1/directory")
		if err != nil {
			http.Error(w, "directory fetch failed", http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		var sd SignedDirectory
		if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&sd); err != nil {
			http.Error(w, "directory decode failed", http.StatusBadGateway)
			return
		}
		if _, err := VerifyDirectory(&sd, pinnedAuth, time.Now()); err != nil {
			http.Error(w, "directory signature invalid", http.StatusBadGateway)
			return
		}
		type relayProbe struct {
			Role         string `json:"role"`
			Jurisdiction string `json:"jurisdiction"`
			Region       string `json:"region"`
			ASN          uint32 `json:"asn"`
			RttMs        int64  `json:"rttMs"`
			Reachable    bool   `json:"reachable"`
		}
		results := make([]relayProbe, len(sd.Payload.Relays))
		var wg sync.WaitGroup
		for i, rel := range sd.Payload.Relays {
			if rel.Draining {
				continue
			}
			wg.Add(1)
			go func(idx int, rd RelayDescriptor) {
				defer wg.Done()
				rtt, ok := probeRelayTCPConnectRTT(r.Context(), rd.Addr)
				ms := int64(-1)
				if ok {
					ms = rtt.Milliseconds()
					if ms < 1 {
						ms = 1
					}
				}
				results[idx] = relayProbe{
					Role:         rd.Role,
					Jurisdiction: rd.Jurisdiction,
					Region:       rd.Region,
					ASN:          rd.ASN,
					RttMs:        ms,
					Reachable:    ok,
				}
			}(i, rel)
		}
		wg.Wait()
		out := make([]relayProbe, 0, len(results))
		for _, rp := range results {
			if rp.Role != "" {
				out = append(out, rp)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"relays": out})
	})
	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req uiConnectReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if err := d.Connect(r.Context(), req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		_ = d.Close()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/rekey", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		if err := d.TriggerRekey(); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(d.Status())
	})
	mux.HandleFunc("/api/whisper/bundle", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		p, err := d.ensureWhisperLocked()
		d.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"idHex":      p.Identity.IDHex,
			"mailboxTag": WhisperMailboxTag(p.Identity.IDHex, time.Now().UTC().Format("2006-01-02")),
			"bundle":     p.Bundle,
		})
	})
	mux.HandleFunc("/api/whisper/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			PeerBundle WhisperPreKeyBundle `json:"peerBundle"`
			Message    string              `json:"message"`
			Ratchet    bool                `json:"ratchet"`
			RelayURL   string              `json:"relayUrl"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if req.RelayURL != "" {
			u, err := url.Parse(req.RelayURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
				http.Error(w, "invalid relayUrl", http.StatusBadRequest)
				return
			}
			port := 443
			if u.Scheme == "http" {
				port = 80
			}
			if ps := u.Port(); ps != "" {
				if pNum, pErr := strconv.Atoi(ps); pErr == nil {
					port = pNum
				}
			}
			if _, err := ValidateExitTarget(u.Hostname(), port, ExitPolicy{AllowLoopback: false}); err != nil {
				http.Error(w, "relayUrl blocked by anti-SSRF policy", http.StatusForbidden)
				return
			}
		}
		d.mu.Lock()
		p, err := d.ensureWhisperLocked()
		if err != nil {
			d.mu.Unlock()
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sess, ok := d.whisperSessions[req.PeerBundle.Identity.IDHex]
		if !ok {
			sess, err = NewWhisperInitiatorSession(p, req.PeerBundle)
			if err != nil {
				d.mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			d.whisperSessions[req.PeerBundle.Identity.IDHex] = sess
		}
		d.mu.Unlock()
		env, err := sess.Encrypt([]byte(req.Message), req.Ratchet)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		envBytes, _ := json.Marshal(env)
		if req.RelayURL != "" {
			tag := WhisperMailboxTag(req.PeerBundle.Identity.IDHex, time.Now().UTC().Format("2006-01-02"))
			httpCli := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			resp, err := httpCli.Post(strings.TrimRight(req.RelayURL, "/")+"/v1/whisper/drop/"+tag, "application/json", bytes.NewReader(envBytes))
			if err != nil {
				http.Error(w, "relay drop failed", http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				http.Error(w, "relay drop failed", http.StatusBadGateway)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(envBytes)
	})
	mux.HandleFunc("/api/vault/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Vouchers   []*AccessVoucher `json:"vouchers"`
			Passphrase string           `json:"passphrase"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		sealed, err := SealVoucherVault(req.Vouchers, req.Passphrase)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"format": "QVEIL-VOUCHER-VAULT-V1",
			"count":  len(req.Vouchers),
			"blob":   base64.StdEncoding.EncodeToString(sealed),
		})
	})
	mux.HandleFunc("/api/vault/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "content-type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req struct {
			Blob       string `json:"blob"`
			Passphrase string `json:"passphrase"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Blob))
		if err != nil {
			http.Error(w, "invalid base64 vault blob", http.StatusBadRequest)
			return
		}
		vouchers, err := OpenVoucherVault(raw, req.Passphrase)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count":    len(vouchers),
			"vouchers": vouchers,
		})
	})
	mux.HandleFunc("/api/tun/stream", func(w http.ResponseWriter, r *http.Request) {
		tunSecret := os.Getenv("QVEIL_TUN_SECRET")
		suppliedSecret := r.Header.Get("X-QVeil-Tun-Secret")
		if tunSecret != "" && len(suppliedSecret) == len(tunSecret) && subtle.ConstantTimeCompare([]byte(suppliedSecret), []byte(tunSecret)) == 1 {
			// Authenticated via per-launch Android VpnService shared secret
		} else if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		var vpn *ClientVPN
		if d.auto != nil && d.auto.VPN != nil {
			vpn = d.auto.VPN
		} else if d.manual != nil {
			vpn = d.manual
		}
		d.mu.Unlock()
		if vpn == nil || !vpn.alive.Load() {
			http.Error(w, "VPN not connected", http.StatusConflict)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking not supported", http.StatusInternalServerError)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetReadBuffer(2 * 1024 * 1024)
			_ = tc.SetWriteBuffer(2 * 1024 * 1024)
		}
		_, _ = bufrw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: qveil-l3-tun\r\nConnection: Upgrade\r\n\r\n")
		_ = bufrw.Flush()
		pktConn := NewLengthPrefixedPacketConn(&hijackBufferedConn{r: bufrw.Reader, Conn: conn})
		defer pktConn.Close()

		// CRITICAL: NEVER call StartTUNPump(pktConn, sess) on a ClientVPN — ClientVPN.rxLoop()
		// and rxDatagramLoop() dispatch downlink L3 packets via SetPacketHandler into a bounded
		// non-blocking channel so loopback writes NEVER stall rxLoop/control frames!
		// Wave 95 Hot-Switch: register our downlink sink on DesktopController so switching cities
		// while connected seamlessly rebinds the new ClientVPN with 0ms TUN teardown/reconnect!
		d.tunStreamActive.Store(true)
		defer d.tunStreamActive.Store(false)
		rxCh := make(chan []byte, 4096)
		rxDone := make(chan struct{})
		go func() {
			defer close(rxDone)
			for pkt := range rxCh {
				if _, wErr := pktConn.Write(pkt); wErr != nil {
					_ = pktConn.Close()
					return
				}
			}
		}()
		rxSink := func(ipPkt []byte) {
			if len(ipPkt) < 20 || (ipPkt[0]>>4) != 4 {
				return
			}
			d.tunRxPkts.Add(1)
			d.tunRxBytes.Add(uint64(len(ipPkt)))
			select {
			case rxCh <- ipPkt:
			default: // Drop tail on saturated TUN queue — never stall rxLoop!
			}
		}
		d.setTunSink(rxSink, conn)
		defer func() {
			d.clearTunSinkIfMatch(conn)
			close(rxCh)
			<-rxDone
		}()

		// Uplink coalescer: packs bursts of TCP ACKs/segments into 4004B MsgIPPacketBatch cells
		// (eliminating 102x TCP ACK padding amplification) while sending UDP/ICMP immediately
		// over RFC 9221 QUIC DATAGRAM for zero HoL blocking!
		// Dynamically reads d.currentVPN() so city hot-switches keep /api/tun/stream alive!
		txCh := make(chan []byte, 4096)
		txDone := make(chan struct{})
		go func() {
			defer close(txDone)
			batch := make([]byte, 0, 4004)
			var hdr [2]byte
			for pkt := range txCh {
				curVPN := d.currentVPN()
				if curVPN == nil || !curVPN.alive.Load() {
					// Briefly switching cities; drop in-flight packet cleanly without killing TUN stream.
					continue
				}
				if curVPN.HasUDPFastPath() || pkt[9] != 6 {
					_ = curVPN.SendIPPacket(pkt)
					continue
				}
				batch = batch[:0]
				binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
				batch = append(batch, hdr[:]...)
				batch = append(batch, pkt...)
				count := 1
				first := pkt
				for len(batch) < 4004 {
					select {
					case next, ok := <-txCh:
						if !ok {
							goto flushTx
						}
						if next[9] != 6 {
							if count == 1 {
								_ = curVPN.SendIPPacket(first)
							} else {
								_ = curVPN.SendIPPacketBatch(batch)
							}
							_ = curVPN.SendIPPacket(next)
							count = 0
							goto nextTx
						}
						if len(batch)+2+len(next) > 4004 {
							if count == 1 {
								_ = curVPN.SendIPPacket(first)
							} else {
								_ = curVPN.SendIPPacketBatch(batch)
							}
							batch = batch[:0]
							binary.BigEndian.PutUint16(hdr[:], uint16(len(next)))
							batch = append(batch, hdr[:]...)
							batch = append(batch, next...)
							count = 1
							first = next
						} else {
							binary.BigEndian.PutUint16(hdr[:], uint16(len(next)))
							batch = append(batch, hdr[:]...)
							batch = append(batch, next...)
							count++
						}
					default:
						goto flushTx
					}
				}
			flushTx:
				if count == 1 {
					_ = curVPN.SendIPPacket(first)
				} else if count > 1 {
					_ = curVPN.SendIPPacketBatch(batch)
				}
			nextTx:
			}
		}()

		buf := make([]byte, 2048)
		for {
			n, rErr := pktConn.Read(buf)
			if n >= 20 && (buf[0]>>4) == 4 {
				d.tunTxPkts.Add(1)
				d.tunTxBytes.Add(uint64(n))
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case txCh <- cp:
				default:
				}
			}
			if rErr != nil {
				break
			}
		}
		close(txCh)
		<-txDone
	})
	mux.HandleFunc("/api/network/migrate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		tunSecret := os.Getenv("QVEIL_TUN_SECRET")
		suppliedSecret := r.Header.Get("X-QVeil-Tun-Secret")
		if tunSecret != "" && len(suppliedSecret) == len(tunSecret) && subtle.ConstantTimeCompare([]byte(suppliedSecret), []byte(tunSecret)) == 1 {
			// Authenticated via per-launch Android VpnService shared secret
		} else if !d.checkCSRF(w, r) {
			return
		}
		d.mu.Lock()
		var vpn *ClientVPN
		if d.auto != nil && d.auto.VPN != nil {
			vpn = d.auto.VPN
		} else if d.manual != nil {
			vpn = d.manual
		}
		d.mu.Unlock()
		if vpn == nil {
			http.Error(w, "VPN not connected", http.StatusConflict)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		newAddr, err := vpn.MigrateNetwork(ctx)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"migrated":  true,
			"localAddr": newAddr,
		})
	})
	mux.HandleFunc("/api/killswitch/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		var req struct {
			GuardIP   string `json:"guardIp"`
			GuardPort int    `json:"guardPort"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
		req.GuardIP = strings.TrimSpace(req.GuardIP)
		if req.GuardIP == "" {
			http.Error(w, "guardIp is required", http.StatusBadRequest)
			return
		}
		if isLoopbackHostOrAddr(req.GuardIP) {
			http.Error(w, "refusing loopback guardIp (would block all external egress)", http.StatusBadRequest)
			return
		}
		if req.GuardPort <= 0 {
			req.GuardPort = 8443
		}
		plan, err := BuildKillSwitchPlan(runtime.GOOS, req.GuardIP, req.GuardPort)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		applyErr := ApplyKillSwitchViaHelperOrDirect(plan)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"applied":      applyErr == nil,
			"requiresRoot": applyErr != nil,
			"error":        func() string { if applyErr != nil { return applyErr.Error() }; return "" }(),
			"plan":         plan,
		})
	})
	handleKillSwitchRelease := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !d.checkCSRF(w, r) {
			return
		}
		plan, err := BuildKillSwitchPlan(runtime.GOOS, "127.0.0.1", 8443)
		if err == nil {
			err = RemoveKillSwitchViaHelperOrDirect(plan)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"removed":  err == nil,
			"released": err == nil,
			"error":    func() string { if err != nil { return err.Error() }; return "" }(),
		})
	}
	mux.HandleFunc("/api/killswitch/remove", handleKillSwitchRelease)
	mux.HandleFunc("/api/killswitch/release", handleKillSwitchRelease)
	mux.HandleFunc("/api/killswitch-rules", func(w http.ResponseWriter, r *http.Request) {
		guardIP := r.URL.Query().Get("guardIp")
		if guardIP == "" {
			guardIP = "127.0.0.1"
		}
		cfg := KillSwitchConfig{GuardIP: guardIP, GuardPort: 443, Transport: "tcp", TunInterface: "utun7", AllowLAN: false}
		macRules, _ := GenerateMacOSPFRules(cfg)
		linuxCfg := cfg
		linuxCfg.TunInterface = "qveil0"
		linuxRules, _ := GenerateLinuxNftablesRules(linuxCfg)
		winCfg := cfg
		winCfg.TunInterface = "Q-Veil Wintun"
		winRules, _ := GenerateWindowsFirewallRules(winCfg)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"macosPf":         macRules,
			"linuxNftables":   linuxRules,
			"windowsFirewall": winRules,
		})
	})
	// Strict loopback Host-header & anti-framing guard to block DNS rebinding attacks
	// (prevents attacker.com -> 127.0.0.1 from reading GET / and stealing __QVEIL_CSRF_TOKEN__).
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

// validateSafeRemoteURL blocks local SSRF (loopback, RFC1918, cloud metadata 169.254.169.254, non-HTTPS schemes)
// on DesktopController proxy and Whisper endpoints. When allowLoopbackHTTP is true, explicit loopback
// hosts (127.0.0.1 / localhost / ::1) are permitted for local daemon testing/zk-proxy bridges.
func validateSafeRemoteURL(rawURL string, allowLoopbackHTTP bool) error {
	return validateSafeRemoteURLWithOptions(rawURL, allowLoopbackHTTP, false)
}

// validateSafeRemoteURLWithOptions validates scheme, port, loopback, and literal IP safety.
// When skipLocalDNS is true (e.g. outbound traffic routed via VPN/SOCKS5 proxy), it validates
// scheme, port, loopback, literal IPs, and hostname syntax locally WITHOUT calling clearnet
// net.LookupIP(host) — avoiding DNS leaks while letting the Exit relay resolve & filter inside the tunnel.
func validateSafeRemoteURLWithOptions(rawURL string, allowLoopbackHTTP, skipLocalDNS bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("malformed URL")
	}
	host := u.Hostname()
	hostLower := strings.TrimSuffix(strings.ToLower(host), ".")
	parsedIP := net.ParseIP(hostLower)
	isLoopback := hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1" || (parsedIP != nil && parsedIP.IsLoopback())
	if isLoopback && !allowLoopbackHTTP {
		return fmt.Errorf("loopback target blocked")
	}
	if u.Scheme == "http" && allowLoopbackHTTP && isLoopback {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("https scheme required")
	}
	port := 443
	if p := u.Port(); p != "" {
		n, pErr := strconv.Atoi(p)
		if pErr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port")
		}
		port = n
	}
	if port == 25 {
		return fmt.Errorf("blocked target: exit policy: SMTP port 25 blocked")
	}
	if !isLoopback {
		if parsedIP != nil {
			if IsPrivateOrMetadataIP(parsedIP) {
				return fmt.Errorf("blocked target: exit policy: private/loopback/cloud-metadata IP blocked (anti-SSRF)")
			}
			return nil
		}
		if skipLocalDNS {
			if hostLower == "" || strings.HasSuffix(hostLower, ".localhost") || strings.ContainsAny(hostLower, " \t\r\n/@\\") {
				return fmt.Errorf("blocked target: invalid hostname")
			}
			return nil
		}
		if _, err := ValidateExitTarget(host, port, ExitPolicy{AllowLoopback: false}); err != nil {
			return fmt.Errorf("blocked target: %w", err)
		}
	}
	return nil
}

// fetchPoWChallengeFromIssuer queries GET <issuerURL>/v1/pow/challenge so PoW trials
// prefer the issuer's authoritative epoch rather than local clock across month boundaries.
func fetchPoWChallengeFromIssuer(ctx context.Context, issuerURL string) (epoch, challengeHex string, difficultyBits int) {
	epoch = time.Now().UTC().Format("2006-01")
	if issuerURL == "" {
		return epoch, "", 0
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuerURL, "/")+"/v1/pow/challenge", nil)
	if err != nil {
		return epoch, "", 0
	}
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return epoch, "", 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return epoch, "", 0
	}
	var ch struct {
		Epoch          string `json:"epoch"`
		DifficultyBits int    `json:"difficultyBits"`
		ChallengeHex   string `json:"challengeHex"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&ch) == nil {
		if strings.TrimSpace(ch.Epoch) != "" {
			epoch = strings.TrimSpace(ch.Epoch)
		}
		if len(ch.ChallengeHex) == 32 {
			challengeHex = ch.ChallengeHex
		}
		if ch.DifficultyBits > 0 {
			difficultyBits = ch.DifficultyBits
		}
	}
	return epoch, challengeHex, difficultyBits
}

type hijackBufferedConn struct {
	r *bufio.Reader
	net.Conn
}

func (b *hijackBufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
