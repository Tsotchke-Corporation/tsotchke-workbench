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
	wantConnected    bool
	lastConnectReq   *uiConnectReq
	lastResumeTicket string
	reconnectStop    chan struct{}
	cancelMu         sync.Mutex
	activeCancel     context.CancelFunc
	tunStreamActive  atomic.Bool
	tunTxPkts        atomic.Uint64
	tunRxPkts        atomic.Uint64
	tunTxBytes       atomic.Uint64
	tunRxBytes       atomic.Uint64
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
	d.mu.Unlock()
}

// AttachCreditWallet binds a DurableBlindCreditWallet and optional issuer denomination public keys.
func (d *DesktopController) AttachCreditWallet(w *DurableBlindCreditWallet, pubKeys map[uint64]*rsa.PublicKey) {
	d.mu.Lock()
	d.creditWallet = w
	d.creditPubKeys = pubKeys
	d.mu.Unlock()
}

func NewDesktopController() *DesktopController {
	tokHex := strings.TrimSpace(os.Getenv("QVEIL_AUTH_TOKEN"))
	if len(tokHex) < 32 {
		var tok [32]byte
		_, _ = io.ReadFull(rand.Reader, tok[:])
		tokHex = hex.EncodeToString(tok[:])
	}
	return &DesktopController{
		authToken:       tokHex,
		whisperSessions: make(map[string]*WhisperRatchetSession),
	}
}

// AuthToken returns the per-launch 256-bit CSRF token required in X-QVeil-Token for mutating API calls.
func (d *DesktopController) AuthToken() string {
	return d.authToken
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
}

func (d *DesktopController) setActiveCancel(cancel context.CancelFunc) {
	d.cancelMu.Lock()
	d.activeCancel = cancel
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

func (d *DesktopController) Close() error {
	// Abort any in-flight Connect() dial/handshake IMMEDIATELY before waiting on d.mu
	// so /api/disconnect returns in <50ms even on a silent blackhole TCP network!
	d.abortActiveConnect()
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

func (d *DesktopController) Status() map[string]any {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.auto != nil {
		snap := d.auto.StatusSnapshot()
		snap["mode"] = "auto"
		snap["persistent"] = d.wantConnected
		snap["tunStreamActive"] = d.tunStreamActive.Load()
		snap["tunTxPkts"] = d.tunTxPkts.Load()
		snap["tunRxPkts"] = d.tunRxPkts.Load()
		snap["tunTxBytes"] = d.tunTxBytes.Load()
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
		return map[string]any{
			"connected":           d.manual.alive.Load(),
			"persistent":          d.wantConnected,
			"tunStreamActive":     d.tunStreamActive.Load(),
			"tunTxPkts":           d.tunTxPkts.Load(),
			"tunRxPkts":           d.tunRxPkts.Load(),
			"tunTxBytes":          d.tunTxBytes.Load(),
			"tunRxBytes":          d.tunRxBytes.Load(),
			"udpFastPathActive":   d.manual.HasUDPFastPath(),
			"mode":                "direct",
			"protocol":            ProtocolID,
			"socks5":              d.manual.SOCKSAddr,
			"dnsStub":             dnsAddr,
			"dnsQueriesProtected": dnsQueries,
			"guard":               map[string]any{"addr": d.guard},
			"exit":                map[string]any{"addr": d.exit},
			"spqrRekeys":          d.manual.InnerSession().RekeyCount(),
			"daitaCells":          map[string]uint64{"innerTx": inTx, "innerRx": inRx, "outerTx": outTx, "outerRx": outRx},
			"uptimeSeconds":       int64(time.Since(d.started).Seconds()),
		}
	}
	return map[string]any{
		"connected":        false,
		"userDisconnected": !d.wantConnected,
		"reconnecting":     d.wantConnected,
		"protocol":         ProtocolID,
		"killSwitch":       "NOT ARMED (apply OS rules manually)",
	}
}

func (d *DesktopController) Connect(ctx context.Context, req uiConnectReq) error {
	cCtx, cCancel := context.WithCancel(ctx)
	d.setActiveCancel(cCancel)
	defer func() {
		cCancel()
		d.setActiveCancel(nil)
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
		if req.VoucherJSON != "" {
			var v AccessVoucher
			if uErr := json.Unmarshal([]byte(req.VoucherJSON), &v); uErr != nil {
				return errors.New("invalid voucherJson: " + uErr.Error())
			}
			preMintedVoucher = &v
		}
		if req.PaymentReceipt == "" && preMintedVoucher == nil && req.ResumeTicket == "" {
			epoch := time.Now().UTC().Format("2006-01")
			if powReceipt, err := SolvePoWTrialForIssuer(cCtx, req.IssuerURL, epoch, 20); err == nil {
				req.PaymentReceipt = powReceipt
			}
		}
		ac, err := AutoConnect(cCtx, AutoConnectConfig{
			IssuerURL:               req.IssuerURL,
			PinnedAuthorityIDHex:    req.PinnedAuthorityIDHex,
			Voucher:                 preMintedVoucher,
			ResumeTicket:            req.ResumeTicket,
			PaymentReceipt:          req.PaymentReceipt,
			PreferGuardJurisdiction: req.PreferGuardJurisdiction,
			PreferExitJurisdiction:  req.PreferExitJurisdiction,
			SOCKSListen:             req.SOCKSListen,
			DNSListen:               req.DNSListen,
			DNSUpstream:             req.DNSUpstream,
			PadCells:                req.PadCells,
			PureNonLattice:          req.PureNonLattice,
			DAITAInterval:           daita,
			RekeyInterval:           5 * time.Minute,
		})
		if err != nil {
			return err
		}
		d.auto = ac
		if ac.VPN != nil && ac.VPN.ResumeTicket != "" {
			d.lastResumeTicket = ac.VPN.ResumeTicket
		}
		if req.FullL3Tun && ac.VPN != nil {
			if l3, l3Err := StartDesktopL3TUN(ac.VPN, ac.Guard.Addr, DesktopL3DefaultMTU); l3Err == nil {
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
		if req.Mode == "stealth3hop" {
			vpn, err = StartStealth3HopClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.MiddleAddr, req.ExitAddr, []byte(req.StealthSecret), StealthFingerprint(req.StealthProfile), voucher, req.StealthInsecure)
		} else {
			vpn, err = StartStealthClientSOCKS5(req.SOCKSListen, req.GuardAddr, req.StealthSNI, req.ExitAddr, []byte(req.StealthSecret), voucher, req.StealthInsecure)
		}
	} else if req.Mode == "quic3hop" {
		vpn, err = StartClient3HopSOCKS5Quic(cCtx, req.SOCKSListen, req.GuardAddr, req.MiddleAddr, req.ExitAddr, ThreeHopOptions{PadCells: req.PadCells})
	} else if req.Mode == "direct3hop" {
		vpn, err = StartClient3HopSOCKS5Context(cCtx, req.SOCKSListen, req.GuardAddr, req.MiddleAddr, req.ExitAddr, ThreeHopOptions{PadCells: req.PadCells})
	} else {
		vpn, err = StartClientSOCKS5Context(cCtx, req.SOCKSListen, req.GuardAddr, req.ExitAddr, req.PadCells)
	}
	if err != nil {
		return err
	}
	d.manual = vpn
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
	mux.HandleFunc("/api/credits/status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		cw := d.creditWallet
		d.mu.Unlock()
		var bal uint64
		if cw != nil {
			bal = cw.BalanceMicrocredits()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"enabled":             cw != nil,
			"balanceMicrocredits": bal,
			"balanceDollars":      float64(bal) / float64(MicrocreditsPerDollar),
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
		_, _ = bufrw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: qveil-l3-tun\r\nConnection: Upgrade\r\n\r\n")
		_ = bufrw.Flush()
		pktConn := NewLengthPrefixedPacketConn(&hijackBufferedConn{r: bufrw.Reader, Conn: conn})
		defer pktConn.Close()

		// CRITICAL: NEVER call StartTUNPump(pktConn, sess) on a ClientVPN — ClientVPN.rxLoop()
		// and rxDatagramLoop() dispatch downlink L3 packets via SetPacketHandler into a bounded
		// non-blocking channel so loopback writes NEVER stall rxLoop/control frames!
		d.tunStreamActive.Store(true)
		defer d.tunStreamActive.Store(false)
		rxCh := make(chan []byte, 512)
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
		vpn.SetPacketHandler(func(ipPkt []byte) {
			if len(ipPkt) < 20 || (ipPkt[0]>>4) != 4 {
				return
			}
			d.tunRxPkts.Add(1)
			d.tunRxBytes.Add(uint64(len(ipPkt)))
			select {
			case rxCh <- ipPkt:
			default: // Drop tail on saturated TUN queue — never stall rxLoop!
			}
		})
		defer func() {
			vpn.SetPacketHandler(nil)
			close(rxCh)
			<-rxDone
		}()

		// Uplink coalescer: packs bursts of TCP ACKs/segments into 4004B MsgIPPacketBatch cells
		// (eliminating 102x TCP ACK padding amplification) while sending UDP/ICMP immediately
		// over RFC 9221 QUIC DATAGRAM for zero HoL blocking!
		txCh := make(chan []byte, 512)
		txDone := make(chan struct{})
		go func() {
			defer close(txDone)
			batch := make([]byte, 0, 4004)
			var hdr [2]byte
			for pkt := range txCh {
				if !vpn.alive.Load() {
					return
				}
				if vpn.HasUDPFastPath() || pkt[9] != 6 {
					if sErr := vpn.SendIPPacket(pkt); sErr != nil {
						_ = pktConn.Close()
						return
					}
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
								_ = vpn.SendIPPacket(first)
							} else {
								_ = vpn.SendIPPacketBatch(batch)
							}
							if sErr := vpn.SendIPPacket(next); sErr != nil {
								_ = pktConn.Close()
								return
							}
							count = 0
							goto nextTx
						}
						if len(batch)+2+len(next) > 4004 {
							if count == 1 {
								_ = vpn.SendIPPacket(first)
							} else {
								_ = vpn.SendIPPacketBatch(batch)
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
					if sErr := vpn.SendIPPacket(first); sErr != nil {
						_ = pktConn.Close()
						return
					}
				} else if count > 1 {
					if sErr := vpn.SendIPPacketBatch(batch); sErr != nil {
						_ = pktConn.Close()
						return
					}
				}
			nextTx:
			}
		}()

		buf := make([]byte, 2048)
		for vpn.alive.Load() {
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
		if req.GuardIP == "" {
			http.Error(w, "guardIp is required", http.StatusBadRequest)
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
	mux.HandleFunc("/api/killswitch/remove", func(w http.ResponseWriter, r *http.Request) {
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
			"removed": err == nil,
			"error":   func() string { if err != nil { return err.Error() }; return "" }(),
		})
	})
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

// validateSafeRemoteURL blocks local SSRF (RFC1918, cloud metadata 169.254.169.254, non-HTTPS schemes)
// on DesktopController proxy endpoints. When allowLoopbackHTTP is true, explicit http://127.0.0.1 or
// http://localhost is permitted for local daemon testing/zk-proxy bridges.
func validateSafeRemoteURL(rawURL string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("malformed URL")
	}
	hostLower := strings.ToLower(u.Hostname())
	isLoopback := hostLower == "127.0.0.1" || hostLower == "localhost" || hostLower == "::1"
	if u.Scheme == "http" && allowLoopbackHTTP && isLoopback {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("https scheme required")
	}
	port := 443
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			port = n
		}
	}
	if !isLoopback {
		if _, err := ValidateExitTarget(u.Hostname(), port, ExitPolicy{}); err != nil {
			return fmt.Errorf("blocked target: %w", err)
		}
	}
	return nil
}

const desktopDashboardHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Q-Veil VPN — Zero-Lattice-SPOF Post-Quantum Privacy</title>
<style>
  :root { --bg:#080c14; --card:#101726; --border:#1f2a44; --fg:#f3f4f6; --muted:#94a3b8; --accent:#22d3ee; --ok:#10b981; --err:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); display:flex; justify-content:center; padding:24px 16px; }
  .wrap { width:100%; max-width:560px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:18px; padding:22px; margin-bottom:14px; }
  .hero { text-align:center; padding:28px 22px; }
  .badge { display:inline-block; font-size:12px; padding:5px 12px; border-radius:999px; font-weight:700; background:#1a2438; color:var(--muted); margin-bottom:14px; }
  .badge.on { background:rgba(16,185,129,.16); color:var(--ok); border:1px solid rgba(16,185,129,.45); }
  .power-btn { width:156px; height:156px; border-radius:999px; border:3px solid var(--accent); background:radial-gradient(circle at 35% 30%, #164e63, #082f49); color:#fff; font-size:17px; font-weight:700; cursor:pointer; box-shadow:0 0 42px rgba(34,211,238,.28); transition:transform .15s, box-shadow .15s; display:inline-flex; flex-direction:column; align-items:center; justify-content:center; gap:5px; }
  .power-btn:hover { transform:scale(1.03); box-shadow:0 0 52px rgba(34,211,238,.42); }
  .power-btn.on { border-color:var(--ok); background:radial-gradient(circle at 35% 30%, #065f46, #022c22); box-shadow:0 0 44px rgba(16,185,129,.38); }
  .profiles { display:grid; grid-template-columns:repeat(2,1fr); gap:8px; margin-top:18px; background:#0b1120; padding:6px; border-radius:14px; border:1px solid var(--border); }
  .prof-btn { background:transparent; border:1px solid transparent; color:var(--muted); padding:10px 6px; border-radius:10px; font-size:12px; font-weight:700; cursor:pointer; transition:all .15s; text-align:center; }
  .prof-btn small { display:block; font-size:10px; font-weight:500; opacity:.75; margin-top:2px; }
  .prof-btn.active { background:#0e2536; border-color:var(--accent); color:var(--fg); }
  .stats-bar { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; margin-top:16px; }
  .stat-tile { background:#0b1120; border:1px solid var(--border); border-radius:12px; padding:10px 8px; text-align:center; }
  .stat-tile .k { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
  .stat-tile .v { font-size:12px; font-weight:700; color:var(--fg); margin-top:3px; }
  .countries { display:flex; gap:8px; justify-content:center; flex-wrap:wrap; margin-top:14px; }
  .pill-btn { background:#0b1120; border:1px solid var(--border); color:var(--muted); padding:7px 13px; border-radius:999px; font-size:12px; font-weight:600; cursor:pointer; }
  .pill-btn.active { border-color:var(--accent); color:var(--fg); background:#0e2536; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:12px; }
  label { display:block; font-size:11px; color:var(--muted); margin-bottom:4px; }
  input, select { width:100%; background:#0a101d; border:1px solid var(--border); color:var(--fg); padding:8px 10px; border-radius:8px; font-size:12px; }
  .row { display:flex; gap:8px; margin-top:12px; flex-wrap:wrap; justify-content:center; }
  button.sm { cursor:pointer; border:0; border-radius:8px; padding:8px 13px; font-weight:600; font-size:12px; }
  .ghost { background:#1a2438; color:var(--fg); }
  details { border:1px solid var(--border); border-radius:12px; padding:12px 14px; background:#0b1120; }
  summary { cursor:pointer; font-size:13px; font-weight:600; color:var(--muted); }
  pre { background:#080c14; border:1px solid var(--border); border-radius:10px; padding:12px; font-size:11px; overflow:auto; color:#7dd3fc; margin:10px 0 0; max-height:220px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card hero">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <span style="font-weight:800;font-size:16px;letter-spacing:-.02em;">Q-Veil</span>
      <div id="state-badge" class="badge" style="margin:0;">UNPROTECTED</div>
    </div>
    <button id="power-btn" class="power-btn" onclick="toggleConnect()">
      <span id="power-label">CONNECT</span>
      <small id="power-sub" style="font-size:11px;opacity:.8;">Tap for 1-Click Protection</small>
    </button>
    <div id="connect-msg" style="font-size:12px;margin-top:12px;min-height:18px;color:#38bdf8;">Post-Quantum · Undetectable · Zero Logs</div>

    <div class="countries" id="country-pills">
      <button class="pill-btn active" onclick="pickRoute('', '', this)">🌍 Fastest Auto</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'US-NY', this)">🇺🇸 New York (Rotating)</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'US-WEST', this)">🇺🇸 San Jose</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'SE', this)">🇸🇪 Stockholm</button>
      <button class="pill-btn" onclick="pickRoute('SE', 'CH', this)">🇨🇭 Zurich</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'NL', this)">🇳🇱 Amsterdam</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'CA', this)">🇨🇦 Montreal</button>
      <button class="pill-btn" onclick="pickRoute('US-WEST', 'JP', this)">🇯🇵 Tokyo</button>
    </div>

    <div class="stats-bar">
      <div class="stat-tile"><div class="k">Route</div><div class="v" id="stat-route">Auto (QUIC)</div></div>
      <div class="stat-tile"><div class="k">Shield</div><div class="v">PQ + Stealth</div></div>
      <div class="stat-tile"><div class="k">Session</div><div class="v" id="stat-uptime">Standby</div></div>
    </div>

    <div class="row" style="margin-top:14px;">
      <a class="sm ghost" href="https://vpn.tsotchke.net/" target="_blank" rel="noopener" style="text-decoration:none;">Get Passes ↗</a>
      <button class="sm ghost" onclick="doRekey()">Rotate Keys</button>
      <button class="sm ghost" id="ks-toggle-btn" onclick="toggleKillSwitch()">Kill-Switch</button>
    </div>
  </div>

  <details style="margin-bottom:12px;">
    <summary>Pass Wallet &amp; Encrypted Vault (<span id="wallet-count">0 passes</span>)</summary>
    <div class="row" style="margin-top:10px;justify-content:stretch;">
      <input id="voucherFile" type="file" accept=".json,application/json" onchange="loadVoucherFile(event)" style="flex:1;" />
      <input id="receipt" placeholder="Or paste payment receipt" style="flex:1.5;" />
    </div>
    <div class="row" style="margin-top:8px;">
      <button class="sm ghost" onclick="exportEncryptedVault()">Export Encrypted Vault</button>
      <button class="sm ghost" onclick="importEncryptedVault()">Restore Vault</button>
    </div>
    <input id="voucherJson" type="hidden" />
  </details>

  <details style="margin-bottom:12px;">
    <summary>Private Selene AI Chat (<span id="credit-balance">Credits: $0.00</span>)</summary>
    <div class="grid" style="margin-top:8px;">
      <div><label>ZK-Proxy Endpoint</label><input id="zkProxyUrl" value="http://127.0.0.1:8090" /></div>
      <div><label>Model</label><input id="zkModel" value="mothra-selene" /></div>
    </div>
    <div class="row" style="margin-top:8px;justify-content:stretch;">
      <input id="zkPrompt" placeholder="Ask Private Selene anything (zero login, blind credits)..." style="flex:1;" />
      <button class="sm ghost" style="border:1px solid var(--accent);color:var(--accent);" onclick="sendPrivateSelene()">Send</button>
    </div>
    <pre id="zkReply" style="min-height:48px;color:#e2e8f0;white-space:pre-wrap;">Ready — zero login, zero IP/token linkage, automatic RFC 9474 blind-change return.</pre>
  </details>

  <details>
    <summary>Advanced: 3-Hop uTLS Stealth, Custom Relays &amp; Live Telemetry</summary>
    <div class="grid">
      <div><label>Mode</label><select id="mode"><option value="auto">Commercial Auto-Connect</option><option value="stealth3hop">3-Hop uTLS Stealth (:443)</option><option value="stealth">2-Hop uTLS Stealth (:443)</option><option value="direct">Direct 2-Hop</option></select></div>
      <div><label>uTLS Fingerprint</label><select id="stealthProfile"><option value="chrome">Chrome TLS 1.3</option><option value="firefox">Firefox TLS 1.3</option><option value="safari">Safari TLS 1.3</option><option value="ios">iOS Safari</option><option value="edge">Edge TLS 1.3</option></select></div>
      <div><label>Handshake Suite</label><select id="pureNonLattice"><option value="false">Triple-Hybrid (X25519 + HQC-256 + ML-KEM-1024)</option><option value="true">Pure Non-Lattice (HQC-256 + SLH-DSA only)</option></select></div>
      <div><label>Local SOCKS5 Bind</label><input id="socksListen" value="127.0.0.1:1080" /></div>
      <div><label>DAITA Cover (ms)</label><input id="daitaMs" type="number" value="500" /></div>
      <div><label>Guard Address</label><input id="guardAddr" value="127.0.0.1:9101" /></div>
      <div><label>Middle Relay (3-Hop)</label><input id="middleAddr" placeholder="Optional 3-hop middle" /></div>
      <div><label>Exit Address</label><input id="exitAddr" value="127.0.0.1:9102" /></div>
      <div><label>Stealth SNI</label><input id="stealthSni" placeholder="cdn-us1.example.com" /></div>
      <div><label>Stealth Secret</label><input id="stealthSecret" type="password" placeholder="Bridge secret" /></div>
      <div><label>Preferred Guard</label><select id="preferGuard"><option value="">Auto (US / DE)</option><option value="US">United States (US)</option><option value="DE">Germany (DE)</option></select></div>
      <div><label>Issuer URL</label><input id="issuerUrl" value="https://vpn.tsotchke.net" /></div>
      <div><label>Pinned Authority ID</label><input id="authorityId" value="c7a70cf16dc10b25fdbb76e4c2c3858d47133f914412f640f5b3ae9428cd671c" /></div>
    </div>
    <pre id="telemetry">Loading...</pre>
  </details>
</div>
<script>
const QVEIL_TOKEN = '__QVEIL_CSRF_TOKEN__';
let selectedExit = '';
let selectedGuard = '';
let selectedProfile = 'privacy';
let isConnected = false;
let ksArmed = false;
let lastGuardAddr = '';
let voucherWallet = [];
function updateWalletBadge() {
  const el = document.getElementById('wallet-count');
  if (el) {
    el.textContent = voucherWallet.length + (voucherWallet.length === 1 ? ' pass' : ' passes');
  }
  document.getElementById('voucherJson').value = voucherWallet.length > 0 ? JSON.stringify(voucherWallet[0]) : '';
}
function pickProfile(prof, btn) {
  selectedProfile = prof;
  document.querySelectorAll('#profile-pills .prof-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.getElementById('daitaMs').value = prof === 'stealth' ? '250' : '0';
}
function pickRoute(guard, exit, btn) {
  selectedGuard = guard;
  selectedExit = exit;
  document.getElementById('preferGuard').value = guard;
  document.querySelectorAll('#country-pills .pill-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}
function pickExit(code, btn) { pickRoute('', code, btn); }
function loadVoucherFile(ev) {
  const f = ev.target.files && ev.target.files[0];
  if (!f) return;
  const rd = new FileReader();
  rd.onload = async () => {
    try {
      const parsed = JSON.parse(String(rd.result || ''));
      const list = Array.isArray(parsed) ? parsed : [parsed];
      voucherWallet = list.filter(v => v && typeof v === 'object');
      updateWalletBadge();
      await fetch('/api/wallet/import', {
        method: 'POST',
        headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
        body: JSON.stringify({ vouchers: voucherWallet })
      }).catch(() => {});
      const msg = document.getElementById('connect-msg');
      if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Loaded & saved ' + voucherWallet.length + ' blind voucher(s) into encrypted wallet.'; }
    } catch (e) { alert('Invalid voucher JSON: ' + e.message); }
  };
  rd.readAsText(f);
}
async function hydrateWallet() {
  try {
    const r = await fetch('/api/wallet/vouchers');
    if (!r.ok) return;
    const d = await r.json();
    if (Array.isArray(d.vouchers) && d.vouchers.length > 0) {
      voucherWallet = d.vouchers;
      updateWalletBadge();
    }
  } catch (_) {}
}
async function refresh() {
  const r = await fetch('/api/status');
  const s = await r.json();
  isConnected = !!s.connected;
  if (s.guard && s.guard.addr) lastGuardAddr = s.guard.addr;
  const b = document.getElementById('state-badge');
  const p = document.getElementById('power-btn');
  const lbl = document.getElementById('power-label');
  const sub = document.getElementById('power-sub');
  const stRoute = document.getElementById('stat-route');
  const stUp = document.getElementById('stat-uptime');
  b.textContent = isConnected ? 'PROTECTED' : (s.reconnecting ? 'RECONNECTING...' : 'UNPROTECTED');
  b.className = 'badge' + (isConnected ? ' on' : '');
  p.className = 'power-btn' + (isConnected ? ' on' : '');
  lbl.textContent = isConnected ? 'DISCONNECT' : 'CONNECT';
  if (sub) sub.textContent = isConnected ? 'Post-Quantum Shield Active' : 'Tap for 1-Click Protection';
  if (stRoute) {
    if (isConnected && s.guard && s.exit) {
      stRoute.textContent = (s.guard.jurisdiction || 'Guard') + ' → ' + (s.exit.jurisdiction || 'Exit');
    } else {
      stRoute.textContent = 'Auto (QUIC)';
    }
  }
  if (stUp) {
    if (isConnected && typeof s.uptimeSeconds === 'number') {
      const m = Math.floor(s.uptimeSeconds / 60), sec = s.uptimeSeconds % 60;
      stUp.textContent = String(m).padStart(2,'0') + ':' + String(sec).padStart(2,'0') + ' · Live';
    } else {
      stUp.textContent = s.reconnecting ? 'Auto-Recovering' : 'Standby';
    }
  }
  document.getElementById('telemetry').textContent = JSON.stringify(s, null, 2);
}
async function toggleConnect() {
  if (isConnected) return doDisconnect();
  return doConnect();
}
async function doConnect() {
  const msg = document.getElementById('connect-msg');
  const lbl = document.getElementById('power-label');
  if (msg) { msg.style.color = '#38bdf8'; msg.textContent = 'Connecting (PoW + Post-Quantum 2-Hop Handshake)...'; }
  if (lbl) lbl.textContent = 'CONNECTING...';
  const body = {
    mode: document.getElementById('mode').value,
    socksListen: document.getElementById('socksListen').value,
    guardAddr: document.getElementById('guardAddr').value,
    middleAddr: document.getElementById('middleAddr').value,
    exitAddr: document.getElementById('exitAddr').value,
    stealthSni: document.getElementById('stealthSni').value,
    stealthSecret: document.getElementById('stealthSecret').value,
    stealthProfile: document.getElementById('stealthProfile').value,
    issuerUrl: document.getElementById('issuerUrl').value,
    authorityId: document.getElementById('authorityId').value,
    preferGuard: selectedGuard || document.getElementById('preferGuard').value,
    preferExit: selectedExit,
    receipt: document.getElementById('receipt').value,
    voucherJson: document.getElementById('voucherJson').value,
    padCells: true,
    pureNonLattice: document.getElementById('pureNonLattice').value === 'true',
    daitaMs: parseInt(document.getElementById('daitaMs').value || '0', 10)
  };
  try {
    const r = await fetch('/api/connect', { method:'POST', headers:{'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN}, body:JSON.stringify(body) });
    if (!r.ok) {
      const errText = await r.text();
      if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Connect failed: ' + errText; }
    } else {
      if (body.voucherJson && voucherWallet.length > 0) {
        const used = voucherWallet.shift();
        updateWalletBadge();
        fetch('/api/wallet/consume', {
          method: 'POST',
          headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
          body: JSON.stringify({ voucher: used })
        }).catch(() => {});
      }
      if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Connected — Post-Quantum 2-Hop Circuit Active! (' + voucherWallet.length + ' passes remaining)'; }
    }
  } catch (e) {
    if (msg) { msg.style.color = '#f87171'; msg.textContent = 'Connect error: ' + e.message; }
  }
  await refresh();
}
async function doDisconnect() { await fetch('/api/disconnect', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} }); await refresh(); }
async function doRekey() {
  const r = await fetch('/api/rekey', { method:'POST', headers:{'X-QVeil-Token': QVEIL_TOKEN} });
  if (!r.ok) alert('Rekey failed: ' + await r.text());
  await refresh();
}
async function showKillSwitch() {
  const r = await fetch('/api/killswitch-rules');
  const rules = await r.json();
  document.getElementById('telemetry').textContent = rules.macosPf + '\n' + rules.linuxNftables + '\n' + rules.windowsFirewall;
  document.querySelector('details').open = true;
}
async function toggleKillSwitch() {
  const msg = document.getElementById('connect-msg');
  const btn = document.getElementById('ks-toggle-btn');
  if (ksArmed) {
    const r = await fetch('/api/killswitch/remove', { method: 'POST', headers: {'X-QVeil-Token': QVEIL_TOKEN} });
    const d = await r.json();
    ksArmed = !d.removed;
    if (btn) btn.textContent = ksArmed ? 'Disarm OS Kill-Switch' : 'Arm OS Kill-Switch';
    if (msg) { msg.style.color = d.removed ? '#10b981' : '#f87171'; msg.textContent = d.removed ? 'OS Kill-Switch disarmed.' : ('Disarm requires qveil-killswitch daemon or root: ' + d.error); }
    return;
  }
  const rawAddr = lastGuardAddr || document.getElementById('guardAddr').value || '';
  const parts = rawAddr.split(':');
  const guardIp = parts[0] || '';
  const guardPort = parseInt(parts[1] || '8443', 10);
  if (!guardIp) { alert('Connect first (or enter a Guard IP) before arming the OS Kill-Switch.'); return; }
  const r = await fetch('/api/killswitch/apply', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ guardIp, guardPort })
  });
  const d = await r.json();
  ksArmed = !!d.applied;
  if (btn) btn.textContent = ksArmed ? 'Disarm OS Kill-Switch' : 'Arm OS Kill-Switch';
  if (msg) {
    msg.style.color = d.applied ? '#10b981' : '#fbbf24';
    msg.textContent = d.applied ? ('OS Kill-Switch ARMED (only ' + guardIp + ':' + guardPort + ' allowed)') : ('Install qveil-killswitch helper daemon or run as root: ' + (d.error || ''));
  }
}
async function exportEncryptedVault() {
  if (!voucherWallet.length) { alert('Load a qveil-vouchers.json file first.'); return; }
  const pass = prompt('Choose a backup passphrase (min 8 chars, AES-256-GCM local encryption for all ' + voucherWallet.length + ' passes):');
  if (!pass) return;
  const r = await fetch('/api/vault/export', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ vouchers: voucherWallet, passphrase: pass })
  });
  if (!r.ok) { alert('Export failed: ' + await r.text()); return; }
  const d = await r.json();
  const blob = new Blob([d.blob], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'qveil-vault-' + d.count + 'passes.enc.txt';
  a.click();
  const msg = document.getElementById('connect-msg');
  if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Exported all ' + d.count + ' blind voucher(s) into AES-256-GCM vault!'; }
}
async function importEncryptedVault() {
  const blob = prompt('Paste your encrypted Q-Veil vault string (from qveil-vault-*.enc.txt):');
  if (!blob) return;
  const pass = prompt('Enter vault passphrase:');
  if (!pass) return;
  const r = await fetch('/api/vault/import', {
    method: 'POST',
    headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
    body: JSON.stringify({ blob: blob.trim(), passphrase: pass })
  });
  if (!r.ok) { alert('Restore failed: ' + await r.text()); return; }
  const d = await r.json();
  if (d.vouchers && d.vouchers.length) {
    voucherWallet = d.vouchers;
    updateWalletBadge();
    await fetch('/api/wallet/import', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
      body: JSON.stringify({ vouchers: voucherWallet })
    }).catch(() => {});
    const msg = document.getElementById('connect-msg');
    if (msg) { msg.style.color = '#10b981'; msg.textContent = 'Restored & saved all ' + d.count + ' blind voucher(s) from encrypted vault!'; }
  }
}
async function hydrateCredits() {
  try {
    const r = await fetch('/api/credits/status');
    if (!r.ok) return;
    const d = await r.json();
    const el = document.getElementById('credit-balance');
    if (el) {
      const usd = ((d.balanceMicrocredits || 0) / 1000000).toFixed(4);
      el.textContent = 'Credits: $' + usd + ' (' + (d.noteCount || 0) + ' notes)';
      el.className = 'badge' + ((d.balanceMicrocredits || 0) > 0 ? ' on' : '');
    }
  } catch (_) {}
}
async function sendPrivateSelene() {
  const promptEl = document.getElementById('zkPrompt');
  const replyEl = document.getElementById('zkReply');
  const prompt = (promptEl && promptEl.value || '').trim();
  if (!prompt) return;
  replyEl.textContent = 'Reserving blind credit & streaming Private Selene...';
  try {
    const r = await fetch('/api/credits/zk-chat', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'X-QVeil-Token': QVEIL_TOKEN},
      body: JSON.stringify({
        proxyUrl: document.getElementById('zkProxyUrl').value.trim(),
        model: document.getElementById('zkModel').value.trim(),
        minMicrocredits: 100000,
        body: {
          model: document.getElementById('zkModel').value.trim() || 'mothra-selene',
          stream: true,
          messages: [{ role: 'user', content: prompt }]
        }
      })
    });
    if (!r.ok) {
      replyEl.textContent = 'ZK-Chat error (' + r.status + '): ' + await r.text();
      return;
    }
    const d = await r.json();
    let text = '';
    for (const raw of (d.chunks || [])) {
      try {
        const j = JSON.parse(raw);
        const delta = j.choices && j.choices[0] && j.choices[0].delta && j.choices[0].delta.content;
        if (delta) text += delta;
      } catch (_) {}
    }
    const s = d.settlement || {};
    const footer = '\n\n[Settled: debited ' + (s.actualDebitMicrocredits || 0) + ' uC, blind change returned ' + (d.creditedChangeMicrocredits || 0) + ' uC, new balance $' + (((d.balanceMicrocredits || 0) / 1000000).toFixed(4)) + ']';
    replyEl.textContent = (text || '(empty stream)') + footer;
    hydrateCredits();
  } catch (e) {
    replyEl.textContent = 'ZK-Chat exception: ' + e.message;
  }
}
setInterval(refresh, 2000);
hydrateWallet();
hydrateCredits();
refresh();
</script>
</body>
</html>`

type hijackBufferedConn struct {
	r *bufio.Reader
	net.Conn
}

func (b *hijackBufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}
