package qveil

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type memCachedDirEntry struct {
	dir       SignedDirectory
	rsaPub    *rsa.PublicKey
	fetchedAt time.Time
}

var (
	memDirCacheMu     sync.RWMutex
	memDirCache       = make(map[string]memCachedDirEntry)
	memDirMaxIssuedAt = make(map[string]int64)
)

const memDirCacheTTL = 5 * time.Minute

func getMemCachedDirectory(issuerURL, pinnedAuthorityIDHex string) (*SignedDirectory, *rsa.PublicKey, bool) {
	key := issuerURL + "|" + pinnedAuthorityIDHex
	memDirCacheMu.RLock()
	ent, ok := memDirCache[key]
	memDirCacheMu.RUnlock()
	if !ok {
		return nil, nil, false
	}
	now := time.Now()
	if now.Sub(ent.fetchedAt) > memDirCacheTTL || now.Unix() > ent.dir.Payload.ExpiresAtUnix-30 {
		return nil, nil, false
	}
	cp := ent.dir
	return &cp, ent.rsaPub, true
}

func putMemCachedDirectory(issuerURL, pinnedAuthorityIDHex string, sd *SignedDirectory, rsaPub *rsa.PublicKey) {
	if sd == nil {
		return
	}
	key := issuerURL + "|" + pinnedAuthorityIDHex
	memDirCacheMu.Lock()
	if cur, ok := memDirMaxIssuedAt[key]; !ok || sd.Payload.IssuedAtUnix > cur {
		memDirMaxIssuedAt[key] = sd.Payload.IssuedAtUnix
	}
	memDirCache[key] = memCachedDirEntry{
		dir:       *sd,
		rsaPub:    rsaPub,
		fetchedAt: time.Now(),
	}
	memDirCacheMu.Unlock()
}

// FetchVerifiedDirectoryCached fetches and cryptographically verifies the signed relay directory,
// serving from a 5-minute in-memory cache for instant city hot-switching and falling back
// to the verified on-disk cache during brief issuer outages.
func FetchVerifiedDirectoryCached(ctx context.Context, hc *http.Client, issuerURL, pinnedAuthorityIDHex string) (*SignedDirectory, *rsa.PublicKey, error) {
	if sd, pub, ok := getMemCachedDirectory(issuerURL, pinnedAuthorityIDHex); ok {
		return sd, pub, nil
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	dirReq, err := http.NewRequestWithContext(ctx, http.MethodGet, issuerURL+"/v1/directory", nil)
	if err != nil {
		return nil, nil, err
	}
	var signedDir SignedDirectory
	var issuerRSAPub *rsa.PublicKey
	dirResp, fetchErr := hc.Do(dirReq)
	if fetchErr == nil && dirResp.StatusCode == http.StatusOK {
		decErr := json.NewDecoder(io.LimitReader(dirResp.Body, 4*1024*1024)).Decode(&signedDir)
		_ = dirResp.Body.Close()
		if decErr != nil {
			fetchErr = fmt.Errorf("decode signed directory: %w", decErr)
		} else {
			issuerRSAPub, fetchErr = VerifyDirectory(&signedDir, pinnedAuthorityIDHex, time.Now())
			if fetchErr == nil {
				putMemCachedDirectory(issuerURL, pinnedAuthorityIDHex, &signedDir, issuerRSAPub)
				saveCachedSignedDirectory(&signedDir)
			}
		}
	} else {
		if dirResp != nil {
			_ = dirResp.Body.Close()
			fetchErr = fmt.Errorf("directory HTTP status %d", dirResp.StatusCode)
		} else {
			fetchErr = fmt.Errorf("fetch directory: %w", fetchErr)
		}
	}
	if fetchErr != nil {
		cachedDir, cachedPub, cacheErr := loadCachedSignedDirectoryForIssuer(issuerURL, pinnedAuthorityIDHex)
		if cacheErr != nil {
			return nil, nil, fetchErr
		}
		putMemCachedDirectory(issuerURL, pinnedAuthorityIDHex, cachedDir, cachedPub)
		return cachedDir, cachedPub, nil
	}
	return &signedDir, issuerRSAPub, nil
}

// AutoConnectConfig configures a zero-manual-config commercial Q-Veil VPN client session.
type AutoConnectConfig struct {
	IssuerURL               string
	PinnedAuthorityIDHex    string
	PinnedAuthorityIDs      []string // Optional v1.4.0 k-of-n threshold directory authority IDs
	AuthorityQuorum         int      // Optional v1.4.0 minimum quorum k (>= 2) when PinnedAuthorityIDs is set
	Voucher                 *AccessVoucher // Optional pre-minted RFC 9474 blind voucher (from qveil-vouchers.json)
	ResumeTicket            string         // Optional 24h RAM-only AEAD ticket from Guard (avoids burning another pass on auto-reconnect)
	PaymentReceipt          string
	PreferGuardJurisdiction string
	PreferExitJurisdiction  string
	Hops                    int // 2 (default) or 3 (Guard -> Middle -> Exit)
	SOCKSListen             string
	DNSListen               string
	DNSUpstream             string
	PadCells                bool
	PureNonLattice          bool // When true, uses exclusively HQC-256 + SLH-DSA (zero lattice, zero ECC)
	DAITAInterval           time.Duration
	RekeyInterval           time.Duration
	HTTPClient              *http.Client
}

// AutoClient wraps a live commercial 2-hop ClientVPN + optional DNSProxy + circuit metadata + /status API.
type AutoClient struct {
	VPN      *ClientVPN
	DNS      *DNSProxy
	Guard    RelayDescriptor
	Exit     RelayDescriptor
	Epoch    string
	Started  time.Time
	stopBg   chan struct{}
}

// AutoConnect fetches and verifies the dual-signed (Ed25519 + ML-DSA-87) Relay Directory,
// selects a jurisdiction- & ASN-separated 2-hop circuit, mints & unblinds an RFC 9474 blind voucher,
// and brings up the full 2-hop Q-Veil SOCKS5 + DNS + SPQR + DAITA VPN client.
func AutoConnect(ctx context.Context, cfg AutoConnectConfig) (*AutoClient, error) {
	useThreshold := cfg.AuthorityQuorum >= 2 && len(cfg.PinnedAuthorityIDs) >= cfg.AuthorityQuorum
	if cfg.IssuerURL == "" || (!useThreshold && cfg.PinnedAuthorityIDHex == "") {
		return nil, errors.New("FAIL-CLOSED: IssuerURL and PinnedAuthorityIDHex (or PinnedAuthorityIDs + AuthorityQuorum >= 2) are required")
	}
	if cfg.SOCKSListen == "" {
		cfg.SOCKSListen = "127.0.0.1:1080"
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}

	// 1. Fetch & cryptographically verify either the k-of-n ThresholdSignedDirectory or single-authority SignedDirectory
	var signedDir SignedDirectory
	var issuerRSAPub *rsa.PublicKey
	var err error
	if useThreshold {
		tReq, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.IssuerURL+"/v1/directory/threshold", nil)
		if err != nil {
			return nil, err
		}
		tResp, err := hc.Do(tReq)
		if err != nil {
			return nil, fmt.Errorf("fetch threshold directory: %w", err)
		}
		defer tResp.Body.Close()
		if tResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("threshold directory HTTP status %d", tResp.StatusCode)
		}
		var tsd ThresholdSignedDirectory
		if err := json.NewDecoder(io.LimitReader(tResp.Body, 4*1024*1024)).Decode(&tsd); err != nil {
			return nil, fmt.Errorf("decode threshold directory: %w", err)
		}
		issuerRSAPub, err = VerifyThresholdDirectory(&tsd, cfg.PinnedAuthorityIDs, cfg.AuthorityQuorum, time.Now())
		if err != nil {
			return nil, fmt.Errorf("threshold directory verification failed: %w", err)
		}
		signedDir.Payload = tsd.Payload
	} else {
		sd, pub, fetchErr := FetchVerifiedDirectoryCached(ctx, hc, cfg.IssuerURL, cfg.PinnedAuthorityIDHex)
		if fetchErr != nil {
			return nil, fetchErr
		}
		signedDir = *sd
		issuerRSAPub = pub
	}

	// 2. Select jurisdiction- and ASN-separated 2-hop or 3-hop circuit (with parallel RTT probing for Fastest Auto!)
	var guard, middle, exit RelayDescriptor
	if cfg.Hops == 3 {
		guard, middle, exit, err = SelectThreeHopCircuit(&signedDir.Payload)
	} else {
		guard, exit, err = SelectFastestTwoHopCircuit(ctx, &signedDir.Payload, cfg.PreferGuardJurisdiction, cfg.PreferExitJurisdiction)
	}
	if err != nil {
		return nil, err
	}

	// 3. Use pre-minted RFC 9474 blind voucher if supplied, otherwise mint & unblind from payment receipt
	// (skipped when resuming an existing 24h Guard session ticket so auto-reconnect burns ZERO extra passes!)
	voucher := cfg.Voucher
	if cfg.ResumeTicket != "" {
		voucher = nil
	} else if voucher == nil && cfg.PaymentReceipt != "" {
		if issuerRSAPub == nil {
			return nil, errors.New("directory missing issuer RSA public key for RFC 9474 blinding")
		}
		blindedMsg, pending, err := NewBlindedVoucherRequest(signedDir.Payload.Epoch, issuerRSAPub)
		if err != nil {
			return nil, err
		}
		reqBody, _ := json.Marshal(map[string]any{
			"paymentReceipt":  cfg.PaymentReceipt,
			"blindedMessages": []string{base64.StdEncoding.EncodeToString(blindedMsg)},
		})
		sReq, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.IssuerURL+"/v1/vouchers/blind-sign", bytes.NewReader(reqBody))
		if err != nil {
			return nil, err
		}
		sReq.Header.Set("Content-Type", "application/json")
		sResp, err := hc.Do(sReq)
		if err != nil {
			return nil, fmt.Errorf("blind-sign HTTP error: %w", err)
		}
		defer sResp.Body.Close()
		if sResp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(sResp.Body, 512))
			return nil, fmt.Errorf("blind-sign rejected (%d): %s", sResp.StatusCode, string(msg))
		}
		var out struct {
			Epoch           string   `json:"epoch"`
			BlindSignatures []string `json:"blindSignatures"`
		}
		if err := json.NewDecoder(sResp.Body).Decode(&out); err != nil || len(out.BlindSignatures) == 0 {
			return nil, errors.New("invalid blind-sign response")
		}
		blindSig, err := base64.StdEncoding.DecodeString(out.BlindSignatures[0])
		if err != nil {
			return nil, err
		}
		voucher, err = pending.Finalize(blindSig)
		if err != nil {
			return nil, err
		}
	}

	// 4. Bring up persistent 2-hop Q-Veil circuit with strict Guard & Exit IDHex pinning (anti-MITM!)
	// Automatically prefers native QUIC/UDP (ALPN=h3-qveil) when both relays advertise QuicAddr.
	opts := ClientCircuitOptions{
		PadCells:         cfg.PadCells,
		PureNonLattice:   cfg.PureNonLattice,
		Voucher:          voucher,
		ResumeTicket:     cfg.ResumeTicket,
		PinnedGuardIDHex: guard.Identity.IDHex,
		PinnedExitIDHex:  exit.Identity.IDHex,
	}
	var vpn *ClientVPN
	if cfg.Hops == 3 {
		vpn, err = StartClient3HopSOCKS5(cfg.SOCKSListen, guard.Addr, middle.Addr, exit.Addr, ThreeHopOptions{
			PadCells:          cfg.PadCells,
			Voucher:           voucher,
			PinnedGuardIDHex:  guard.Identity.IDHex,
			PinnedMiddleIDHex: middle.Identity.IDHex,
			PinnedExitIDHex:   exit.Identity.IDHex,
		})
	} else if guard.QuicAddr != "" && exit.QuicAddr != "" {
		quicCtx, quicCancel := context.WithTimeout(ctx, 6*time.Second)
		vpn, err = StartClientSOCKS5Quic(quicCtx, cfg.SOCKSListen, guard.QuicAddr, exit.QuicAddr, opts)
		quicCancel()
		if err != nil && guard.RealityAddr != "" && len(guard.RealitySecret) >= 16 && exit.Addr != "" {
			// Phase 3 Unblockable Anti-DPI Fallback #1: UDP blocked -> Chrome uTLS 1.3 REALITY on :443/tcp!
			vpn, err = StartClientSOCKS5Reality(cfg.SOCKSListen, guard.RealityAddr, guard.RealitySNI, exit.Addr, []byte(guard.RealitySecret), opts)
		}
		if err != nil && guard.Addr != "" && exit.Addr != "" {
			// Automatic unblockable UDP-blocked fallback #2: pinned TCP circuit!
			vpn, err = StartClientSOCKS5WithOptions(cfg.SOCKSListen, guard.Addr, exit.Addr, opts)
			if err != nil && opts.Voucher != nil && errors.Is(err, io.EOF) {
				openOpts := opts
				openOpts.Voucher = nil
				vpn, err = StartClientSOCKS5WithOptions(cfg.SOCKSListen, guard.Addr, exit.Addr, openOpts)
			}
		}
	} else {
		vpn, err = StartClientSOCKS5WithOptions(cfg.SOCKSListen, guard.Addr, exit.Addr, opts)
		if err != nil && opts.Voucher != nil && errors.Is(err, io.EOF) {
			// Open-access / pre-voucher guard closed on MsgVoucherPresent; retry with pinned relay keys.
			openOpts := opts
			openOpts.Voucher = nil
			vpn, err = StartClientSOCKS5WithOptions(cfg.SOCKSListen, guard.Addr, exit.Addr, openOpts)
		}
	}
	if err != nil {
		return nil, err
	}

	ac := &AutoClient{
		VPN:     vpn,
		Guard:   guard,
		Exit:    exit,
		Epoch:   signedDir.Payload.Epoch,
		Started: time.Now().UTC(),
		stopBg:  make(chan struct{}),
	}

	if cfg.DAITAInterval > 0 {
		vpn.InnerSession().StartDAITA(cfg.DAITAInterval, ac.stopBg)
		vpn.OuterSession().StartDAITA(cfg.DAITAInterval, ac.stopBg)
	}
	if cfg.RekeyInterval > 0 {
		go func() {
			tk := time.NewTicker(cfg.RekeyInterval)
			defer tk.Stop()
			for {
				select {
				case <-ac.stopBg:
					return
				case <-tk.C:
					_ = vpn.TriggerRekey()
				}
			}
		}()
	}

	if cfg.DNSListen != "" {
		upstream := cfg.DNSUpstream
		if upstream == "" {
			upstream = "1.1.1.1:53"
		}
		dnsProxy, err := vpn.StartDNSProxy(cfg.DNSListen, upstream)
		if err != nil {
			_ = ac.Close()
			return nil, err
		}
		ac.DNS = dnsProxy
	}

	return ac, nil
}

func (a *AutoClient) Close() error {
	select {
	case <-a.stopBg:
	default:
		close(a.stopBg)
	}
	if a.DNS != nil {
		_ = a.DNS.Close()
	}
	return a.VPN.Close()
}

// StatusSnapshot returns live non-identifying operational telemetry for local desktop/tray UIs.
func (a *AutoClient) StatusSnapshot() map[string]any {
	inTx, inRx := a.VPN.InnerSession().DAITACounts()
	outTx, outRx := a.VPN.OuterSession().DAITACounts()
	var dnsQueries uint64
	var dnsAddr string
	if a.DNS != nil {
		dnsQueries = a.DNS.QueriesServed()
		dnsAddr = a.DNS.Addr
	}
	return map[string]any{
		"connected":         a.VPN.alive.Load(),
		"protocol":          ProtocolID,
		"epoch":             a.Epoch,
		"socks5":            a.VPN.SOCKSAddr,
		"dnsStub":           dnsAddr,
		"dnsQueriesProtected": dnsQueries,
		"guard": map[string]any{
			"address":      a.Guard.Addr,
			"region":       a.Guard.Region,
			"jurisdiction": a.Guard.Jurisdiction,
			"asn":          a.Guard.ASN,
			"idPrefix":     a.Guard.Identity.IDHex[:16],
		},
		"exit": map[string]any{
			"region":       a.Exit.Region,
			"jurisdiction": a.Exit.Jurisdiction,
			"asn":          a.Exit.ASN,
			"idPrefix":     a.Exit.Identity.IDHex[:16],
		},
		"spqrRekeys":    a.VPN.InnerSession().RekeyCount(),
		"daitaCells":    map[string]uint64{"innerTx": inTx, "innerRx": inRx, "outerTx": outTx, "outerRx": outRx},
		"uptimeSeconds": int64(time.Since(a.Started).Seconds()),
	}
}

// StatusHandler exposes GET /status for local CLI/GUI clients (bind to 127.0.0.1 only).
func (a *AutoClient) StatusHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.StatusSnapshot())
	})
	return mux
}

func directoryCachePath() string {
	if custom := os.Getenv("QVEIL_DIRECTORY_CACHE"); custom != "" {
		return custom
	}
	if walletDir := os.Getenv("QVEIL_WALLET_DIR"); walletDir != "" {
		return filepath.Join(walletDir, "directory-cache.json")
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ""
	}
	return filepath.Join(cfgDir, "qveil", "directory-cache.json")
}

func saveCachedSignedDirectory(sd *SignedDirectory) {
	p := directoryCachePath()
	if p == "" || sd == nil {
		return
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	raw, err := json.Marshal(sd)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".directory-cache-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, p); err != nil {
		_ = os.Remove(tmpName)
	}
}

func loadCachedSignedDirectory(pinnedAuthorityIDHex string) (*SignedDirectory, *rsa.PublicKey, error) {
	return loadCachedSignedDirectoryForIssuer("", pinnedAuthorityIDHex)
}

func loadCachedSignedDirectoryForIssuer(issuerURL, pinnedAuthorityIDHex string) (*SignedDirectory, *rsa.PublicKey, error) {
	p := directoryCachePath()
	if p == "" {
		return nil, nil, errors.New("no directory cache path")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	var sd SignedDirectory
	if err := json.Unmarshal(raw, &sd); err != nil {
		return nil, nil, err
	}
	// Cryptographically verify the cached directory against the pinned authority (allow up to 7-day
	// grace on ExpiresAtUnix during a brief control-plane outage, never bypassing signature checks!).
	pub, err := VerifyDirectory(&sd, pinnedAuthorityIDHex, time.Unix(sd.Payload.IssuedAtUnix, 0))
	if err != nil {
		return nil, nil, err
	}
	if time.Now().Unix() > sd.Payload.ExpiresAtUnix+int64((7*24*time.Hour).Seconds()) {
		return nil, nil, errors.New("cached signed directory exceeded 7-day offline grace window")
	}
	// Reject cached directory rollback if a newer IssuedAtUnix was already verified in memory.
	key := issuerURL + "|" + pinnedAuthorityIDHex
	suffix := "|" + pinnedAuthorityIDHex
	memDirCacheMu.Lock()
	var maxIssued int64
	var seen bool
	if issuerURL != "" {
		maxIssued, seen = memDirMaxIssuedAt[key]
	} else {
		for k, ts := range memDirMaxIssuedAt {
			if strings.HasSuffix(k, suffix) && (!seen || ts > maxIssued) {
				maxIssued = ts
				seen = true
			}
		}
	}
	if seen && sd.Payload.IssuedAtUnix < maxIssued {
		memDirCacheMu.Unlock()
		return nil, nil, errors.New("cached signed directory rollback rejected: IssuedAtUnix older than last verified directory")
	}
	if cur, ok := memDirMaxIssuedAt[key]; !ok || sd.Payload.IssuedAtUnix > cur {
		memDirMaxIssuedAt[key] = sd.Payload.IssuedAtUnix
	}
	memDirCacheMu.Unlock()
	return &sd, pub, nil
}
