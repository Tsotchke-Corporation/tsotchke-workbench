package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

const defaultUFTDescriptorRefreshInterval = 60 * time.Second

func resolveUFTDescriptorRefreshInterval(flagVal time.Duration, envVal string) time.Duration {
	if s := strings.TrimSpace(envVal); s != "" && flagVal == defaultUFTDescriptorRefreshInterval {
		if parsed, err := time.ParseDuration(s); err == nil && parsed > 0 {
			return parsed
		}
	}
	if flagVal > 0 {
		return flagVal
	}
	return defaultUFTDescriptorRefreshInterval
}

func deriveUDPFastPathAddr(listenAddr string) string {
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return ""
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p >= 65535 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(p+1))
}

func splitCommaTrim(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseWebTransportIPList(raw string) ([]net.IP, error) {
	items := splitCommaTrim(raw)
	if len(items) == 0 {
		return nil, nil
	}
	ips := make([]net.IP, 0, len(items))
	for _, item := range items {
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("invalid -uft-webtransport-ip entry %q", item)
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

func writeWebTransportCertHashHTTP(wtSrv *qveil.UFTWebTransportServer, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := wtSrv.CertHashManifestJSON()
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func writeWebTransportHealthHTTP(wtSrv *qveil.UFTWebTransportServer, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	payload := map[string]any{
		"ok":                           true,
		"uft_webtransport_listen":      wtSrv.Addr().String(),
		"uft_webtransport_cert_hashes": wtSrv.CertManager().CertHashManifest(),
		"active_sessions":              wtSrv.ActiveSessions(),
		"rooms":                        wtSrv.RoomCount(),
		"stats":                        wtSrv.Stats(),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func isSpecificHost(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" {
		return false
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsUnspecified()
	}
	return true
}

func derivePublicUFTAddr(listenAddr, boundAddr, webTransportIPs, webTransportHosts, publicAddr string) string {
	if strings.TrimSpace(listenAddr) == "" {
		return ""
	}
	var port string
	if boundAddr != "" {
		if _, p, err := net.SplitHostPort(boundAddr); err == nil && p != "" && p != "0" {
			port = p
		}
	}
	if port == "" {
		if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" && p != "0" {
			port = p
		}
	}
	if port == "" {
		return ""
	}

	var host string
	for _, cand := range splitCommaTrim(webTransportIPs) {
		if ip := net.ParseIP(cand); ip != nil && !ip.IsUnspecified() {
			if ip4 := ip.To4(); ip4 != nil {
				host = ip4.String()
			} else {
				host = ip.String()
			}
			break
		}
	}
	if host == "" && publicAddr != "" {
		if h, _, err := net.SplitHostPort(publicAddr); err == nil && isSpecificHost(h) {
			host = h
		} else if isSpecificHost(publicAddr) && !strings.Contains(publicAddr, ":") {
			host = strings.TrimSpace(publicAddr)
		}
	}
	if host == "" {
		for _, cand := range splitCommaTrim(webTransportHosts) {
			if isSpecificHost(cand) {
				host = cand
				break
			}
		}
	}
	if host == "" {
		if h, _, err := net.SplitHostPort(listenAddr); err == nil && isSpecificHost(h) {
			host = h
		}
	}
	if host == "" && boundAddr != "" {
		if h, _, err := net.SplitHostPort(boundAddr); err == nil && isSpecificHost(h) {
			host = h
		}
	}
	if host == "" {
		return ""
	}
	return net.JoinHostPort(host, port)
}

type uftTransportsConfig struct {
	QUICListen         string
	WebTransportListen string
	WebTransportHosts  string
	WebTransportIPs    string
	CertHTTPListen     string
	PublicAddr         string
}

func startUFTTransportsLifecycle(cfg uftTransportsConfig) (stop func(), wtSrv *qveil.UFTWebTransportServer, quicSrv *qveil.UFTQUICServer) {
	if cfg.QUICListen == "" && cfg.WebTransportListen == "" {
		return func() {}, nil, nil
	}

	sharedRelay := qveil.NewBlindMeshRelay()
	var certHTTP *http.Server
	var certHTTPDone chan struct{}

	if cfg.QUICListen != "" {
		var err error
		quicSrv, err = qveil.ListenUFTQUICServerWithRelay(cfg.QUICListen, sharedRelay, qveil.UFTQUICServerConfig{})
		if err != nil {
			log.Fatalf("uft-quic server start failed on %s: %v", cfg.QUICListen, err)
		}
		fmt.Printf("qveild [uft-quic] listening on udp://%s | alpn=%s | zero-knowledge blind relay\n",
			quicSrv.Addr(), qveil.UFTv2QuicALPN)
	}

	if cfg.WebTransportListen != "" {
		dnsNames := splitCommaTrim(cfg.WebTransportHosts)
		ipAddrs, err := parseWebTransportIPList(cfg.WebTransportIPs)
		if err != nil {
			if quicSrv != nil {
				_ = quicSrv.Close()
			}
			log.Fatalf("uft-webtransport config error: %v", err)
		}
		if len(ipAddrs) == 0 && cfg.PublicAddr != "" {
			if h, _, splitErr := net.SplitHostPort(cfg.PublicAddr); splitErr == nil && isSpecificHost(h) {
				if ip := net.ParseIP(h); ip != nil && !ip.IsUnspecified() {
					ipAddrs = append(ipAddrs, ip)
				} else if len(dnsNames) == 0 {
					dnsNames = append(dnsNames, h)
				}
			}
		}
		wtSrv, err = qveil.ListenUFTWebTransportServerWithRelay(cfg.WebTransportListen, sharedRelay, qveil.UFTQUICServerConfig{
			CertDNSNames:    dnsNames,
			CertIPAddresses: ipAddrs,
		})
		if err != nil {
			if quicSrv != nil {
				_ = quicSrv.Close()
			}
			log.Fatalf("uft-webtransport server start failed on %s: %v", cfg.WebTransportListen, err)
		}
		manifest := wtSrv.CertManager().CertHashManifest()
		fmt.Printf("qveild [uft-webtransport] listening on https://%s%s | alpn=h3 | certSha256=%s | dns=%v | ips=%v | auto-rotate=7d\n",
			wtSrv.Addr(), qveil.UFTWebTransportPath, manifest.CertSHA256Base64, manifest.DNSNames, manifest.IPAddresses)

		if cfg.CertHTTPListen != "" {
			ln, err := net.Listen("tcp", cfg.CertHTTPListen)
			if err != nil {
				_ = wtSrv.Close()
				if quicSrv != nil {
					_ = quicSrv.Close()
				}
				log.Fatalf("uft-webtransport cert-http bind failed on %s: %v", cfg.CertHTTPListen, err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc(qveil.UFTWebTransportCertHashPath, func(w http.ResponseWriter, r *http.Request) {
				writeWebTransportCertHashHTTP(wtSrv, w, r)
			})
			mux.HandleFunc(qveil.UFTWebTransportAltCertHashPath, func(w http.ResponseWriter, r *http.Request) {
				writeWebTransportCertHashHTTP(wtSrv, w, r)
			})
			mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
				writeWebTransportHealthHTTP(wtSrv, w, r)
			})
			mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
				writeWebTransportHealthHTTP(wtSrv, w, r)
			})
			certHTTP = &http.Server{
				Handler:           mux,
				ReadHeaderTimeout: 5 * time.Second,
				IdleTimeout:       30 * time.Second,
			}
			certHTTPDone = make(chan struct{})
			go func() {
				defer close(certHTTPDone)
				if sErr := certHTTP.Serve(ln); sErr != nil && sErr != http.ErrServerClosed {
					log.Printf("qveild [uft-webtransport-cert-http] serve error: %v", sErr)
				}
			}()
			fmt.Printf("qveild [uft-webtransport-cert-http] listening on http://%s (paths: %s, /healthz, /status)\n",
				ln.Addr(), qveil.UFTWebTransportCertHashPath)
		}
	}

	return func() {
		if certHTTP != nil {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = certHTTP.Shutdown(shutCtx)
			shutCancel()
			<-certHTTPDone
			log.Printf("qveild [uft-webtransport-cert-http] shut down cleanly")
		}
		if wtSrv != nil {
			if err := wtSrv.Close(); err != nil {
				log.Printf("qveild [uft-webtransport] close error: %v", err)
			} else {
				log.Printf("qveild [uft-webtransport] shut down cleanly")
			}
		}
		if quicSrv != nil {
			if err := quicSrv.Close(); err != nil {
				log.Printf("qveild [uft-quic] close error: %v", err)
			} else {
				log.Printf("qveild [uft-quic] shut down cleanly")
			}
		}
	}, wtSrv, quicSrv
}

func main() {
	mode := flag.String("mode", "", "Node mode: guard | middle | exit | overlay | client | auto | rendezvous | hidden | mix")
	rendezvousAddr := flag.String("rendezvous", "", "Rendezvous relay host:port (hidden mode)")
	backendAddr := flag.String("backend", "", "Local TCP service host:port to expose at <id>.qveil (hidden mode)")
	identityKey := flag.String("identity-key", "", "Optional 0600 file path to persist permanent node identity (guard/middle/exit/hidden mode)")
	pinGuardID := flag.String("pin-guard-id", "", "Optional pinned Guard IDHex (client mode, fail-closed MITM defense)")
	pinExitID := flag.String("pin-exit-id", "", "Optional pinned Exit IDHex (client mode, fail-closed MITM defense)")
	listen := flag.String("listen", "127.0.0.1:9101", "Listen address (guard/exit) or SOCKS5 bind address (client/auto)")
	guardAddr := flag.String("guard", "", "Guard relay host:port (client mode)")
	middleAddr := flag.String("middle", "", "Optional Middle relay host:port for 3-hop Q-Veil (client mode)")
	exitAddr := flag.String("exit", "", "Exit node host:port (client mode)")
	hops := flag.Int("hops", 2, "Hop count for auto mode: 2 (Guard->Exit) or 3 (Guard->Middle->Exit)")
	issuerURL := flag.String("issuer", "", "Commercial Issuer & Directory URL (auto mode)")
	authorityID := flag.String("authority", "", "Pinned Ed25519+ML-DSA-87 Directory Authority IDHex (auto mode)")
	receipt := flag.String("receipt", "", "Payment receipt / Solana $TSOTCHKE tx signature (auto mode)")
	preferGuard := flag.String("prefer-guard", "", "Preferred Guard jurisdiction ISO code, e.g. CH (auto mode)")
	preferExit := flag.String("prefer-exit", "", "Preferred Exit jurisdiction ISO code, e.g. IS (auto mode)")
	statusListen := flag.String("status-listen", "", "Optional local telemetry HTTP bind (e.g. 127.0.0.1:9099)")
	useQuic := flag.Bool("quic", false, "Use native QUIC/UDP (ALPN=h3) transport instead of TCP")
	useStealth := flag.Bool("stealth", false, "Use unblockable Anti-DPI TLS 1.3 + active-probe decoy Stealth transport")
	realityListen := flag.String("reality-listen", "", "Optional co-located REALITY TLS 1.3 listener address on guard (e.g. :8447 with 443/tcp->8447 redirect)")
	realityUpstream := flag.String("reality-upstream", "", "Optional v1.4.0 REALITY upstream TLS 1.3 origin (e.g. cloudflare.com:443) for transparent active-probe proxying")
	stealthSecret := flag.String("stealth-secret", "", "Shared bridge secret (>=16 chars) for Anti-DPI HMAC-SHA3-256 stealth knocks (or set QVEIL_STEALTH_SECRET env)")
	stealthSNI := flag.String("stealth-sni", "cdn.tsotchke.net", "Realistic SNI hostname for TLS 1.3 Stealth mode")
	tlsCert := flag.String("tls-cert", "", "Optional PEM TLS certificate file for Stealth Guard (auto-generates P-256 if empty)")
	tlsKey := flag.String("tls-key", "", "Optional PEM TLS private key file for Stealth Guard")
	stealthInsecure := flag.Bool("stealth-insecure", false, "Skip TLS cert verification on Stealth client (for self-signed/staging bridges only)")
	printKillSwitch := flag.String("print-killswitch", "", "Print OS fail-closed kill-switch rules (macos-pf | linux-nft) and exit")
	padCells := flag.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding (DAITA-style size defense)")
	allowLoopback := flag.Bool("allow-loopback", false, "Allow loopback targets on exit node (for local mesh/testing only)")
	dnsListen := flag.String("dns-listen", "", "Optional local UDP DNS-over-Q-Veil stub resolver (e.g. 127.0.0.1:5353)")
	dnsUpstream := flag.String("dns-upstream", "1.1.1.1:53", "Upstream TCP DNS resolver tunneled through Exit")
	rekeyInterval := flag.Duration("rekey-interval", 5*time.Minute, "Automatic SPQR post-quantum epoch ratchet interval (0 disables)")
	daitaInterval := flag.Duration("daita-interval", 0, "DAITA cover traffic decoy cell interval (e.g. 250ms; 0 disables)")
	tunName := flag.String("tun", "", "Optional OS Layer-3 TUN interface name (e.g. utun on macOS, qveil0 on Linux; requires root)")
	exitTun := flag.String("exit-tun", "", "Optional OS Linux kernel TUN interface on Exit (e.g. qveil0) for wire-speed kernel NAT MASQUERADE")
	descriptorOut := flag.String("descriptor-out", "", "Optional path (e.g. /dev/shm/qveil/descriptor.json) to write RelayDescriptor JSON on start")
	publicAddr := flag.String("public-addr", "", "Public host:port advertised in RelayDescriptor (defaults to -listen)")
	jurisdiction := flag.String("jurisdiction", "US", "2-letter ISO jurisdiction code advertised in RelayDescriptor")
	asn := flag.Uint("asn", 15169, "Autonomous System Number advertised in RelayDescriptor")
	overlayVoucherFile := flag.String("overlay-voucher", "", "Optional path to AccessVoucher JSON for autonomous /v1/overlay/announce heartbeat")
	requireVoucher := flag.Bool("require-voucher", false, "Enforce paid RFC 9474 blind voucher admission on Guard using verified -issuer-url directory RSA key")
	nullifierWAL := flag.String("nullifier-wal", "", "Optional crash-safe SHA3-256 nullifier WAL path for paid Guard admission")
	uftQuicListen := flag.String("uft-quic-listen", "", "Optional QVEIL-UFT v2 QUIC datagram+stream blind relay listen address (e.g. :4442; or set QVEIL_UFT_QUIC_LISTEN env)")
	uftWebTransportListen := flag.String("uft-webtransport-listen", "", "Optional QVEIL-UFT v2 HTTP/3 WebTransport blind relay listen address (e.g. :4443; or set QVEIL_UFT_WEBTRANSPORT_LISTEN env)")
	uftWebTransportHost := flag.String("uft-webtransport-host", "", "Comma-separated DNS hostname SAN(s) for auto-rotating WebTransport TLS cert (or set QVEIL_UFT_WEBTRANSPORT_HOST env)")
	uftWebTransportIP := flag.String("uft-webtransport-ip", "", "Comma-separated public/bind IP SAN(s) for auto-rotating WebTransport TLS cert (or set QVEIL_UFT_WEBTRANSPORT_IP env)")
	uftWebTransportCertHTTP := flag.String("uft-webtransport-cert-http", "", "Optional HTTP status/cert-hash bind address (e.g. 127.0.0.1:4444) serving cert hashes & healthz (or set QVEIL_UFT_WEBTRANSPORT_CERT_HTTP env)")
	uftDescriptorRefresh := flag.Duration("uft-descriptor-refresh", defaultUFTDescriptorRefreshInterval, "Periodic PQ-signed UFT descriptor refresh interval to -issuer (default 60s; or set QVEIL_UFT_DESCRIPTOR_REFRESH env)")
	flag.Parse()
	if *stealthSecret == "" {
		*stealthSecret = os.Getenv("QVEIL_STEALTH_SECRET")
	}
	if *uftQuicListen == "" {
		*uftQuicListen = os.Getenv("QVEIL_UFT_QUIC_LISTEN")
	}
	*uftQuicListen = strings.TrimSpace(*uftQuicListen)
	if *uftWebTransportListen == "" {
		*uftWebTransportListen = os.Getenv("QVEIL_UFT_WEBTRANSPORT_LISTEN")
	}
	*uftWebTransportListen = strings.TrimSpace(*uftWebTransportListen)
	if *uftWebTransportHost == "" {
		*uftWebTransportHost = os.Getenv("QVEIL_UFT_WEBTRANSPORT_HOST")
	}
	*uftWebTransportHost = strings.TrimSpace(*uftWebTransportHost)
	if *uftWebTransportIP == "" {
		*uftWebTransportIP = os.Getenv("QVEIL_UFT_WEBTRANSPORT_IP")
	}
	*uftWebTransportIP = strings.TrimSpace(*uftWebTransportIP)
	if *issuerURL == "" {
		*issuerURL = strings.TrimSpace(os.Getenv("QVEIL_ISSUER_URL"))
	}
	if *uftWebTransportCertHTTP == "" {
		*uftWebTransportCertHTTP = os.Getenv("QVEIL_UFT_WEBTRANSPORT_CERT_HTTP")
	}
	*uftWebTransportCertHTTP = strings.TrimSpace(*uftWebTransportCertHTTP)

	var wtSrv *qveil.UFTWebTransportServer
	var quicSrv *qveil.UFTQUICServer
	var descMu sync.Mutex

	writeDescriptor := func(role, listenAddr string, id *qveil.ScopedIdentity) {
		if *descriptorOut == "" || id == nil {
			return
		}
		addr := *publicAddr
		if addr == "" {
			addr = listenAddr
		}
		desc := qveil.RelayDescriptor{
			Role:         role,
			Addr:         addr,
			Jurisdiction: *jurisdiction,
			ASN:          uint32(*asn),
			Identity:     id.Public(),
		}
		if wtSrv != nil {
			desc.UFTWebTransportAddr = derivePublicUFTAddr(
				*uftWebTransportListen,
				wtSrv.Addr().String(),
				*uftWebTransportIP,
				*uftWebTransportHost,
				addr,
			)
			desc.UFTWebTransportCertHashes = wtSrv.CertManager().ActiveCertHashesHex()
		}
		if quicSrv != nil {
			desc.UFTQUICAddr = derivePublicUFTAddr(
				*uftQuicListen,
				quicSrv.Addr().String(),
				*uftWebTransportIP,
				*uftWebTransportHost,
				addr,
			)
		}
		pushSignedDescriptor := func(signed *qveil.RelayDescriptor) {
			if strings.TrimSpace(*issuerURL) == "" || signed == nil || signed.UFTWebTransportAddr == "" {
				return
			}
			endpoint := strings.TrimRight(strings.TrimSpace(*issuerURL), "/") + "/v1/relays/descriptor-refresh"
			payload, mErr := json.Marshal(signed)
			if mErr != nil {
				return
			}
			ctxPush, cancelPush := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancelPush()
			req, rErr := http.NewRequestWithContext(ctxPush, http.MethodPost, endpoint, bytes.NewReader(payload))
			if rErr != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			resp, hErr := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if hErr != nil {
				log.Printf("qveild [uft-webtransport] descriptor refresh push to %s failed: %v", endpoint, hErr)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				log.Printf("qveild [uft-webtransport] pushed PQ-signed descriptor to %s (%d active hashes)", endpoint, len(signed.UFTWebTransportCertHashes))
			} else {
				log.Printf("qveild [uft-webtransport] descriptor refresh push to %s returned HTTP %d", endpoint, resp.StatusCode)
			}
		}

		descMu.Lock()
		err := qveil.WriteSignedRelayDescriptorAtomic(*descriptorOut, &desc, id)
		initialSigned := desc
		descMu.Unlock()
		if err != nil {
			log.Printf("qveild: failed to write signed descriptor %s: %v", *descriptorOut, err)
			return
		}
		if wtSrv != nil {
			go pushSignedDescriptor(&initialSigned)
			baseDesc := desc
			outPath := *descriptorOut
			latestSigned := initialSigned
			wtSrv.CertManager().SetOnRotate(func(activeHashes []string) {
				descMu.Lock()
				rotated := baseDesc
				rotated.UFTWebTransportCertHashes = append([]string(nil), activeHashes...)
				rotated.DescriptorSig = nil
				rErr := qveil.WriteSignedRelayDescriptorAtomic(outPath, &rotated, id)
				if rErr == nil {
					latestSigned = rotated
				}
				descMu.Unlock()
				if rErr != nil {
					log.Printf("qveild [uft-webtransport] failed to re-sign/write rotated descriptor %s: %v", outPath, rErr)
				} else {
					log.Printf("qveild [uft-webtransport] rotated cert -> re-signed & atomically updated %s (%d active hashes)", outPath, len(activeHashes))
					go pushSignedDescriptor(&rotated)
				}
			})
			if strings.TrimSpace(*issuerURL) != "" {
				refreshEvery := resolveUFTDescriptorRefreshInterval(*uftDescriptorRefresh, os.Getenv("QVEIL_UFT_DESCRIPTOR_REFRESH"))
				go func() {
					ticker := time.NewTicker(refreshEvery)
					defer ticker.Stop()
					for range ticker.C {
						descMu.Lock()
						snap := latestSigned
						descMu.Unlock()
						pushSignedDescriptor(&snap)
					}
				}()
			}
		}
	}

	if *printKillSwitch != "" {
		host, portStr, err := net.SplitHostPort(*guardAddr)
		if err != nil {
			log.Fatalf("-print-killswitch requires -guard host:port: %v", err)
		}
		port, _ := strconv.Atoi(portStr)
		transport := "tcp"
		if *useQuic {
			transport = "udp"
		}
		tunIf := *tunName
		if tunIf == "" {
			if *printKillSwitch == "macos-pf" {
				tunIf = "utun7"
			} else {
				tunIf = "qveil0"
			}
		}
		cfg := qveil.KillSwitchConfig{GuardIP: host, GuardPort: port, Transport: transport, TunInterface: tunIf}
		var rules string
		if *printKillSwitch == "macos-pf" {
			rules, err = qveil.GenerateMacOSPFRules(cfg)
		} else {
			rules, err = qveil.GenerateLinuxNftablesRules(cfg)
		}
		if err != nil {
			log.Fatalf("kill-switch rule generation failed: %v", err)
		}
		fmt.Print(rules)
		return
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	switch *mode {
	case "guard", "middle", "exit", "client", "auto", "rendezvous", "hidden", "overlay", "mix":
	default:
		fmt.Fprintf(os.Stderr, "Usage: qveild -mode <guard|middle|exit|overlay|client|auto|rendezvous|hidden|mix> [flags]\n")
		flag.PrintDefaults()
		os.Exit(2)
	}

	var stopUFT func()
	stopUFT, wtSrv, quicSrv = startUFTTransportsLifecycle(uftTransportsConfig{
		QUICListen:         *uftQuicListen,
		WebTransportListen: *uftWebTransportListen,
		WebTransportHosts:  *uftWebTransportHost,
		WebTransportIPs:    *uftWebTransportIP,
		CertHTTPListen:     *uftWebTransportCertHTTP,
		PublicAddr:         *publicAddr,
	})
	defer stopUFT()

	switch *mode {
	case "guard", "middle":
		if *useStealth {
			var tlsCfg *tls.Config
			if *tlsCert != "" && *tlsKey != "" {
				cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
				if err != nil {
					log.Fatalf("load stealth TLS keypair: %v", err)
				}
				tlsCfg = &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
					NextProtos:   []string{"http/1.1"},
				}
			}
			if *realityUpstream != "" {
				rg, err := qveil.StartRealityGuard(qveil.RealityGuardConfig{
					ListenAddr:   *listen,
					BridgeSecret: []byte(*stealthSecret),
					ServerName:   *stealthSNI,
					UpstreamAddr: *realityUpstream,
					TLSConfig:    tlsCfg,
					PadCells:     *padCells,
				})
				if err != nil {
					log.Fatalf("REALITY stealth guard start failed: %v", err)
				}
				defer rg.Close()
				fmt.Printf("qveild [%s/reality-tls13] listening on https://%s | upstream=%s | id=%s\n",
					*mode, rg.Listener.Addr(), *realityUpstream, rg.Identity.IDHex[:16])
				<-sigCh
				return
			}
			sg, err := qveil.StartStealthGuard(qveil.StealthGuardConfig{
				ListenAddr:   *listen,
				BridgeSecret: []byte(*stealthSecret),
				ServerName:   *stealthSNI,
				TLSConfig:    tlsCfg,
				PadCells:     *padCells,
			})
			if err != nil {
				log.Fatalf("stealth guard start failed: %v", err)
			}
			defer sg.Close()
			fmt.Printf("qveild [guard/stealth-tls13] listening on https://%s | sni=%s | id=%s | active-probe-decoy=ON\n",
				sg.Listener.Addr(), *stealthSNI, sg.Identity.IDHex[:16])
			<-sigCh
			return
		}
		var guardVerifier *qveil.VoucherVerifier
		if *requireVoucher {
			dirURL := strings.TrimRight(*issuerURL, "/") + "/v1/directory"
			sd, err := qveil.FetchVerifiedDirectory(context.Background(), dirURL, *authorityID)
			if err != nil {
				log.Fatalf("FAIL-CLOSED paid guard startup: cannot verify directory %s: %v", dirURL, err)
			}
			rsaPK, err := qveil.ParseRSAPublicKeyDER(sd.Payload.IssuerRSAPubDER)
			if err != nil {
				log.Fatalf("FAIL-CLOSED paid guard startup: invalid issuer RSA pubkey: %v", err)
			}
			vv, err := qveil.NewVoucherVerifier(sd.Payload.Epoch, rsaPK)
			if err != nil {
				log.Fatalf("FAIL-CLOSED paid guard startup: voucher verifier init: %v", err)
			}
			if sd.Payload.PreviousEpoch != "" && sd.Payload.PreviousIssuerRSAPubDER != "" {
				if prevPK, pErr := qveil.ParseRSAPublicKeyDER(sd.Payload.PreviousIssuerRSAPubDER); pErr == nil {
					_ = vv.SetActiveAndGraceEpochs(sd.Payload.Epoch, rsaPK, sd.Payload.PreviousEpoch, prevPK)
				}
			}
			if *nullifierWAL != "" {
				wal, err := qveil.OpenNullifierJournal(*nullifierWAL)
				if err != nil {
					log.Fatalf("FAIL-CLOSED paid guard startup: open nullifier WAL: %v", err)
				}
				vv.AttachNullifierStore(wal)
			}
			guardVerifier = vv
			log.Printf("qveild [guard] PAID ADMISSION ENABLED (epoch=%s, grace=%q, wal=%q)", sd.Payload.Epoch, sd.Payload.PreviousEpoch, *nullifierWAL)

			// Wave 92: Background directory refresh every 5 min so Guards automatically pick up
			// monthly epoch rollovers (e.g. 2026-12 -> 2027-01) with zero restart and zero downtime!
			go func(v *qveil.VoucherVerifier, url, authID string) {
				tk := time.NewTicker(5 * time.Minute)
				defer tk.Stop()
				for range tk.C {
					rCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					latest, fErr := qveil.FetchVerifiedDirectory(rCtx, url, authID)
					cancel()
					if fErr != nil {
						continue
					}
					actPK, pErr := qveil.ParseRSAPublicKeyDER(latest.Payload.IssuerRSAPubDER)
					if pErr != nil {
						continue
					}
					var prevPK *rsa.PublicKey
					if latest.Payload.PreviousEpoch != "" && latest.Payload.PreviousIssuerRSAPubDER != "" {
						prevPK, _ = qveil.ParseRSAPublicKeyDER(latest.Payload.PreviousIssuerRSAPubDER)
					}
					_ = v.SetActiveAndGraceEpochs(latest.Payload.Epoch, actPK, latest.Payload.PreviousEpoch, prevPK)
				}
			}(vv, dirURL, *authorityID)
		}
		var guardID *qveil.ScopedIdentity
		if *identityKey != "" {
			var idErr error
			guardID, idErr = qveil.LoadOrCreateAuthorityKey(*identityKey, "guard_relay")
			if idErr != nil {
				log.Fatalf("load/create persistent guard identity %s: %v", *identityKey, idErr)
			}
		}
		if *useQuic {
			g, err := qveil.StartGuardQuicWithIdentity(*listen, *padCells, guardVerifier, guardID)
			if err != nil {
				log.Fatalf("quic guard start failed: %v", err)
			}
			defer g.Close()
			writeDescriptor("guard", g.Addr, g.Identity)
			fmt.Printf("qveild [guard/quic] listening on udp://%s | id=%s | padCells=%v | paidAdmission=%v\n", g.Addr, g.Identity.IDHex[:16], *padCells, guardVerifier != nil)
			<-sigCh
			return
		}
		g, err := qveil.StartGuardWithIdentity(*listen, *padCells, guardVerifier, guardID)
		if err != nil {
			log.Fatalf("guard start failed: %v", err)
		}
		defer g.Close()
		// Also bind native QUIC/UDP on the same port with the SAME identity (dual TCP+QUIC!)
		if qg, qErr := qveil.StartGuardQuicWithIdentity(*listen, *padCells, guardVerifier, g.Identity); qErr == nil {
			defer qg.Close()
			if fpAddr := deriveUDPFastPathAddr(*listen); fpAddr != "" {
				if fp, fpErr := qveil.StartGuardUDPFastPath(fpAddr); fpErr == nil {
					defer fp.Close()
					qg.UDPFastPath = fp
					fmt.Printf("qveild [guard/udp-fastpath] listening on udp://%s (zero-decrypt 2-hop L3)\n", fp.Addr)
				}
			}
			fmt.Printf("qveild [guard/quic] also listening on udp://%s | id=%s\n", qg.Addr, g.Identity.IDHex[:16])
		}
		// Optional co-located TLS 1.3 REALITY listener sharing the EXACT same pinned Guard identity
		// so active HTTPS probers on :443/tcp get transparently spliced to realityUpstream!
		if *realityListen != "" && *realityUpstream != "" && len(*stealthSecret) >= 16 {
			if rg, rErr := qveil.StartRealityGuard(qveil.RealityGuardConfig{
				ListenAddr:      *realityListen,
				BridgeSecret:    []byte(*stealthSecret),
				ServerName:      *stealthSNI,
				UpstreamAddr:    *realityUpstream,
				Identity:        g.Identity,
				PadCells:        *padCells,
				VoucherVerifier: guardVerifier,
			}); rErr == nil {
				defer rg.Close()
				fmt.Printf("qveild [guard/reality-tls13] also listening on tcp://%s | upstream=%s | id=%s\n",
					rg.Listener.Addr(), *realityUpstream, g.Identity.IDHex[:16])
			} else {
				log.Printf("WARNING: co-located REALITY listener failed on %s: %v", *realityListen, rErr)
			}
		}
		writeDescriptor("guard", g.Listener.Addr().String(), g.Identity)
		fmt.Printf("qveild [guard] listening on %s | id=%s | padCells=%v | paidAdmission=%v\n", g.Listener.Addr(), g.Identity.IDHex[:16], *padCells, guardVerifier != nil)
		<-sigCh

	case "exit":
		policy := qveil.ExitPolicy{
			BlockSMTPPort25: true,
			AllowLoopback:   *allowLoopback,
		}
		var exitID *qveil.ScopedIdentity
		if *identityKey != "" {
			var idErr error
			exitID, idErr = qveil.LoadOrCreateAuthorityKey(*identityKey, "exit_node")
			if idErr != nil {
				log.Fatalf("load/create persistent exit identity %s: %v", *identityKey, idErr)
			}
		}
		if *useQuic {
			e, err := qveil.StartExitQuicWithIdentity(*listen, policy, *padCells, exitID)
			if err != nil {
				log.Fatalf("quic exit start failed: %v", err)
			}
			defer e.Close()
			writeDescriptor("exit", e.Addr, e.Identity)
			fmt.Printf("qveild [exit/quic] listening on udp://%s | id=%s | padCells=%v | blockPort25=true\n", e.Addr, e.Identity.IDHex[:16], *padCells)
			<-sigCh
			return
		}
		e, err := qveil.StartExitWithIdentity(*listen, policy, *padCells, exitID)
		if err != nil {
			log.Fatalf("exit start failed: %v", err)
		}
		defer e.Close()
		// Also bind native QUIC/UDP on the same port with the SAME identity (dual TCP+QUIC!)
		if qe, qErr := qveil.StartExitQuicWithIdentity(*listen, policy, *padCells, e.Identity); qErr == nil {
			defer qe.Close()
			if *exitTun != "" {
				dev, tErr := qveil.OpenOSTunDevice(*exitTun, 1280)
				if tErr != nil {
					log.Fatalf("open exit kernel TUN %s: %v", *exitTun, tErr)
				}
				kr, kErr := qveil.StartExitKernelTUNRouter(dev)
				if kErr != nil {
					log.Fatalf("start exit kernel TUN router %s: %v", *exitTun, kErr)
				}
				defer kr.Close()
				qe.KernelRouter = kr
				if fpAddr := deriveUDPFastPathAddr(*listen); fpAddr != "" {
					if fp, fpErr := qveil.StartExitUDPFastPath(fpAddr); fpErr == nil {
						defer fp.Close()
						qe.UDPFastPath = fp
						fmt.Printf("qveild [exit/udp-fastpath] listening on udp://%s (8 MiB raw-UDP L3)\n", fp.Addr)
					}
				}
				fmt.Printf("qveild [exit/kernel-tun] attached OS TUN %s (MTU 1280, raw-UDP + QUIC DATAGRAM fast-path)\n", dev.Name())
			}
			fmt.Printf("qveild [exit/quic] also listening on udp://%s | id=%s\n", qe.Addr, e.Identity.IDHex[:16])
		}
		writeDescriptor("exit", e.Listener.Addr().String(), e.Identity)
		fmt.Printf("qveild [exit] listening on %s | id=%s | padCells=%v | blockPort25=true\n", e.Listener.Addr(), e.Identity.IDHex[:16], *padCells)
		<-sigCh

	case "client":
		pinnedGuard := strings.TrimSpace(*pinGuardID)
		pinnedExit := strings.TrimSpace(*pinExitID)
		var c *qveil.ClientVPN
		var err error
		if *useStealth {
			if pinnedGuard != "" || pinnedExit != "" {
				log.Fatal("-pin-guard-id/-pin-exit-id are not supported with -stealth")
			}
			c, err = qveil.StartStealthClientSOCKS5(*listen, *guardAddr, *stealthSNI, *exitAddr, []byte(*stealthSecret), nil, *stealthInsecure)
		} else if *middleAddr != "" && *useQuic {
			c, err = qveil.StartClient3HopSOCKS5Quic(context.Background(), *listen, *guardAddr, *middleAddr, *exitAddr, qveil.ThreeHopOptions{
				PadCells:         *padCells,
				PinnedGuardIDHex: pinnedGuard,
				PinnedExitIDHex:  pinnedExit,
			})
		} else if *middleAddr != "" {
			c, err = qveil.StartClient3HopSOCKS5(*listen, *guardAddr, *middleAddr, *exitAddr, qveil.ThreeHopOptions{
				PadCells:         *padCells,
				PinnedGuardIDHex: pinnedGuard,
				PinnedExitIDHex:  pinnedExit,
			})
		} else if *useQuic {
			c, err = qveil.StartClientSOCKS5Quic(context.Background(), *listen, *guardAddr, *exitAddr, qveil.ClientCircuitOptions{
				PadCells:         *padCells,
				PinnedGuardIDHex: pinnedGuard,
				PinnedExitIDHex:  pinnedExit,
			})
		} else {
			c, err = qveil.StartClientSOCKS5WithOptions(*listen, *guardAddr, *exitAddr, qveil.ClientCircuitOptions{
				PadCells:         *padCells,
				PinnedGuardIDHex: pinnedGuard,
				PinnedExitIDHex:  pinnedExit,
			})
		}
		if err != nil {
			log.Fatalf("client start failed: %v", err)
		}
		defer c.Close()

		stopBg := make(chan struct{})
		defer close(stopBg)

		if *daitaInterval > 0 {
			c.InnerSession().StartDAITA(*daitaInterval, stopBg)
			c.OuterSession().StartDAITA(*daitaInterval, stopBg)
		}
		if *rekeyInterval > 0 {
			go func() {
				tk := time.NewTicker(*rekeyInterval)
				defer tk.Stop()
				for {
					select {
					case <-stopBg:
						return
					case <-tk.C:
						if err := c.TriggerRekey(); err != nil {
							log.Printf("SPQR rekey warning: %v", err)
						}
					}
				}
			}()
		}

		if *dnsListen != "" {
			dnsProxy, err := c.StartDNSProxy(*dnsListen, *dnsUpstream)
			if err != nil {
				log.Fatalf("DNS-over-Q-Veil start failed: %v", err)
			}
			defer dnsProxy.Close()
			fmt.Printf("qveild [dns] encrypted DNS-over-Q-Veil on udp://%s -> %s\n", dnsProxy.Addr, dnsProxy.UpstreamTCPDNS)
		}

		if *tunName != "" {
			dev, err := qveil.OpenOSTunDevice(*tunName, 1280)
			if err != nil {
				log.Fatalf("OS TUN device open failed: %v", err)
			}
			bridge := qveil.StartClientTUNBridge(dev, c)
			defer bridge.Close()
			fmt.Printf("qveild [tun] Layer-3 interface %s (MTU %d) attached to 2-hop Q-Veil (race-free batched)\n", dev.Name(), dev.MTU())
		}

		fmt.Printf("qveild [client] SOCKS5 on %s -> Guard(%s) -> Exit(%s) | id=%s | padCells=%v | rekey=%s | daita=%s\n",
			c.SOCKSAddr, *guardAddr, *exitAddr, c.Identity.IDHex[:16], *padCells, *rekeyInterval, *daitaInterval)
		<-sigCh

	case "auto":
		ac, err := qveil.AutoConnect(context.Background(), qveil.AutoConnectConfig{
			IssuerURL:               *issuerURL,
			PinnedAuthorityIDHex:    *authorityID,
			PaymentReceipt:          *receipt,
			PreferGuardJurisdiction: *preferGuard,
			PreferExitJurisdiction:  *preferExit,
			Hops:                    *hops,
			SOCKSListen:             *listen,
			DNSListen:               *dnsListen,
			DNSUpstream:             *dnsUpstream,
			PadCells:                *padCells,
			DAITAInterval:           *daitaInterval,
			RekeyInterval:           *rekeyInterval,
		})
		if err != nil {
			log.Fatalf("auto-connect failed: %v", err)
		}
		defer ac.Close()
		if *statusListen != "" {
			statusHandler := ac.StatusHandler()
			if wtSrv != nil {
				mux := http.NewServeMux()
				mux.HandleFunc(qveil.UFTWebTransportCertHashPath, func(w http.ResponseWriter, r *http.Request) {
					writeWebTransportCertHashHTTP(wtSrv, w, r)
				})
				mux.HandleFunc(qveil.UFTWebTransportAltCertHashPath, func(w http.ResponseWriter, r *http.Request) {
					writeWebTransportCertHashHTTP(wtSrv, w, r)
				})
				mux.HandleFunc("/uft/status", func(w http.ResponseWriter, r *http.Request) {
					writeWebTransportHealthHTTP(wtSrv, w, r)
				})
				mux.Handle("/", statusHandler)
				statusHandler = mux
			}
			go func() {
				log.Printf("qveild [status] telemetry on http://%s/status", *statusListen)
				_ = http.ListenAndServe(*statusListen, statusHandler)
			}()
		}
		if *tunName != "" && ac.VPN != nil {
			dev, err := qveil.OpenOSTunDevice(*tunName, 1280)
			if err != nil {
				log.Fatalf("OS TUN device open failed: %v", err)
			}
			bridge := qveil.StartClientTUNBridge(dev, ac.VPN)
			defer bridge.Close()
			fmt.Printf("qveild [tun] Layer-3 interface %s (MTU %d) attached to Auto Q-Veil (race-free batched)\n", dev.Name(), dev.MTU())
		}
		fmt.Printf("qveild [auto] SOCKS5=%s | %s(%s/AS%d) -> %s(%s/AS%d) | epoch=%s\n",
			ac.VPN.SOCKSAddr,
			ac.Guard.Region, ac.Guard.Jurisdiction, ac.Guard.ASN,
			ac.Exit.Region, ac.Exit.Jurisdiction, ac.Exit.ASN,
			ac.Epoch)
		<-sigCh

	case "rendezvous":
		rdv, err := qveil.StartRendezvousServer(*listen, *padCells)
		if err != nil {
			log.Fatalf("rendezvous start failed: %v", err)
		}
		defer rdv.Close()
		fmt.Printf("qveild [rendezvous] listening on %s | id=%s | padCells=%v\n", rdv.Listener.Addr(), rdv.Identity.IDHex[:16], *padCells)
		<-sigCh

	case "hidden":
		if *rendezvousAddr == "" || *backendAddr == "" {
			log.Fatal("hidden mode requires -rendezvous <host:port> and -backend <local-host:port>")
		}
		var svcID *qveil.ScopedIdentity
		if *identityKey != "" {
			var err error
			svcID, err = qveil.LoadOrCreateAuthorityKey(*identityKey, "hidden_service")
			if err != nil {
				log.Fatalf("load hidden service identity: %v", err)
			}
		}
		host, err := qveil.PublishHiddenService(*rendezvousAddr, *backendAddr, svcID, *padCells)
		if err != nil {
			log.Fatalf("publish hidden service failed: %v", err)
		}
		defer host.Close()
		fmt.Printf("qveild [hidden] published %s -> local %s via rendezvous %s (zero inbound ports!)\n",
			host.Address, *backendAddr, *rendezvousAddr)
		<-sigCh

	case "overlay":
		// Opt-in client-as-overlay-node P2P middle relay: blind-pass Sybil resistance,
		// strictly overlay-only (NEVER dials clearnet internet targets!).
		allowed := make(map[string]struct{})
		var mev *qveil.MultiEpochVoucherVerifier
		if *issuerURL != "" {
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Get(*issuerURL + "/v1/directory")
			if err != nil {
				log.Fatalf("overlay fetch directory failed: %v", err)
			}
			var sd qveil.SignedDirectory
			decErr := json.NewDecoder(resp.Body).Decode(&sd)
			_ = resp.Body.Close()
			if decErr != nil {
				log.Fatalf("overlay decode directory failed: %v", decErr)
			}
			pk, err := qveil.VerifyDirectory(&sd, *authorityID, time.Now())
			if err != nil {
				log.Fatalf("overlay verify directory failed: %v", err)
			}
			for _, rel := range sd.Payload.Relays {
				if rel.Addr != "" {
					allowed[rel.Addr] = struct{}{}
				}
			}
			if pk != nil {
				mev = qveil.NewMultiEpochVoucherVerifier()
				_ = mev.AddEpoch(sd.Payload.Epoch, pk)
			}
		}
		ov, err := qveil.StartOverlayNode(qveil.OverlayNodeConfig{
			ListenAddr:      *listen,
			PadCells:        *padCells,
			MultiEpoch:      mev,
			AllowedNextHops: allowed,
		})
		if err != nil {
			log.Fatalf("overlay node start failed: %v", err)
		}
		defer ov.Close()
		advAddr := *publicAddr
		if advAddr == "" {
			advAddr = ov.Listener.Addr().String()
		}
		writeDescriptor("middle", advAddr, ov.Identity)
		if *issuerURL != "" && *overlayVoucherFile != "" {
			if rawV, rErr := os.ReadFile(*overlayVoucherFile); rErr == nil {
				var v qveil.AccessVoucher
				if json.Unmarshal(rawV, &v) == nil {
					hb := qveil.StartOverlayAnnounceHeartbeat(*issuerURL, ov.Identity, advAddr, *jurisdiction, uint32(*asn), &v, 10*time.Minute)
					defer hb.Stop()
					fmt.Printf("qveild [overlay] autonomous /v1/overlay/announce heartbeat active -> %s\n", *issuerURL)
				}
			}
		}
		fmt.Printf("qveild [overlay] listening on %s | id=%s | allowedNextHops=%d | clearnetExit=FORBIDDEN\n",
			ov.Listener.Addr(), ov.Identity.IDHex[:16], len(allowed))
		<-sigCh

	case "mix":
		mx, err := qveil.StartMixNode(*listen, nil)
		if err != nil {
			log.Fatalf("mixnet node start failed: %v", err)
		}
		defer mx.Close()
		fmt.Printf("qveild [mix/pq-sphinx] listening on %s | nodeId=%s | wireSize=%dB\n",
			mx.Listener.Addr(), mx.Keys.NodeIDHex[:16], qveil.PQMixWireSize)
		<-sigCh

	default:
		fmt.Fprintf(os.Stderr, "Usage: qveild -mode <guard|middle|exit|overlay|client|auto|rendezvous|hidden|mix> [flags]\n")
		flag.PrintDefaults()
		os.Exit(2)
	}
}
