package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

const whisperUIContentSecurityPolicy = qveil.WhisperUIContentSecurityPolicy

func init() {
	// Android has no /etc/resolv.conf, so CGO_ENABLED=0 Go falls back to [::1]:53 (connection refused).
	// Wire a pure-Go DNS resolver (1.1.1.1:53 with 8.8.8.8:53 fallback) on Android or any Linux without /etc/resolv.conf.
	_, resolvErr := os.Stat("/etc/resolv.conf")
	if runtime.GOOS == "android" || (runtime.GOOS == "linux" && os.IsNotExist(resolvErr)) {
		net.DefaultResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 4 * time.Second}
				if c, err := d.DialContext(ctx, network, "1.1.1.1:53"); err == nil {
					return c, nil
				}
				return d.DialContext(ctx, network, "8.8.8.8:53")
			},
		}
	}
}

func openBrowser(rawURL string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", rawURL).Start()
	case "linux":
		_ = exec.Command("xdg-open", rawURL).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	}
}

func expandUserPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("path is empty")
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		if p == "~" {
			return home, nil
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHTTPURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	return u.Scheme == "http" && isLoopbackHost(u.Hostname())
}

func validateListenAddr(addr string, allowLAN bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid -listen address %q: %w", addr, err)
	}
	if !allowLAN && !isLoopbackHost(host) {
		return fmt.Errorf("refusing non-loopback bind %q without -allow-lan (fail-closed)", addr)
	}
	return nil
}

func loadOrCreateStorePassphrase(storePath, passphraseEnv string) (pass string, keyFile string, err error) {
	if envName := strings.TrimSpace(passphraseEnv); envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			if len(v) < 8 {
				return "", "", fmt.Errorf("%s must be at least 8 characters", envName)
			}
			return v, "", nil
		}
	}

	dir := filepath.Dir(storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create store dir %s: %w", dir, err)
	}
	keyPath := strings.TrimSuffix(storePath, filepath.Ext(storePath)) + ".key"
	if raw, readErr := os.ReadFile(keyPath); readErr == nil {
		existing := strings.TrimSpace(string(raw))
		if len(existing) < 8 {
			return "", "", fmt.Errorf("existing key file %s is too short (<8 chars)", keyPath)
		}
		return existing, keyPath, nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return "", "", fmt.Errorf("read key file %s: %w", keyPath, readErr)
	}

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("generate local store key: %w", err)
	}
	generated := hex.EncodeToString(buf[:])
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, readErr := os.ReadFile(keyPath)
			if readErr != nil {
				return "", "", fmt.Errorf("read key file %s: %w", keyPath, readErr)
			}
			existing := strings.TrimSpace(string(raw))
			if len(existing) < 8 {
				return "", "", fmt.Errorf("existing key file %s is too short (<8 chars)", keyPath)
			}
			return existing, keyPath, nil
		}
		return "", "", fmt.Errorf("create key file %s: %w", keyPath, err)
	}
	if _, err := io.WriteString(f, generated+"\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return "", "", fmt.Errorf("write key file %s: %w", keyPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(keyPath)
		return "", "", fmt.Errorf("close key file %s: %w", keyPath, err)
	}
	return generated, keyPath, nil
}

func maybeAttachExistingWallet(dc *qveil.DesktopController, dir string) {
	keyPath := filepath.Join(dir, "wallet.key")
	walPath := filepath.Join(dir, "wallet.enc.json")
	if rawKey, err := os.ReadFile(keyPath); err == nil {
		pass := strings.TrimSpace(string(rawKey))
		if len(pass) >= 16 {
			if _, statErr := os.Stat(walPath); statErr == nil {
				if wal, wErr := qveil.OpenDurableVoucherWallet(walPath, pass); wErr == nil {
					dc.AttachWallet(wal)
				}
			}
		}
	}
	cwPath := filepath.Join(dir, "blind_credits.json")
	if _, statErr := os.Stat(cwPath); statErr == nil {
		if cw, cErr := qveil.OpenDurableBlindCreditWallet(cwPath); cErr == nil {
			dc.AttachCreditWallet(cw, nil)
		}
	}
}

func buildHandler(svc *qveil.WhisperAppService, allowLAN bool) http.Handler {
	_ = whisperUIContentSecurityPolicy
	return svc.HandlerWithOptions(allowLAN)
}

func triggerAutoVPN(ctx context.Context, listenAddr, csrfToken string) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		log.Printf("[qveil-whisper] auto-vpn skipped: invalid listen addr %q: %v", listenAddr, err)
		return
	}
	targetHost := host
	if !isLoopbackHost(targetHost) {
		targetHost = "127.0.0.1"
	}
	endpoint := "http://" + net.JoinHostPort(targetHost, port) + "/api/connect"
	payload, _ := json.Marshal(map[string]any{
		"mode":        "auto",
		"padCells":    true,
		"socksListen": qveil.DefaultWhisperSOCKSListen,
	})
	reqCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		log.Printf("[qveil-whisper] auto-vpn request build failed: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-QVeil-Token", csrfToken)
	resp, err := (&http.Client{Timeout: 50 * time.Second}).Do(req)
	if err != nil {
		log.Printf("[qveil-whisper] auto-vpn connect failed: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		log.Printf("[qveil-whisper] auto-vpn connect rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		return
	}
	log.Printf("[qveil-whisper] Q-Veil VPN Shield auto-connected")
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9098", "HTTP listen address (loopback-only unless -allow-lan is set)")
	allowLAN := flag.Bool("allow-lan", false, "Allow binding -listen to a non-loopback address (Docker/homelab only)")
	relay := flag.String("relay", "https://vpn.tsotchke.net", "Q-Veil Whisper dead-drop mailbox relay URL")
	storeFlag := flag.String("store", "~/.config/qveil/whisper-store.enc", "Path to encrypted Argon2id + XChaCha20-Poly1305 Whisper store")
	passphraseEnv := flag.String("passphrase-env", "QVEIL_WHISPER_PASSPHRASE", "Environment variable holding the store passphrase (auto-generates 0600 local key file if unset)")
	authToken := flag.String("auth-token", "", "Local authentication token (defaults to QVEIL_WHISPER_TOKEN env var, else random 32-byte hex)")
	p2pListen := flag.String("p2p-listen", "", "Direct PQ P2P TCP listen address (defaults to QVEIL_WHISPER_P2P_LISTEN or 0.0.0.0:0 with loopback fallback)")
	p2pAdvertise := flag.String("p2p-advertise", "", "Optional advertised external P2P host:port (defaults to QVEIL_WHISPER_P2P_ADVERTISE)")
	upstreamSOCKS5 := flag.String("upstream-socks5", "", "Optional upstream SOCKS5 proxy for relay/sync traffic (defaults to QVEIL_UPSTREAM_SOCKS5)")
	noOpen := flag.Bool("no-open", false, "Do not automatically open the browser window")
	autoVPN := flag.Bool("auto-vpn", false, "Automatically connect Q-Veil VPN Shield on startup")
	flag.Parse()

	if err := validateListenAddr(*listen, *allowLAN); err != nil {
		log.Fatalf("[qveil-whisper] %v", err)
	}

	storePath, err := expandUserPath(*storeFlag)
	if err != nil {
		log.Fatalf("[qveil-whisper] invalid -store: %v", err)
	}
	passphrase, keyFile, err := loadOrCreateStorePassphrase(storePath, *passphraseEnv)
	if err != nil {
		log.Fatalf("[qveil-whisper] store passphrase error: %v", err)
	}
	store, err := qveil.OpenOrCreateWhisperStore(storePath, passphrase)
	if err != nil {
		log.Fatalf("[qveil-whisper] open encrypted store %s: %v", storePath, err)
	}

	dc := qveil.NewDesktopController()
	maybeAttachExistingWallet(dc, filepath.Dir(storePath))

	svc, err := qveil.NewWhisperAppService(qveil.WhisperServiceConfig{
		Controller:        dc,
		Store:             store,
		RelayURL:          *relay,
		AllowLoopbackHTTP: isLoopbackHTTPURL(*relay),
		AllowLAN:          *allowLAN,
		AuthToken:         *authToken,
		UpstreamSOCKS5:    *upstreamSOCKS5,
		P2PListenAddr:     *p2pListen,
		P2PAdvertiseAddr:  *p2pAdvertise,
		PollInterval:      15 * time.Second,
	})
	if err != nil {
		store.Close()
		_ = dc.Close()
		log.Fatalf("[qveil-whisper] init WhisperAppService: %v", err)
	}
	defer func() { _ = svc.Close() }()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("[qveil-whisper] listen %s: %v", *listen, err)
	}
	actualAddr := ln.Addr().String()
	appURL := "http://" + actualAddr

	srv := &http.Server{
		Addr:              actualAddr,
		Handler:           buildHandler(svc, *allowLAN),
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-sigCtx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = svc.Close()
	}()

	shortID := svc.Profile().Identity.IDHex
	if len(shortID) > 16 {
		shortID = shortID[:16]
	}
	scope := "loopback only"
	if *allowLAN {
		scope = "LAN/container bind enabled — API still enforces loopback Host header (use localhost/SSH tunnel)"
	}
	fmt.Printf("Q-Veil Whisper running at %s (%s)\n", appURL, scope)
	log.Printf("[qveil-whisper] id=%s relay=%s store=%s keyfile=%q", shortID, *relay, storePath, keyFile)

	if *allowLAN {
		log.Printf("[qveil-whisper] WARNING: -allow-lan is enabled; only use inside an isolated Docker/homelab network behind loopback/tunnel access")
	}

	if *autoVPN {
		go triggerAutoVPN(sigCtx, actualAddr, svc.AuthToken())
	}

	if !*noOpen {
		openBrowser(appURL + "/?token=" + url.QueryEscape(svc.AuthToken()))
	}

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[qveil-whisper] serve: %v", err)
	}
}
