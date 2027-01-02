package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

const personalVoucherEpoch = "personal:pro"

// nodeConfig persists BYO node settings alongside the 0600 ScopedIdentity & personal voucher key.
type nodeConfig struct {
	Mode                  string   `json:"mode"`
	Host                  string   `json:"host"`
	Port                  int      `json:"port"`
	WhisperPort           int      `json:"whisperPort"`
	Label                 string   `json:"label"`
	Roles                 []string `json:"roles"`
	IdentityIDHex         string   `json:"identityIdHex"`
	TLSFingerprintSHA256  string   `json:"tlsFingerprintSha256,omitempty"`
	PersonalVoucherEpoch  string   `json:"personalVoucherEpoch,omitempty"`
	PersonalVoucherPubDER string   `json:"personalVoucherPubDer,omitempty"`
	PersonalAccessToken   string   `json:"personalAccessToken,omitempty"`
	NodeURI               string   `json:"nodeUri"`
	Jurisdiction          string   `json:"jurisdiction,omitempty"`
	Region                string   `json:"region,omitempty"`
	ASN                   uint32   `json:"asn,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch sub {
	case "init":
		if err := runInit(os.Args[2:]); err != nil {
			log.Fatalf("qveil-node init failed: %v", err)
		}
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			log.Fatalf("qveil-node serve failed: %v", err)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `qveil-node — Unified BYO Q-Veil Server (Personal / Overlay / Bonded)

Usage:
  qveil-node init  [--personal] [--mode personal|overlay|bonded] --host <public-host> [--port 9102] [--whisper-port 8444] [--data-dir /data] [--label my-node]
  qveil-node serve [--mode personal|overlay|bonded] [--data-dir /data] [--listen :9102] [--exit-listen 127.0.0.1:9103] [--whisper-listen :8444] [--whisper-tls=true] [--health-listen 127.0.0.1:8445] [--rendezvous host:port] [--issuer URL] [--authority HEX] [--bond RECEIPT]
`)
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func envBoolOr(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func rolesForMode(mode string) []string {
	switch mode {
	case "overlay":
		return []string{"overlay", "whisper"}
	case "bonded":
		return []string{"guard", "exit"}
	default:
		return []string{"guard", "exit", "whisper", "drop"}
	}
}

func isStrictLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	// Reject IPv4-mapped IPv6 forms (e.g. ::ffff:127.0.0.1)
	if strings.Contains(h, ":") && ip.To4() != nil {
		return false
	}
	return ip.IsLoopback()
}

// resolvePersonalExitAddr guarantees personal-mode Exit relays bind STRICTLY to loopback
// (127.0.0.1:<port> or [::1]:<port>) so ONLY the co-located authenticated Guard can dial them.
func resolvePersonalExitAddr(guardListen, explicitExitListen string) (string, error) {
	if raw := strings.TrimSpace(explicitExitListen); raw != "" {
		host, portStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", fmt.Errorf("invalid personal --exit-listen %q: %w", raw, err)
		}
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("invalid personal exit port %q", portStr)
		}
		if host == "" || !isStrictLoopbackHost(host) {
			return "", fmt.Errorf("FAIL-CLOSED: personal mode Exit relay must bind strictly to loopback (e.g. 127.0.0.1:%d), refusing %q", port, raw)
		}
		return net.JoinHostPort(host, portStr), nil
	}
	exitPort := 9103
	if _, pStr, splitErr := net.SplitHostPort(guardListen); splitErr == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p < 65535 {
			exitPort = p + 1
		}
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(exitPort)), nil
}

func validateLoopbackHealthListen(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid --health-listen %q: %w", trimmed, err)
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid health port %q", portStr)
	}
	if host == "" || !isStrictLoopbackHost(host) {
		return "", fmt.Errorf("FAIL-CLOSED: --health-listen must bind strictly to loopback (got %q)", trimmed)
	}
	return net.JoinHostPort(host, portStr), nil
}

func generatePersonalAccessToken() (string, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func loadOrCreateNodeTLS(dataDir, host string) (tls.Certificate, string, error) {
	certPath := filepath.Join(dataDir, "whisper-tls.crt")
	keyPath := filepath.Join(dataDir, "whisper-tls.key")
	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, kErr := os.ReadFile(keyPath); kErr == nil {
			cert, pErr := tls.X509KeyPair(certPEM, keyPEM)
			if pErr == nil && len(cert.Certificate) > 0 {
				sum := sha256.Sum256(cert.Certificate[0])
				return cert, hex.EncodeToString(sum[:]), nil
			}
		}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"Q-Veil BYO Node"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else if host != "" {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:]), nil
}

func saveNodeConfig(dataDir string, cfg *nodeConfig) error {
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dataDir, "node-config.json")
	return os.WriteFile(cfgPath, append(cfgBytes, '\n'), 0o600)
}

func loadPersonalGuardAuth(dataDir string, cfg *nodeConfig) (*qveil.VoucherIssuer, *qveil.VoucherVerifier, *qveil.MultiEpochVoucherVerifier, error) {
	epoch := strings.TrimSpace(cfg.PersonalVoucherEpoch)
	if epoch == "" {
		epoch = personalVoucherEpoch
	}
	keyPath := filepath.Join(dataDir, "personal-voucher.key")
	issuer, err := qveil.LoadOrCreateIssuerRSAKey(keyPath, epoch, 2048)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load/create personal guard voucher key: %w", err)
	}
	pubDER, err := qveil.EncodeRSAPublicKeyDER(issuer.PublicKey())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode personal voucher pubkey: %w", err)
	}
	dirty := false
	if cfg.PersonalVoucherEpoch != epoch || cfg.PersonalVoucherPubDER != pubDER {
		cfg.PersonalVoucherEpoch = epoch
		cfg.PersonalVoucherPubDER = pubDER
		dirty = true
	}
	if !qveil.IsValidSHA256Hex(strings.ToLower(strings.TrimSpace(cfg.PersonalAccessToken))) {
		tok, tErr := generatePersonalAccessToken()
		if tErr != nil {
			return nil, nil, nil, fmt.Errorf("generate personal access token: %w", tErr)
		}
		cfg.PersonalAccessToken = tok
		dirty = true
	}
	if dirty {
		if err := saveNodeConfig(dataDir, cfg); err != nil {
			return nil, nil, nil, fmt.Errorf("persist personal node config: %w", err)
		}
	}

	vv, err := qveil.NewVoucherVerifier(epoch, issuer.PublicKey())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init personal voucher verifier: %w", err)
	}
	mev := qveil.NewMultiEpochVoucherVerifier()
	if err := mev.AddEpoch(epoch, issuer.PublicKey()); err != nil {
		return nil, nil, nil, fmt.Errorf("register personal epoch: %w", err)
	}
	walPath := filepath.Join(dataDir, "personal-nullifiers.wal")
	wal, err := qveil.OpenNullifierJournal(walPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open personal nullifier WAL: %w", err)
	}
	vv.AttachNullifierStore(wal)
	mev.AttachNullifierStore(wal)
	return issuer, vv, mev, nil
}

func initNodeState(dataDir, mode, host string, port, whisperPort int, label, jurisdiction, region string, asn uint32) (*qveil.ScopedIdentity, *nodeConfig, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create data-dir %s: %w", dataDir, err)
	}
	idPath := filepath.Join(dataDir, "identity.key")
	id, err := qveil.LoadOrCreateAuthorityKey(idPath, "byo_node_"+mode)
	if err != nil {
		return nil, nil, fmt.Errorf("load/create ScopedIdentity: %w", err)
	}
	_, tlsPinHex, err := loadOrCreateNodeTLS(dataDir, host)
	if err != nil {
		return nil, nil, fmt.Errorf("load/create node TLS cert: %w", err)
	}
	roles := rolesForMode(mode)
	if label == "" {
		label = "byo-" + host
	}

	var personalEpoch, personalPubDER, personalToken string
	if mode == "personal" {
		personalEpoch = personalVoucherEpoch
		personalIssuer, pErr := qveil.LoadOrCreateIssuerRSAKey(filepath.Join(dataDir, "personal-voucher.key"), personalEpoch, 2048)
		if pErr != nil {
			return nil, nil, fmt.Errorf("create personal guard voucher key: %w", pErr)
		}
		personalPubDER, pErr = qveil.EncodeRSAPublicKeyDER(personalIssuer.PublicKey())
		if pErr != nil {
			return nil, nil, fmt.Errorf("encode personal voucher pubkey: %w", pErr)
		}
		personalToken, pErr = generatePersonalAccessToken()
		if pErr != nil {
			return nil, nil, fmt.Errorf("generate personal access token: %w", pErr)
		}
	}

	entry := qveil.CustomServerEntry{
		Label:                label,
		Host:                 host,
		Port:                 port,
		WhisperPort:          whisperPort,
		IdentityIDHex:        id.IDHex,
		Roles:                roles,
		TLSFingerprintSHA256: tlsPinHex,
		PersonalAccessToken:  personalToken,
		Pinned:               true,
		Enabled:              true,
	}
	uri, err := qveil.FormatNodeURIWithOptions(entry, qveil.NodeURIOptions{AllowLoopback: true})
	if err != nil {
		return nil, nil, fmt.Errorf("format qveil-node URI: %w", err)
	}
	cfg := &nodeConfig{
		Mode:                  mode,
		Host:                  host,
		Port:                  port,
		WhisperPort:           whisperPort,
		Label:                 label,
		Roles:                 roles,
		IdentityIDHex:         id.IDHex,
		TLSFingerprintSHA256:  tlsPinHex,
		PersonalVoucherEpoch:  personalEpoch,
		PersonalVoucherPubDER: personalPubDER,
		PersonalAccessToken:   personalToken,
		NodeURI:               uri,
		Jurisdiction:          jurisdiction,
		Region:                region,
		ASN:                   asn,
	}
	if err := saveNodeConfig(dataDir, cfg); err != nil {
		return nil, nil, err
	}
	return id, cfg, nil
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	personal := fs.Bool("personal", false, "Initialize personal Guard/Exit + Whisper dead-drop node")
	mode := fs.String("mode", envOr("QVEIL_NODE_MODE", "personal"), "Node mode: personal | overlay | bonded")
	host := fs.String("host", envOr("QVEIL_PUBLIC_HOST", ""), "Public hostname or IP address for qveil-node:// URI")
	port := fs.Int("port", envIntOr("QVEIL_PORT", 9102), "Public Q-Veil tunnel port")
	whisperPort := fs.Int("whisper-port", envIntOr("QVEIL_WHISPER_PORT", 8444), "Whisper dead-drop HTTPS port")
	dataDir := fs.String("data-dir", envOr("QVEIL_DATA_DIR", "/data"), "Persistent state directory (0700)")
	label := fs.String("label", envOr("QVEIL_LABEL", ""), "Human-friendly server label")
	jurisdiction := fs.String("jurisdiction", envOr("QVEIL_JURISDICTION", "US"), "ISO jurisdiction code (bonded mode)")
	region := fs.String("region", envOr("QVEIL_REGION", "self-hosted"), "Region tag (bonded mode)")
	asn := fs.Uint("asn", uint(envIntOr("QVEIL_ASN", 64512)), "Operator ASN (bonded mode)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	effectiveMode := strings.ToLower(strings.TrimSpace(*mode))
	if *personal {
		effectiveMode = "personal"
	}
	if strings.TrimSpace(*host) == "" {
		return fmt.Errorf("--host <public-host> is required")
	}
	id, cfg, err := initNodeState(*dataDir, effectiveMode, strings.TrimSpace(*host), *port, *whisperPort, strings.TrimSpace(*label), *jurisdiction, *region, uint32(*asn))
	if err != nil {
		return err
	}

	fmt.Println("========================================================================")
	fmt.Printf("  Q-VEIL BYO NODE INITIALIZED (%s)\n", strings.ToUpper(cfg.Mode))
	fmt.Println("========================================================================")
	fmt.Printf("  Data Dir       : %s\n", *dataDir)
	fmt.Printf("  PQ Identity ID : %s\n", id.IDHex)
	fmt.Printf("  TLS Leaf Pin   : %s\n", cfg.TLSFingerprintSHA256)
	fmt.Printf("  Roles          : %s\n", strings.Join(cfg.Roles, ", "))
	if cfg.Mode == "personal" {
		fmt.Printf("  Guard Auth     : PERSONAL RFC 9474 VOUCHER (%s, open-relay DISABLED)\n", cfg.PersonalVoucherEpoch)
		fmt.Printf("  Exit Binding   : 127.0.0.1:%d (loopback-only)\n", cfg.Port+1)
	}
	fmt.Println("------------------------------------------------------------------------")
	fmt.Println("  Copyable Node Invite URI (paste in Q-Veil Desktop, TUI, or Android):")
	fmt.Printf("\n  %s\n\n", cfg.NodeURI)
	printTerminalInviteMatrix(cfg.NodeURI)
	fmt.Println("------------------------------------------------------------------------")
	fmt.Printf("  Next step:\n    qveil-node serve --mode %s --data-dir %s\n", cfg.Mode, *dataDir)
	fmt.Println("========================================================================")
	return nil
}

// printTerminalInviteMatrix renders a deterministic compact Unicode half-block visual
// fingerprint card for the node URI in terminal output (zero external QR dependencies).
func printTerminalInviteMatrix(uri string) {
	sum := sha256.Sum256([]byte("qveil-node-card:" + uri))
	const size = 14
	grid := make([][]bool, size)
	for r := 0; r < size; r++ {
		grid[r] = make([]bool, size)
		for c := 0; c < size; c++ {
			// Standard-style finder corners for crisp terminal badge recognition.
			inCorner := (r < 4 && c < 4) || (r < 4 && c >= size-4) || (r >= size-4 && c < 4)
			if inCorner {
				lr, lc := r, c
				if lr >= size-4 {
					lr -= size - 4
				}
				if lc >= size-4 {
					lc -= size - 4
				}
				grid[r][c] = lr == 0 || lr == 3 || lc == 0 || lc == 3 || (lr == 1 && lc == 1) || (lr == 2 && lc == 2)
			} else {
				idx := (r*size + c) % (len(sum) * 8)
				grid[r][c] = (sum[idx/8]>>(uint(idx)%8))&1 == 1
			}
		}
	}
	fmt.Println("  Node Fingerprint Badge:")
	for r := 0; r < size; r += 2 {
		var line strings.Builder
		line.WriteString("    ")
		for c := 0; c < size; c++ {
			top := grid[r][c]
			bot := r+1 < size && grid[r+1][c]
			switch {
			case top && bot:
				line.WriteRune('█')
			case top && !bot:
				line.WriteRune('▀')
			case !top && bot:
				line.WriteRune('▄')
			default:
				line.WriteRune(' ')
			}
		}
		fmt.Println(line.String())
	}
}

func requirePersonalBearer(expectedToken string, r *http.Request) bool {
	if expectedToken == "" {
		return false
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return false
	}
	supplied := strings.TrimSpace(auth[7:])
	return len(supplied) == len(expectedToken) &&
		subtle.ConstantTimeCompare([]byte(supplied), []byte(expectedToken)) == 1
}

func registerPersonalMintHandlers(mux *http.ServeMux, issuer *qveil.VoucherIssuer, pubDER, accessToken string) {
	mux.HandleFunc("/v1/personal/pubkey", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requirePersonalBearer(accessToken, r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"epoch":         issuer.Epoch,
			"voucherPubDer": pubDER,
		})
	})
	mux.HandleFunc("/v1/personal/mint", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requirePersonalBearer(accessToken, r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			BlindedMessages []string `json:"blindedMessages"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if len(req.BlindedMessages) == 0 || len(req.BlindedMessages) > 30 {
			http.Error(w, "blindedMessages count must be 1..30", http.StatusBadRequest)
			return
		}
		sigs := make([]string, 0, len(req.BlindedMessages))
		for _, bmB64 := range req.BlindedMessages {
			bm, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(bmB64))
			if decErr != nil {
				http.Error(w, "invalid base64 blinded message", http.StatusBadRequest)
				return
			}
			sig, sErr := issuer.BlindSign(bm)
			if sErr != nil {
				http.Error(w, "blind-sign failed: "+sErr.Error(), http.StatusBadRequest)
				return
			}
			sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"epoch":             issuer.Epoch,
			"blindedSignatures": sigs,
		})
	})
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	mode := fs.String("mode", envOr("QVEIL_NODE_MODE", "personal"), "Serve mode: personal | overlay | bonded")
	dataDir := fs.String("data-dir", envOr("QVEIL_DATA_DIR", "/data"), "Persistent state directory")
	listenAddr := fs.String("listen", envOr("QVEIL_LISTEN", ""), "Primary tunnel listen host:port (defaults to :9102 or config port)")
	exitListenAddr := fs.String("exit-listen", envOr("QVEIL_EXIT_LISTEN", ""), "Personal Exit listen host:port (MUST be loopback; defaults to 127.0.0.1:<port+1>)")
	whisperListen := fs.String("whisper-listen", envOr("QVEIL_WHISPER_LISTEN", ""), "Whisper dead-drop HTTPS listen host:port (defaults to :8444 or config whisperPort)")
	whisperTLS := fs.Bool("whisper-tls", envBoolOr("QVEIL_WHISPER_TLS", true), "Serve Whisper dead-drop over self-signed pinned TLS 1.3 (default: true)")
	healthListen := fs.String("health-listen", envOr("QVEIL_HEALTH_LISTEN", "127.0.0.1:8445"), "Loopback-only HTTP /healthz listen address")
	publicHost := fs.String("host", envOr("QVEIL_PUBLIC_HOST", "127.0.0.1"), "Public host used if auto-initializing state")
	rendezvousAddr := fs.String("rendezvous", envOr("QVEIL_RENDEZVOUS", ""), "Optional Q-Veil rendezvous relay host:port to publish <.qveil> hidden service")
	issuerURL := fs.String("issuer", envOr("QVEIL_ISSUER_URL", ""), "Issuer base URL (overlay directory sync or bonded registration + voucher verification)")
	authorityID := fs.String("authority", envOr("QVEIL_AUTHORITY_ID", ""), "Pinned 64-hex Directory Authority ID (required for --mode bonded)")
	bondReceipt := fs.String("bond", envOr("QVEIL_BOND_RECEIPT", ""), "Locked $TSOTCHKE DePIN relay bond receipt (required for --mode bonded)")
	bondedRole := fs.String("role", envOr("QVEIL_BONDED_ROLE", "guard"), "Relay role for bonded mode: guard | exit | middle")
	jurisdiction := fs.String("jurisdiction", envOr("QVEIL_JURISDICTION", "US"), "Jurisdiction ISO code for bonded registration")
	region := fs.String("region", envOr("QVEIL_REGION", "self-hosted"), "Region tag for bonded registration")
	asn := fs.Uint("asn", uint(envIntOr("QVEIL_ASN", 64512)), "Operator ASN for bonded registration")
	padCells := fs.Bool("pad-cells", true, "Enable uniform cell padding")
	if err := fs.Parse(args); err != nil {
		return err
	}

	effectiveMode := strings.ToLower(strings.TrimSpace(*mode))
	cfgPath := filepath.Join(*dataDir, "node-config.json")
	var cfg nodeConfig
	var id *qveil.ScopedIdentity
	if raw, err := os.ReadFile(cfgPath); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("parse %s: %w", cfgPath, err)
		}
		if effectiveMode == "" {
			effectiveMode = cfg.Mode
		}
		id, err = qveil.LoadOrCreateAuthorityKey(filepath.Join(*dataDir, "identity.key"), "byo_node_"+effectiveMode)
		if err != nil {
			return err
		}
	} else {
		var initErr error
		var autoCfg *nodeConfig
		id, autoCfg, initErr = initNodeState(*dataDir, effectiveMode, *publicHost, 9102, 8444, envOr("QVEIL_LABEL", ""), *jurisdiction, *region, uint32(*asn))
		if initErr != nil {
			return initErr
		}
		cfg = *autoCfg
	}

	tListen := strings.TrimSpace(*listenAddr)
	if tListen == "" {
		port := cfg.Port
		if port <= 0 {
			port = 9102
		}
		tListen = fmt.Sprintf(":%d", port)
	}
	wListen := strings.TrimSpace(*whisperListen)
	if wListen == "" {
		wp := cfg.WhisperPort
		if wp <= 0 {
			wp = 8444
		}
		wListen = fmt.Sprintf(":%d", wp)
	}
	safeHealthAddr, err := validateLoopbackHealthListen(*healthListen)
	if err != nil {
		return err
	}

	var closers []func()
	addCloser := func(fn func()) { closers = append(closers, fn) }
	defer func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}()

	// Safe non-secret healthz handler (NEVER leaks PersonalAccessToken or tokenized nodeUri).
	healthHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":            true,
			"mode":          effectiveMode,
			"identityIdHex": id.IDHex,
			"whisperTls":    *whisperTLS,
		})
	})

	// Shared Whisper dead-drop + optional personal authenticated minting HTTP/HTTPS server.
	mux := http.NewServeMux()
	mux.Handle("/healthz", healthHandler)

	switch effectiveMode {
	case "personal":
		// H7: Personal Exit MUST bind strictly to loopback so ONLY the local authenticated Guard can dial it.
		eAddr, err := resolvePersonalExitAddr(tListen, *exitListenAddr)
		if err != nil {
			return err
		}
		// H7: Personal Guard MUST require authentication (local personal RFC 9474 voucher verifier, NEVER nil!).
		personalIssuer, personalVV, personalMEV, err := loadPersonalGuardAuth(*dataDir, &cfg)
		if err != nil {
			return err
		}
		guardSrv, err := qveil.StartGuardWithMultiEpochVerifier(tListen, *padCells, personalVV, personalMEV, id)
		if err != nil {
			return fmt.Errorf("start personal guard on %s: %w", tListen, err)
		}
		addCloser(func() { _ = guardSrv.Close() })

		exitSrv, err := qveil.StartExitWithIdentity(eAddr, qveil.ExitPolicy{BlockSMTPPort25: true, AllowLoopback: false}, *padCells, id)
		if err != nil {
			return fmt.Errorf("start personal exit on %s: %w", eAddr, err)
		}
		addCloser(func() { _ = exitSrv.Close() })

		dd := qveil.NewWhisperDeadDropServer(0)
		ddh := dd.Handler()
		mux.Handle("/v1/whisper/drop/", ddh)
		mux.Handle("/v1/whisper/fetch/", ddh)
		registerPersonalMintHandlers(mux, personalIssuer, cfg.PersonalVoucherPubDER, cfg.PersonalAccessToken)

		log.Printf("qveil-node [personal] guard=%s (auth=personal-voucher) exit=%s (loopback-only) whisper=%s (tls=%v) id=%s",
			guardSrv.Listener.Addr(), exitSrv.Listener.Addr(), wListen, *whisperTLS, id.IDHex[:16])

	case "overlay":
		allowed := make(map[string]struct{})
		var mev *qveil.MultiEpochVoucherVerifier
		if strings.TrimSpace(*issuerURL) != "" {
			authHex := strings.ToLower(strings.TrimSpace(*authorityID))
			if authHex == "" {
				authHex = qveil.DefaultSubscriptionAuthorityHex
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			sd, loadedMEV, _, err := qveil.FetchAndBuildMultiEpochVerifier(ctx, nil, strings.TrimRight(*issuerURL, "/"), authHex)
			cancel()
			if err != nil {
				log.Printf("qveil-node [overlay] warning: could not sync verified directory (%v); continuing with empty next-hop allowlist", err)
			} else {
				for _, rel := range sd.Payload.Relays {
					if rel.Addr != "" {
						allowed[rel.Addr] = struct{}{}
					}
				}
				mev = loadedMEV
			}
		}
		ov, err := qveil.StartOverlayNode(qveil.OverlayNodeConfig{
			ListenAddr:      tListen,
			PadCells:        *padCells,
			MultiEpoch:      mev,
			AllowedNextHops: allowed,
		})
		if err != nil {
			return fmt.Errorf("start overlay node on %s: %w", tListen, err)
		}
		addCloser(func() { _ = ov.Close() })
		log.Printf("qveil-node [overlay] listen=%s id=%s allowedNextHops=%d clearnetExit=FORBIDDEN (%v)",
			ov.Listener.Addr(), ov.Identity.IDHex[:16], len(allowed), qveil.ErrClearnetExitForbidden)

	case "bonded":
		issuer := strings.TrimRight(strings.TrimSpace(*issuerURL), "/")
		authHex := strings.ToLower(strings.TrimSpace(*authorityID))
		bond := strings.TrimSpace(*bondReceipt)
		if issuer == "" {
			return errors.New("FAIL-CLOSED: bonded mode requires --issuer or QVEIL_ISSUER_URL")
		}
		if !qveil.IsValidSHA256Hex(authHex) {
			return errors.New("FAIL-CLOSED: bonded mode requires --authority <64-hex> or QVEIL_AUTHORITY_ID")
		}
		if bond == "" {
			return errors.New("FAIL-CLOSED: bonded mode requires --bond <receipt> or QVEIL_BOND_RECEIPT")
		}

		// H7: Fetch & cryptographically verify the issuer directory BEFORE accepting ANY traffic!
		// Fail closed if directory fetch or Ed25519 + SLH-DSA + ML-DSA-87 verification fails.
		dirCtx, dirCancel := context.WithTimeout(context.Background(), 15*time.Second)
		sd, mev, baseVV, err := qveil.FetchAndBuildMultiEpochVerifier(dirCtx, nil, issuer, authHex)
		dirCancel()
		if err != nil {
			return fmt.Errorf("FAIL-CLOSED bonded startup: %w", err)
		}
		walPath := filepath.Join(*dataDir, "bonded-nullifiers.wal")
		wal, err := qveil.OpenNullifierJournal(walPath)
		if err != nil {
			return fmt.Errorf("FAIL-CLOSED bonded startup: open nullifier WAL: %w", err)
		}
		mev.AttachNullifierStore(wal)
		if baseVV != nil {
			baseVV.AttachNullifierStore(wal)
		}

		role := strings.ToLower(strings.TrimSpace(*bondedRole))
		var boundAddr string
		switch role {
		case "exit":
			exitSrv, err := qveil.StartExitWithIdentity(tListen, qveil.ExitPolicy{BlockSMTPPort25: true, AllowLoopback: false}, *padCells, id)
			if err != nil {
				return fmt.Errorf("start bonded exit: %w", err)
			}
			addCloser(func() { _ = exitSrv.Close() })
			boundAddr = exitSrv.Listener.Addr().String()
		default:
			role = "guard"
			// Attach verified MultiEpochVoucherVerifier + base VoucherVerifier BEFORE serving any traffic!
			guardSrv, err := qveil.StartGuardWithMultiEpochVerifier(tListen, *padCells, baseVV, mev, id)
			if err != nil {
				return fmt.Errorf("start bonded guard: %w", err)
			}
			addCloser(func() { _ = guardSrv.Close() })
			boundAddr = guardSrv.Listener.Addr().String()

			// Periodic background refresh of signed tier/epoch keys so epoch rollovers stay zero-downtime.
			refreshStop := make(chan struct{})
			addCloser(func() { close(refreshStop) })
			go func() {
				tk := time.NewTicker(5 * time.Minute)
				defer tk.Stop()
				for {
					select {
					case <-refreshStop:
						return
					case <-tk.C:
						rCtx, rCancel := context.WithTimeout(context.Background(), 10*time.Second)
						latestSD, _, _, rErr := qveil.FetchAndBuildMultiEpochVerifier(rCtx, nil, issuer, authHex)
						rCancel()
						if rErr != nil || latestSD == nil {
							continue
						}
						if latestSD.Payload.IssuerRSAPubDER != "" {
							if pk, pErr := qveil.ParseRSAPublicKeyPEMOrDER(latestSD.Payload.IssuerRSAPubDER); pErr == nil {
								_ = mev.AddEpoch(latestSD.Payload.Epoch, pk)
							}
						}
						for rawTag, derB64 := range latestSD.Payload.TierRSAPubDER {
							if pk, pErr := qveil.ParseRSAPublicKeyPEMOrDER(derB64); pErr == nil {
								ep := rawTag
								if !strings.Contains(rawTag, ":") {
									ep = qveil.FormatTierEpoch(latestSD.Payload.Epoch, rawTag)
								}
								_ = mev.AddEpoch(ep, pk)
							}
						}
					}
				}
			}()
		}
		pubAddr := boundAddr
		if cfg.Host != "" && cfg.Port > 0 {
			pubAddr = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		}
		desc := qveil.RelayDescriptor{
			Role:         role,
			Addr:         pubAddr,
			Region:       *region,
			Jurisdiction: *jurisdiction,
			ASN:          uint32(*asn),
			Identity:     id.Public(),
		}
		if err := qveil.SignRelayDescriptor(&desc, id); err != nil {
			return fmt.Errorf("sign relay descriptor: %w", err)
		}
		if err := registerBondedRelay(context.Background(), issuer, bond, desc); err != nil {
			return fmt.Errorf("register bonded relay with %s: %w", issuer, err)
		}
		log.Printf("qveil-node [bonded] registered %s relay %s (id=%s, epoch=%s, signedTierKeys=%d) at %s",
			role, pubAddr, id.IDHex[:16], sd.Payload.Epoch, len(sd.Payload.TierRSAPubDER), issuer)

	default:
		return fmt.Errorf("unsupported mode %q (want personal | overlay | bonded)", effectiveMode)
	}

	httpSrv := &http.Server{
		Addr:              wListen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	wLn, err := net.Listen("tcp", wListen)
	if err != nil {
		return fmt.Errorf("listen whisper/health on %s: %w", wListen, err)
	}
	if *whisperTLS {
		cert, _, cErr := loadOrCreateNodeTLS(*dataDir, cfg.Host)
		if cErr != nil {
			_ = wLn.Close()
			return cErr
		}
		wLn = tls.NewListener(wLn, &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		})
	}
	go func() {
		if err := httpSrv.Serve(wLn); err != nil && err != http.ErrServerClosed {
			log.Printf("qveil-node Whisper HTTP/HTTPS error: %v", err)
		}
	}()
	addCloser(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
	})

	// Dedicated loopback-only HTTP /healthz server so container healthchecks work cleanly
	// while the public Whisper dead-drop listener runs with TLS 1.3 enabled by default!
	if safeHealthAddr != "" {
		hMux := http.NewServeMux()
		hMux.Handle("/healthz", healthHandler)
		hSrv := &http.Server{
			Addr:              safeHealthAddr,
			Handler:           hMux,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
		hLn, hErr := net.Listen("tcp", safeHealthAddr)
		if hErr != nil {
			return fmt.Errorf("listen loopback health on %s: %w", safeHealthAddr, hErr)
		}
		go func() {
			if err := hSrv.Serve(hLn); err != nil && err != http.ErrServerClosed {
				log.Printf("qveil-node health HTTP error: %v", err)
			}
		}()
		addCloser(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = hSrv.Shutdown(shutCtx)
			cancel()
		})
	}

	if rdv := strings.TrimSpace(*rendezvousAddr); rdv != "" {
		hs, hsErr := qveil.PublishHiddenService(rdv, wLn.Addr().String(), id, *padCells)
		if hsErr != nil {
			log.Printf("qveil-node warning: hidden-service publish via %s failed: %v", rdv, hsErr)
		} else {
			addCloser(func() { _ = hs.Close() })
			log.Printf("qveil-node [hidden-service] published %s -> %s via %s", hs.Address, wLn.Addr().String(), rdv)
		}
	}

	fmt.Printf("qveil-node ready | mode=%s | whisperTls=%v | uri=%s\n", effectiveMode, *whisperTLS, cfg.NodeURI)
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("qveil-node shutting down cleanly")
	return nil
}

func registerBondedRelay(ctx context.Context, issuerURL, bondReceipt string, desc qveil.RelayDescriptor) error {
	payload, err := json.Marshal(map[string]any{
		"bondReceipt": bondReceipt,
		"relay":       desc,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(issuerURL, "/")+"/v1/relays/register", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
