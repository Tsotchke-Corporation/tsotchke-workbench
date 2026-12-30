package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

type meshPeerCtxKey struct{}

var strippedPrivacyHeaders = []string{
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Real-IP",
	"X-Client-IP",
	"X-Cluster-Client-IP",
	"CF-Connecting-IP",
	"True-Client-IP",
	"Forwarded",
	"Via",
	"Proxy-Authorization",
	"Cookie",
	"User-Agent",
	"Origin",
	"Referer",
	"X-QVeil-PQ-Session",
	"X-QVeil-Mesh-Peer",
}

type tunnelMetrics struct {
	mode        string
	meshAddress string
	meshName    string
	privacyMode string
	padCells    bool
	openaiMode  bool

	activeConnections atomic.Int64
	totalConnections  atomic.Uint64
	dialFailures      atomic.Uint64
	bytesIn           atomic.Uint64
	bytesOut          atomic.Uint64
	inferenceRequests atomic.Uint64
	inferenceErrors   atomic.Uint64
}

func (m *tunnelMetrics) snapshot() map[string]any {
	return map[string]any{
		"ok":                true,
		"service":           "qveil-mesh",
		"mode":              m.mode,
		"meshAddress":       m.meshAddress,
		"meshName":          m.meshName,
		"privacyMode":       m.privacyMode,
		"padCells":          m.padCells,
		"openaiMode":        m.openaiMode,
		"activeConnections": m.activeConnections.Load(),
		"totalConnections":  m.totalConnections.Load(),
		"dialFailures":      m.dialFailures.Load(),
		"bytesIn":           m.bytesIn.Load(),
		"bytesOut":          m.bytesOut.Load(),
		"inferenceRequests": m.inferenceRequests.Load(),
		"inferenceErrors":   m.inferenceErrors.Load(),
	}
}

func main() {
	if len(os.Args) < 2 {
		printUsageAndExit()
	}
	switch os.Args[1] {
	case "expose":
		runExpose(os.Args[2:])
	case "connect":
		runConnect(os.Args[2:])
	case "uft-demo", "stream-weights":
		runUFTDemo(os.Args[2:])
	case "puc-demo":
		runPUCDemo(os.Args[2:])
	default:
		printUsageAndExit()
	}
}

func printUsageAndExit() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  qveil-mesh expose -rendezvous <addr> -backend 127.0.0.1:8000 [-allow <idHex1,idHex2>] [-mesh <name>] [-socks <addr>] [-identity-key <path>] [-openai-mode=false] [-dial-timeout 10s] [-metrics-listen 127.0.0.1:9099] [-pad-cells=true]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh connect -rendezvous <addr> -target <idHex>.qveil -listen 127.0.0.1:16667 [-mesh <name>] [-socks <addr>] [-identity-key <path>] [-dial-timeout 20s] [-metrics-listen 127.0.0.1:9098] [-pad-cells=true]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh uft-demo [-bytes 524288] [-members 5] [-model georefine-puc-shard]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh stream-weights [-bytes 524288] [-members 5] [-model georefine-puc-shard]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh puc-demo [-units 120] [-rate 25] [-max-reward 10000] [-class georefine_quant|inference_verify|quantum_sim|merkle_relay]")
	os.Exit(2)
}

func validateLoopbackAddr(flagName, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s address %q: %w", flagName, addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("FAIL-CLOSED: %s must bind strictly to loopback (127.0.0.1 or ::1), got %q", flagName, addr)
	}
	return nil
}

func buildMeshConfig(rendezvous, meshName, socks string, allowList []string, identity *qveil.ScopedIdentity, padCells bool) qveil.MeshConfig {
	cfg := qveil.MeshConfig{
		Identity:       identity,
		MeshName:       meshName,
		RendezvousAddr: rendezvous,
		AllowedPeers:   allowList,
		PadCells:       padCells,
	}
	if strings.TrimSpace(socks) != "" {
		cfg.PrivacyMode = qveil.MeshModeOnionRendezvous
		cfg.Dialer = qveil.NewSOCKS5Dialer(strings.TrimSpace(socks))
	}
	return cfg
}

func parseAllowList(raw string) []string {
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

func loadOptionalIdentity(keyPath, role string) (*qveil.ScopedIdentity, error) {
	trimmed := strings.TrimSpace(keyPath)
	if trimmed == "" {
		return nil, nil
	}
	return qveil.LoadOrCreateAuthorityKey(trimmed, role)
}

func startLoopbackMetricsServer(listenAddr string, metrics *tunnelMetrics) (*http.Server, error) {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return nil, nil
	}
	if err := validateLoopbackAddr("-metrics-listen", trimmed); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", trimmed)
	if err != nil {
		return nil, fmt.Errorf("listen metrics %s: %w", trimmed, err)
	}
	mux := http.NewServeMux()
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metrics.snapshot())
	}
	mux.HandleFunc("/metrics", handler)
	mux.HandleFunc("/healthz", handler)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics server error: %v", err)
		}
	}()
	log.Printf("qveil-mesh metrics listening on http://%s/metrics", ln.Addr().String())
	return srv, nil
}

func isAllowedOpenAIPath(rawPath string) bool {
	if strings.Contains(rawPath, "..") {
		return false
	}
	clean := path.Clean("/" + rawPath)
	switch clean {
	case "/v1/chat/completions", "/v1/completions", "/v1/models", "/healthz":
		return true
	default:
		return false
	}
}

func buildOpenAIInferenceHandler(backendAddr string, dialTimeout time.Duration, metrics *tunnelMetrics) (http.Handler, error) {
	targetURL := &url.URL{
		Scheme: "http",
		Host:   backendAddr,
	}
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 120 * time.Second,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = transport
	proxy.FlushInterval = -1 // Stream SSE chunks immediately with zero buffering delay.
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		for _, hdr := range strippedPrivacyHeaders {
			req.Header.Del(hdr)
		}
		// Prevent Go's httputil.ReverseProxy from re-adding X-Forwarded-For after Director returns.
		req.Header["X-Forwarded-For"] = nil
		if peerID, ok := req.Context().Value(meshPeerCtxKey{}).(string); ok && peerID != "" {
			req.Header.Set("X-QVeil-PQ-Session", peerID)
		}
		req.Header.Set("X-QVeil-Mesh-Encrypted", "true")
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		metrics.dialFailures.Add(1)
		metrics.inferenceErrors.Add(1)
		// Never log prompts or request payloads; only log sanitized path + error class.
		log.Printf("qveil-mesh openai backend error path=%s err=%v", path.Clean("/"+r.URL.Path), err)
		http.Error(w, "upstream inference backend unavailable", http.StatusBadGateway)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedOpenAIPath(r.URL.Path) {
			metrics.inferenceErrors.Add(1)
			http.Error(w, "forbidden path: only OpenAI-compatible inference endpoints are exposed", http.StatusForbidden)
			return
		}
		metrics.inferenceRequests.Add(1)
		proxy.ServeHTTP(w, r)
	}), nil
}

func runExpose(args []string) {
	fs := flag.NewFlagSet("expose", flag.ExitOnError)
	rendezvous := fs.String("rendezvous", "", "Rendezvous relay host:port")
	backend := fs.String("backend", "", "Local backend TCP address to expose (e.g. 127.0.0.1:8000)")
	allow := fs.String("allow", "", "Optional comma-separated private-mesh ACL of 64-hex peer IDs")
	meshName := fs.String("mesh", "", "Optional human-readable mesh namespace")
	socks := fs.String("socks", "", "Optional local Q-Veil SOCKS5 proxy for onion rendezvous mode")
	identityKey := fs.String("identity-key", "", "Optional path to persist 0600 Triple-Family PQ node identity")
	openaiMode := fs.Bool("openai-mode", false, "Enable OpenAI-compatible privacy-stripping HTTP reverse proxy mode (/v1/chat/completions, /v1/completions, /v1/models)")
	dialTimeout := fs.Duration("dial-timeout", 10*time.Second, "Timeout for dialing local backend")
	metricsListen := fs.String("metrics-listen", "", "Optional loopback-only HTTP address for /metrics and /healthz (e.g. 127.0.0.1:9099)")
	padCells := fs.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse flags: %v", err)
	}

	if strings.TrimSpace(*rendezvous) == "" || strings.TrimSpace(*backend) == "" {
		log.Fatal("usage: qveil-mesh expose -rendezvous <addr> -backend 127.0.0.1:8000 [-allow <idHex1,idHex2>]")
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(*rendezvous)); err != nil {
		log.Fatalf("invalid -rendezvous address %q: %v", *rendezvous, err)
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(*backend)); err != nil {
		log.Fatalf("invalid -backend address %q: %v", *backend, err)
	}
	if *dialTimeout <= 0 {
		log.Fatalf("invalid -dial-timeout %v: must be positive", *dialTimeout)
	}

	idRole := "mesh_node"
	if strings.TrimSpace(*meshName) != "" {
		idRole = "mesh_node:" + strings.TrimSpace(*meshName)
	}
	identity, err := loadOptionalIdentity(*identityKey, idRole)
	if err != nil {
		log.Fatalf("load identity key: %v", err)
	}

	allowList := parseAllowList(*allow)
	node, err := qveil.NewMeshNode(buildMeshConfig(strings.TrimSpace(*rendezvous), *meshName, *socks, allowList, identity, *padCells))
	if err != nil {
		log.Fatalf("init mesh node: %v", err)
	}
	defer node.Close()

	ln, err := node.Listen()
	if err != nil {
		log.Fatalf("mesh listen: %v", err)
	}
	defer ln.Close()

	metrics := &tunnelMetrics{
		mode:        "expose",
		meshAddress: node.Address(),
		meshName:    node.MeshName(),
		privacyMode: node.PrivacyMode().String(),
		padCells:    *padCells,
		openaiMode:  *openaiMode,
	}
	metricsSrv, err := startLoopbackMetricsServer(*metricsListen, metrics)
	if err != nil {
		log.Fatalf("start metrics server: %v", err)
	}
	defer func() {
		if metricsSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = metricsSrv.Shutdown(shutCtx)
		}
	}()

	log.Printf("qveil-mesh expose address=%s backend=%s rendezvous=%s mesh=%q mode=%s acl=%d padCells=%v openaiMode=%v",
		node.Address(), *backend, *rendezvous, node.MeshName(), node.PrivacyMode(), len(allowList), *padCells, *openaiMode)

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	if *openaiMode {
		handler, err := buildOpenAIInferenceHandler(strings.TrimSpace(*backend), *dialTimeout, metrics)
		if err != nil {
			log.Fatalf("init OpenAI inference handler: %v", err)
		}
		httpSrv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			ConnContext: func(base context.Context, c net.Conn) context.Context {
				if mc, ok := c.(*qveil.MeshConn); ok {
					return context.WithValue(base, meshPeerCtxKey{}, mc.RemotePeerID())
				}
				return base
			},
			ConnState: func(_ net.Conn, st http.ConnState) {
				switch st {
				case http.StateNew:
					metrics.totalConnections.Add(1)
					metrics.activeConnections.Add(1)
				case http.StateHijacked, http.StateClosed:
					metrics.activeConnections.Add(-1)
				}
			},
		}
		go func() {
			<-ctx.Done()
			log.Printf("qveil-mesh expose (openai-mode) shutting down cleanly")
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Fatalf("openai mesh server error: %v", err)
		}
		return
	}

	go func() {
		<-ctx.Done()
		log.Printf("qveil-mesh expose shutting down cleanly")
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		peerConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			log.Printf("accept error: %v", err)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			forwardToBackend(ctx, c, strings.TrimSpace(*backend), *dialTimeout, metrics)
		}(peerConn)
	}
	wg.Wait()
}

func forwardToBackend(ctx context.Context, peerConn net.Conn, backendAddr string, dialTimeout time.Duration, metrics *tunnelMetrics) {
	metrics.totalConnections.Add(1)
	metrics.activeConnections.Add(1)
	defer metrics.activeConnections.Add(-1)
	defer peerConn.Close()

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	backendConn, err := (&net.Dialer{Timeout: dialTimeout}).DialContext(dialCtx, "tcp", backendAddr)
	if err != nil {
		metrics.dialFailures.Add(1)
		log.Printf("dial backend %s failed: %v", backendAddr, err)
		return
	}
	defer backendConn.Close()
	inBytes, outBytes := spliceBidirectional(peerConn, backendConn)
	metrics.bytesIn.Add(uint64(inBytes))
	metrics.bytesOut.Add(uint64(outBytes))
}

func runConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	rendezvous := fs.String("rendezvous", "", "Rendezvous relay host:port")
	target := fs.String("target", "", "Target <64-hex>.qveil mesh endpoint")
	listenAddr := fs.String("listen", "127.0.0.1:16667", "Loopback-only TCP listen address (127.0.0.1 or ::1)")
	meshName := fs.String("mesh", "", "Optional human-readable mesh namespace")
	socks := fs.String("socks", "", "Optional local Q-Veil SOCKS5 proxy for onion rendezvous mode")
	identityKey := fs.String("identity-key", "", "Optional path to persist 0600 Triple-Family PQ client identity (required for -allow ACL)")
	dialTimeout := fs.Duration("dial-timeout", 20*time.Second, "Timeout for dialing target .qveil mesh peer")
	metricsListen := fs.String("metrics-listen", "", "Optional loopback-only HTTP address for /metrics and /healthz")
	padCells := fs.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse flags: %v", err)
	}

	if strings.TrimSpace(*rendezvous) == "" || strings.TrimSpace(*target) == "" {
		log.Fatal("usage: qveil-mesh connect -rendezvous <addr> -target <idHex>.qveil -listen 127.0.0.1:16667")
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(*rendezvous)); err != nil {
		log.Fatalf("invalid -rendezvous address %q: %v", *rendezvous, err)
	}
	if err := validateLoopbackAddr("-listen", strings.TrimSpace(*listenAddr)); err != nil {
		log.Fatal(err)
	}
	if *dialTimeout <= 0 {
		log.Fatalf("invalid -dial-timeout %v: must be positive", *dialTimeout)
	}
	targetID, err := qveil.ParseQVeilAddress(*target)
	if err != nil {
		log.Fatalf("invalid -target address %q: %v", *target, err)
	}
	targetAddr := qveil.FormatQVeilAddress(targetID)

	idRole := "mesh_client"
	if strings.TrimSpace(*meshName) != "" {
		idRole = "mesh_client:" + strings.TrimSpace(*meshName)
	}
	identity, err := loadOptionalIdentity(*identityKey, idRole)
	if err != nil {
		log.Fatalf("load identity key: %v", err)
	}

	node, err := qveil.NewMeshNode(buildMeshConfig(strings.TrimSpace(*rendezvous), *meshName, *socks, nil, identity, *padCells))
	if err != nil {
		log.Fatalf("init mesh node: %v", err)
	}
	defer node.Close()

	ln, err := net.Listen("tcp", strings.TrimSpace(*listenAddr))
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	defer ln.Close()

	metrics := &tunnelMetrics{
		mode:        "connect",
		meshAddress: node.Address(),
		meshName:    node.MeshName(),
		privacyMode: node.PrivacyMode().String(),
		padCells:    *padCells,
	}
	metricsSrv, err := startLoopbackMetricsServer(*metricsListen, metrics)
	if err != nil {
		log.Fatalf("start metrics server: %v", err)
	}
	defer func() {
		if metricsSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = metricsSrv.Shutdown(shutCtx)
		}
	}()

	log.Printf("qveil-mesh connect listen=%s target=%s client=%s rendezvous=%s mesh=%q mode=%s padCells=%v",
		ln.Addr(), targetAddr, node.Address(), *rendezvous, node.MeshName(), node.PrivacyMode(), *padCells)

	ctx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	go func() {
		<-ctx.Done()
		log.Printf("qveil-mesh connect shutting down cleanly")
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		localConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			log.Printf("accept error: %v", err)
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			forwardToMesh(ctx, c, node, targetAddr, *dialTimeout, metrics)
		}(localConn)
	}
	wg.Wait()
}

func forwardToMesh(ctx context.Context, localConn net.Conn, node *qveil.MeshNode, targetAddr string, dialTimeout time.Duration, metrics *tunnelMetrics) {
	metrics.totalConnections.Add(1)
	metrics.activeConnections.Add(1)
	defer metrics.activeConnections.Add(-1)
	defer localConn.Close()

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	remoteConn, err := node.Dial(dialCtx, targetAddr)
	if err != nil {
		metrics.dialFailures.Add(1)
		log.Printf("mesh dial %s failed: %v", targetAddr, err)
		return
	}
	defer remoteConn.Close()
	outBytes, inBytes := spliceBidirectional(remoteConn, localConn)
	metrics.bytesOut.Add(uint64(outBytes))
	metrics.bytesIn.Add(uint64(inBytes))
}

type closeWriter interface {
	CloseWrite() error
}

// spliceBidirectional copies bidirectionally between a and b, returning (bytesWrittenToA, bytesWrittenToB).
func spliceBidirectional(a, b net.Conn) (int64, int64) {
	var wg sync.WaitGroup
	var toA, toB int64
	wg.Add(2)
	copyOne := func(dst, src net.Conn, written *int64) {
		defer wg.Done()
		n, err := io.Copy(dst, src)
		*written = n
		if err != nil {
			_ = dst.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			if cwErr := cw.CloseWrite(); cwErr != nil {
				_ = dst.Close()
			}
		} else {
			_ = dst.Close()
		}
	}
	go copyOne(a, b, &toA)
	go copyOne(b, a, &toB)
	wg.Wait()
	return toA, toB
}

func runUFTDemo(args []string) {
	fs := flag.NewFlagSet("uft-demo", flag.ExitOnError)
	shardBytes := fs.Int("bytes", 512*1024, "Simulated AI weight shard size in bytes")
	members := fs.Int("members", 5, "Number of PQ-MLS subscriber nodes in the mesh group")
	modelID := fs.String("model", "georefine-puc-q4", "Model ID for the signed SwarmDAG manifest")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse flags: %v", err)
	}

	if *shardBytes <= 0 {
		log.Fatal("-bytes must be positive")
	}
	if *members <= 0 {
		log.Fatal("-members must be positive")
	}

	fmt.Printf("QVEIL-UFT v%d + PQ-MLS Mesh Capabilities:\n", qveil.UFTv2Version)
	fmt.Printf("  Stream Classes : LiveVideo=0x%02x WhisperV3=0x%02x FileDrop=0x%02x AIWeightDAG=0x%02x\n",
		qveil.UFTv2ClassLiveVideo, qveil.UFTv2ClassWhisperV3, qveil.UFTv2ClassFileDrop, qveil.UFTv2ClassAIWeightDAG)
	fmt.Printf("  Group Crypto   : PQ-MLS (Hybrid X25519 + NIST FIPS-203 ML-KEM-1024 TreeKEM + PCS)\n")
	fmt.Printf("  Frame Crypto   : RFC 9605 SFrame AES-256-GCM (21B AAD-bound UFTv2Header)\n")
	fmt.Printf("  Weight DAG     : 16 KiB BLAKE2b-256 Merkle-DAG (CVE-2012-2459 hardened) + Triple-Family DualSign Manifest\n")

	pubID, err := qveil.GenerateScopedIdentity("uft-weight-publisher")
	if err != nil {
		log.Fatalf("generate publisher identity: %v", err)
	}
	relay := qveil.NewBlindMeshRelay()
	pubGroup, err := qveil.NewPQMLSGroup("qveil-uft-demo-room", "publisher")
	if err != nil {
		log.Fatalf("init PQ-MLS group: %v", err)
	}
	pubNode, err := qveil.NewUFTMeshNode("publisher", 0x113B, pubGroup, relay, pubID)
	if err != nil {
		log.Fatalf("init publisher UFTMeshNode: %v", err)
	}

	subs := make([]*qveil.UFTMeshNode, 0, *members)
	for i := 0; i < *members; i++ {
		id := fmt.Sprintf("mesh-peer-%02d", i+1)
		leaf, err := qveil.GeneratePQMLSLeafKeyPair(id)
		if err != nil {
			log.Fatalf("generate leaf %s: %v", id, err)
		}
		commit, welcome, err := pubGroup.AddMember(id, leaf.Public)
		if err != nil {
			log.Fatalf("add member %s: %v", id, err)
		}
		for _, existing := range subs {
			if err := existing.Group.ProcessCommit(commit); err != nil {
				log.Fatalf("process commit on %s: %v", existing.NodeID, err)
			}
		}
		subGroup, err := qveil.JoinPQMLSGroup(welcome, leaf)
		if err != nil {
			log.Fatalf("join group %s: %v", id, err)
		}
		subNode, err := qveil.NewUFTMeshNode(id, uint32(0x2000+i), subGroup, relay, nil)
		if err != nil {
			log.Fatalf("init subscriber %s: %v", id, err)
		}
		subNode.RegisterSender(pubNode.SenderKID, pubNode.NodeID)
		chunkBuf := (*shardBytes+qveil.SwarmChunkSize-1)/qveil.SwarmChunkSize + 16
		if _, err := subNode.Subscribe(2, 2, chunkBuf); err != nil {
			log.Fatalf("subscribe %s: %v", id, err)
		}
		subs = append(subs, subNode)
	}

	blob := make([]byte, *shardBytes)
	if _, err := io.ReadFull(rand.Reader, blob); err != nil {
		log.Fatalf("generate simulated weights: %v", err)
	}
	res, err := pubNode.PublishWeightShard(*modelID, "layer-00-expert-0", "puc-q4", "sha256:demo-tok", qveil.ShardKindExpert, blob)
	if err != nil {
		log.Fatalf("publish weight shard: %v", err)
	}

	verified := 0
	for _, sub := range subs {
		reassembler, err := qveil.NewUFTWeightReassembler(res.Manifest, pubID.Public().IDHex, res.ShardID)
		if err != nil {
			log.Fatalf("init reassembler %s: %v", sub.NodeID, err)
		}
		ch := sub.Channel()
		for len(ch) > 0 {
			raw := <-ch
			if _, _, _, err := sub.ReceiveWeightLeaf(raw, "", reassembler); err != nil {
				log.Fatalf("peer %s verify leaf failed: %v", sub.NodeID, err)
			}
		}
		got, err := reassembler.Assemble()
		if err != nil {
			log.Fatalf("peer %s assemble failed: %v", sub.NodeID, err)
		}
		sum := sha256.Sum256(got)
		if hex.EncodeToString(sum[:]) != res.SHA256Hex {
			log.Fatalf("peer %s SHA-256 mismatch", sub.NodeID)
		}
		sub.Unsubscribe()
		verified++
	}

	fmt.Printf("  Demo Verified  : model=%s shard=%s bytes=%d leaves=%d epoch=%d members=%d/%d root=%s sha256=%s\n",
		res.ModelID, res.ShardID, res.ByteLength, res.ChunksSent, res.Epoch, verified, *members, res.RootHex[:16]+"...", res.SHA256Hex[:16]+"...")
}

func parsePUCJobClassFlag(raw string) (qveil.PUCJobClass, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "quantum_sim", "0":
		return qveil.PUCJobClassQuantumSim, nil
	case "georefine_quant", "1":
		return qveil.PUCJobClassGeoRefineQuant, nil
	case "inference_verify", "2":
		return qveil.PUCJobClassInferenceVerify, nil
	case "merkle_relay", "3":
		return qveil.PUCJobClassMerkleRelay, nil
	default:
		return 0, fmt.Errorf("unknown PUC job class %q (expected quantum_sim|georefine_quant|inference_verify|merkle_relay)", raw)
	}
}

func runPUCDemo(args []string) {
	fs := flag.NewFlagSet("puc-demo", flag.ExitOnError)
	computeUnits := fs.Uint64("units", 120, "Compute units claimed in the PUC job receipt")
	unitRate := fs.Uint64("rate", 25, "Credit reward per compute unit")
	maxReward := fs.Uint64("max-reward", 10000, "Maximum safe credit reward bound")
	jobClassStr := fs.String("class", "georefine_quant", "PUC job class (quantum_sim|georefine_quant|inference_verify|merkle_relay)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse flags: %v", err)
	}
	jobClass, err := parsePUCJobClassFlag(*jobClassStr)
	if err != nil {
		log.Fatal(err)
	}

	worker, err := qveil.GenerateScopedIdentity("puc_worker")
	if err != nil {
		log.Fatalf("generate worker identity: %v", err)
	}
	v1, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil {
		log.Fatalf("generate verifier-1 identity: %v", err)
	}
	v2, err := qveil.GenerateScopedIdentity("puc_verifier")
	if err != nil {
		log.Fatalf("generate verifier-2 identity: %v", err)
	}

	inputPayload := make([]byte, 32*1024)
	if _, err := io.ReadFull(rand.Reader, inputPayload); err != nil {
		log.Fatalf("generate input payload: %v", err)
	}
	outputPayload := make([]byte, 48*1024)
	if _, err := io.ReadFull(rand.Reader, outputPayload); err != nil {
		log.Fatalf("generate output payload: %v", err)
	}

	inputDAG, err := qveil.BuildSwarmDAG(inputPayload)
	if err != nil {
		log.Fatalf("build input SwarmDAG: %v", err)
	}
	outputDAG, err := qveil.BuildSwarmDAG(outputPayload)
	if err != nil {
		log.Fatalf("build output SwarmDAG: %v", err)
	}

	var nonceBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, nonceBytes[:]); err != nil {
		log.Fatalf("generate receipt nonce: %v", err)
	}
	nowUnix := time.Now().UTC().Unix()
	receipt := &qveil.PUCJobReceipt{
		JobID:            "puc-demo-" + jobClass.String() + "-001",
		WorkerID:         worker.IDHex,
		JobClass:         jobClass,
		InputMerkleRoot:  inputDAG.Root,
		OutputMerkleRoot: outputDAG.Root,
		ComputeUnits:     *computeUnits,
		CompletedAtUnix:  nowUnix,
		DeadlineUnix:     nowUnix + 600,
		NonceHex:         hex.EncodeToString(nonceBytes[:]),
	}

	if err := qveil.SignPUCReceipt(worker, receipt); err != nil {
		log.Fatalf("sign PUC receipt: %v", err)
	}
	if err := qveil.VerifyPUCReceiptWithDAGs(receipt, worker.Public(), inputDAG, outputDAG); err != nil {
		log.Fatalf("verify PUC receipt with SwarmDAGs: %v", err)
	}

	att1, err := qveil.SignPUCVerifierAttestation(v1, receipt)
	if err != nil {
		log.Fatalf("sign verifier-1 attestation: %v", err)
	}
	att2, err := qveil.SignPUCVerifierAttestation(v2, receipt)
	if err != nil {
		log.Fatalf("sign verifier-2 attestation: %v", err)
	}

	ledger, err := qveil.NewPUCReceiptLedger(qveil.PUCLedgerConfig{
		MinQuorum: 2,
		UnitRate:  *unitRate,
		MaxReward: *maxReward,
		TrustedVerifiers: map[string]qveil.PublicIdentity{
			v1.IDHex: v1.Public(),
			v2.IDHex: v2.Public(),
		},
	})
	if err != nil {
		log.Fatalf("init PUC receipt ledger: %v", err)
	}
	defer ledger.Close()

	reward, err := ledger.SubmitReceipt(receipt, worker.Public(), []qveil.PUCVerifierAttestation{att1, att2})
	if err != nil {
		log.Fatalf("submit PUC receipt: %v", err)
	}
	balance := ledger.CreditBalance(worker.IDHex)
	if balance != reward {
		log.Fatalf("credit balance mismatch: got %d, want %d", balance, reward)
	}

	_, replayErr := ledger.SubmitReceipt(receipt, worker.Public(), []qveil.PUCVerifierAttestation{att1, att2})
	if !errors.Is(replayErr, qveil.ErrPUCReceiptReplay) {
		log.Fatalf("expected ErrPUCReceiptReplay on duplicate submission, got: %v", replayErr)
	}

	fmt.Printf("Q-Veil Proof-of-Useful-Compute (PUC) Demo Verified:\n")
	fmt.Printf("  Job            : id=%s class=%s units=%d rate=%d reward=%d\n",
		receipt.JobID, receipt.JobClass.String(), receipt.ComputeUnits, *unitRate, reward)
	fmt.Printf("  SwarmDAG Roots : input=%s output=%s\n",
		hex.EncodeToString(inputDAG.Root[:])[:16]+"...", hex.EncodeToString(outputDAG.Root[:])[:16]+"...")
	fmt.Printf("  PQ Quorum      : 2/2 independent Triple-Family PQ verifiers (%s, %s)\n",
		v1.IDHex[:12]+"...", v2.IDHex[:12]+"...")
	fmt.Printf("  Ledger Balance : worker=%s balance=%d accepted=%d\n",
		worker.IDHex[:12]+"...", balance, ledger.AcceptedCount())
	fmt.Printf("  Replay Guard   : PASS (%v)\n", replayErr)
}
