package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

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
	default:
		printUsageAndExit()
	}
}

func printUsageAndExit() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  qveil-mesh expose -rendezvous <addr> -backend 127.0.0.1:6667 [-allow <idHex1,idHex2>] [-mesh <name>] [-socks <addr>] [-pad-cells=true]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh connect -rendezvous <addr> -target <idHex>.qveil -listen 127.0.0.1:16667 [-mesh <name>] [-socks <addr>] [-pad-cells=true]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh uft-demo [-bytes 524288] [-members 5] [-model georefine-puc-shard]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh stream-weights [-bytes 524288] [-members 5] [-model georefine-puc-shard]")
	os.Exit(2)
}

func buildMeshConfig(rendezvous, meshName, socks string, allowList []string, padCells bool) qveil.MeshConfig {
	cfg := qveil.MeshConfig{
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

func runExpose(args []string) {
	fs := flag.NewFlagSet("expose", flag.ExitOnError)
	rendezvous := fs.String("rendezvous", "", "Rendezvous relay host:port")
	backend := fs.String("backend", "", "Local backend TCP address to expose (e.g. 127.0.0.1:6667)")
	allow := fs.String("allow", "", "Optional comma-separated private-mesh ACL of 64-hex peer IDs")
	meshName := fs.String("mesh", "", "Optional human-readable mesh namespace")
	socks := fs.String("socks", "", "Optional local Q-Veil SOCKS5 proxy for onion rendezvous mode")
	padCells := fs.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding")
	_ = fs.Parse(args)

	if strings.TrimSpace(*rendezvous) == "" || strings.TrimSpace(*backend) == "" {
		log.Fatal("usage: qveil-mesh expose -rendezvous <addr> -backend 127.0.0.1:6667 [-allow <idHex1,idHex2>]")
	}
	if _, _, err := net.SplitHostPort(*backend); err != nil {
		log.Fatalf("invalid -backend address %q: %v", *backend, err)
	}

	allowList := parseAllowList(*allow)
	node, err := qveil.NewMeshNode(buildMeshConfig(*rendezvous, *meshName, *socks, allowList, *padCells))
	if err != nil {
		log.Fatalf("init mesh node: %v", err)
	}
	defer node.Close()

	ln, err := node.Listen()
	if err != nil {
		log.Fatalf("mesh listen: %v", err)
	}
	defer ln.Close()

	log.Printf("qveil-mesh expose address=%s backend=%s rendezvous=%s mesh=%q mode=%s acl=%d padCells=%v",
		node.Address(), *backend, *rendezvous, node.MeshName(), node.PrivacyMode(), len(allowList), *padCells)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("qveil-mesh expose shutting down cleanly")
		_ = ln.Close()
	}()

	for {
		peerConn, err := ln.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") || err == net.ErrClosed {
				return
			}
			log.Printf("accept error: %v", err)
			continue
		}
		go forwardToBackend(peerConn, *backend)
	}
}

func forwardToBackend(peerConn net.Conn, backendAddr string) {
	defer peerConn.Close()
	backendConn, err := net.DialTimeout("tcp", backendAddr, 5*time.Second)
	if err != nil {
		log.Printf("dial backend %s failed: %v", backendAddr, err)
		return
	}
	defer backendConn.Close()
	spliceBidirectional(peerConn, backendConn)
}

func runConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	rendezvous := fs.String("rendezvous", "", "Rendezvous relay host:port")
	target := fs.String("target", "", "Target <64-hex>.qveil mesh endpoint")
	listenAddr := fs.String("listen", "127.0.0.1:16667", "Loopback-only TCP listen address (127.0.0.1 or ::1)")
	meshName := fs.String("mesh", "", "Optional human-readable mesh namespace")
	socks := fs.String("socks", "", "Optional local Q-Veil SOCKS5 proxy for onion rendezvous mode")
	padCells := fs.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding")
	_ = fs.Parse(args)

	if strings.TrimSpace(*rendezvous) == "" || strings.TrimSpace(*target) == "" {
		log.Fatal("usage: qveil-mesh connect -rendezvous <addr> -target <idHex>.qveil -listen 127.0.0.1:16667")
	}
	host, _, err := net.SplitHostPort(*listenAddr)
	if err != nil {
		log.Fatalf("invalid -listen address %q: %v", *listenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		log.Fatalf("FAIL-CLOSED: -listen must bind strictly to loopback (127.0.0.1 or ::1), got %q", *listenAddr)
	}
	targetID, err := qveil.ParseQVeilAddress(*target)
	if err != nil {
		log.Fatalf("invalid -target address %q: %v", *target, err)
	}
	targetAddr := qveil.FormatQVeilAddress(targetID)

	node, err := qveil.NewMeshNode(buildMeshConfig(*rendezvous, *meshName, *socks, nil, *padCells))
	if err != nil {
		log.Fatalf("init mesh node: %v", err)
	}
	defer node.Close()

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	defer ln.Close()

	log.Printf("qveil-mesh connect listen=%s target=%s client=%s rendezvous=%s mesh=%q mode=%s padCells=%v",
		ln.Addr(), targetAddr, node.Address(), *rendezvous, node.MeshName(), node.PrivacyMode(), *padCells)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("qveil-mesh connect shutting down cleanly")
		_ = ln.Close()
	}()

	for {
		localConn, err := ln.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") || err == net.ErrClosed {
				return
			}
			log.Printf("accept error: %v", err)
			continue
		}
		go forwardToMesh(localConn, node, targetAddr)
	}
}

func forwardToMesh(localConn net.Conn, node *qveil.MeshNode, targetAddr string) {
	defer localConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	remoteConn, err := node.Dial(ctx, targetAddr)
	if err != nil {
		log.Printf("mesh dial %s failed: %v", targetAddr, err)
		return
	}
	defer remoteConn.Close()
	spliceBidirectional(localConn, remoteConn)
}

type closeWriter interface {
	CloseWrite() error
}

func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = dst.Close()
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}

func runUFTDemo(args []string) {
	fs := flag.NewFlagSet("uft-demo", flag.ExitOnError)
	shardBytes := fs.Int("bytes", 512*1024, "Simulated AI weight shard size in bytes")
	members := fs.Int("members", 5, "Number of PQ-MLS subscriber nodes in the mesh group")
	modelID := fs.String("model", "georefine-puc-q4", "Model ID for the signed SwarmDAG manifest")
	_ = fs.Parse(args)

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
