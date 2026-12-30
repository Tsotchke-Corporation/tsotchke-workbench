package main

import (
	"context"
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
	default:
		printUsageAndExit()
	}
}

func printUsageAndExit() {
	fmt.Fprintln(os.Stderr, "usage:")
	fmt.Fprintln(os.Stderr, "  qveil-mesh expose -rendezvous <addr> -backend 127.0.0.1:6667 [-allow <idHex1,idHex2>] [-mesh <name>] [-socks <addr>] [-pad-cells=true]")
	fmt.Fprintln(os.Stderr, "  qveil-mesh connect -rendezvous <addr> -target <idHex>.qveil -listen 127.0.0.1:16667 [-mesh <name>] [-socks <addr>] [-pad-cells=true]")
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
