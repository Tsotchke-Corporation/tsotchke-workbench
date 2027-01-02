package main

import (
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-hs-forward is a strictly loopback-only TCP forwarder wrapping
// qveil.DialHiddenService / qveil.DialHiddenServiceViaDialer
// (127.0.0.1:<port> -> <64-hex>.qveil via direct or Guard/SOCKS5 blind rendezvous).
// Zero TUN, zero root, zero system routing changes.
func main() {
	listenAddr := flag.String("listen", "127.0.0.1:6668", "Loopback-only TCP listen address (must be 127.0.0.1 or ::1)")
	rendezvousAddr := flag.String("rendezvous", "", "Rendezvous relay host:port")
	serviceAddr := flag.String("service", "", "Target <64-hex>.qveil hidden service address")
	socksAddr := flag.String("socks", "", "Optional Q-Veil SOCKS5 proxy (e.g. 127.0.0.1:1080) for multi-hop blind rendezvous routing")
	guardAddr := flag.String("guard", "", "Optional Q-Veil Guard relay host:port for direct multi-hop blind rendezvous routing")
	padCells := flag.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding (v1.6.1 default)")
	maxConns := flag.Int("max-conns", 128, "Maximum concurrent forwarded local connections")
	flag.Parse()

	if *rendezvousAddr == "" || *serviceAddr == "" {
		log.Fatal("usage: qveil-hs-forward -listen 127.0.0.1:6668 -rendezvous <host:port> -service <64-hex>.qveil [-socks 127.0.0.1:1080] [-guard <host:port>] [-pad-cells=true]")
	}
	if *socksAddr != "" && *guardAddr != "" {
		log.Fatal("FAIL-CLOSED: specify at most one of -socks or -guard")
	}

	if err := qveil.ValidateLoopbackListenAddr(*listenAddr); err != nil {
		log.Fatalf("%v", err)
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(*rendezvousAddr)); err != nil {
		log.Fatalf("FAIL-CLOSED: invalid -rendezvous address %q: %v", *rendezvousAddr, err)
	}
	if *socksAddr != "" {
		if err := qveil.ValidateLoopbackListenAddr(*socksAddr); err != nil {
			log.Fatalf("FAIL-CLOSED: -socks must be a valid loopback proxy address: %v", err)
		}
	}
	if *guardAddr != "" {
		if _, _, err := net.SplitHostPort(strings.TrimSpace(*guardAddr)); err != nil {
			log.Fatalf("FAIL-CLOSED: invalid -guard address %q: %v", *guardAddr, err)
		}
	}

	// Strictly validate canonical <64-hex>.qveil cryptographic ServiceID up front (fail-closed!).
	if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(*serviceAddr)), ".qveil") {
		log.Fatalf("FAIL-CLOSED: -service must end with .qveil, got %q", *serviceAddr)
	}
	serviceID, err := qveil.ParseQVeilAddress(*serviceAddr)
	if err != nil {
		log.Fatalf("FAIL-CLOSED: invalid -service %q: %v", *serviceAddr, err)
	}
	canonicalService := qveil.FormatQVeilAddress(serviceID)

	if *maxConns <= 0 {
		*maxConns = 128
	}
	connSem := make(chan struct{}, *maxConns)

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
	}
	defer ln.Close()

	routeDesc := "direct rendezvous " + *rendezvousAddr
	if *socksAddr != "" {
		routeDesc = "multi-hop SOCKS5 " + *socksAddr + " -> blind rendezvous " + *rendezvousAddr
	} else if *guardAddr != "" {
		routeDesc = "multi-hop Guard " + *guardAddr + " -> blind rendezvous " + *rendezvousAddr
	}
	log.Printf("qveil-hs-forward listening on %s -> %s via %s (padCells=%v, maxConns=%d)",
		ln.Addr(), canonicalService, routeDesc, *padCells, *maxConns)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("qveil-hs-forward shutting down cleanly")
		_ = ln.Close()
	}()

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				return
			}
			log.Printf("accept error: %v", err)
			continue
		}
		select {
		case connSem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-connSem }()
				handleConn(c, *rendezvousAddr, canonicalService, *socksAddr, *guardAddr, *padCells)
			}(clientConn)
		default:
			log.Printf("max concurrent connections (%d) reached; rejecting local connection", *maxConns)
			_ = clientConn.Close()
		}
	}
}

func handleConn(local net.Conn, rendezvousAddr, serviceAddr, socksAddr, guardAddr string, padCells bool) {
	defer local.Close()

	var (
		remote *qveil.HiddenServiceConn
		err    error
	)
	switch {
	case socksAddr != "":
		remote, err = qveil.DialHiddenServiceViaDialer(qveil.SOCKS5Dialer(socksAddr, rendezvousAddr), serviceAddr, padCells)
	case guardAddr != "":
		remote, err = qveil.DialHiddenServiceViaGuard(guardAddr, rendezvousAddr, serviceAddr, padCells, nil, "")
	default:
		remote, err = qveil.DialHiddenService(rendezvousAddr, serviceAddr, padCells)
	}
	if err != nil {
		log.Printf("dial hidden service %s failed: %v", serviceAddr, err)
		return
	}
	defer remote.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, local)
		_ = remote.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(local, remote)
		_ = local.Close()
	}()
	wg.Wait()
}
