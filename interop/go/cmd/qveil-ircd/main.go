package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

// qveil-ircd is a strictly loopback-only Post-Quantum IRC bouncer (RFC 1459 + IRCv3)
// supporting clearnet IRC over Q-Veil SOCKS5 (zero DNS leaks), transparent +QV1 PQ E2EE
// channels, native `.qveil` hidden IRCd servers, and `#whisper/` virtual channel bridging.
func main() {
	listenAddr := flag.String("listen", "127.0.0.1:6667", "Loopback-only IRC listen address (must be 127.0.0.1 or ::1)")
	upstreamAddr := flag.String("upstream", "", "Upstream IRC server (e.g. irc.libera.chat:6697 or <64-hex>.qveil; empty for local #whisper/ mode)")
	upstreamTLS := flag.Bool("tls", true, "Use TLS when dialing clearnet upstream IRC (ignored for .qveil E2E PQ)")
	tlsServerName := flag.String("tls-sni", "", "Optional TLS SNI override for upstream IRC")
	socksAddr := flag.String("socks", "", "Optional Q-Veil SOCKS5 proxy address (e.g. 127.0.0.1:1080) with remote DNS resolution (ATYP 0x03)")
	rendezvousAddr := flag.String("rendezvous", "", "Rendezvous relay host:port for .qveil hidden IRCd upstream")
	guardAddr := flag.String("guard", "", "Optional Q-Veil Guard relay host:port for multi-hop blind .qveil rendezvous")
	padCells := flag.Bool("pad-cells", true, "Enable uniform 4096 B cell padding for .qveil hidden IRCd sessions")
	clientPass := flag.String("pass", "", "Optional local IRC bouncer PASS authentication (never forwarded upstream)")
	decryptTag := flag.String("decrypt-tag", "[PQ] ", "Prefix applied to decrypted +QV1 messages delivered to local IRC client")
	dropBaseURL := flag.String("drop-url", "https://workbench.tsotchke.net/drop", "Base URL for Q-Veil 50 GB PQ File Drop notice links")
	flag.Parse()

	if err := qveil.ValidateLoopbackListenAddr(*listenAddr); err != nil {
		log.Fatalf("%v", err)
	}

	bouncer, err := qveil.StartIRCBouncer(qveil.IRCBouncerConfig{
		ListenAddr:            strings.TrimSpace(*listenAddr),
		UpstreamAddr:          strings.TrimSpace(*upstreamAddr),
		UpstreamTLS:           *upstreamTLS,
		UpstreamTLSServerName: strings.TrimSpace(*tlsServerName),
		SOCKS5Addr:            strings.TrimSpace(*socksAddr),
		RendezvousAddr:        strings.TrimSpace(*rendezvousAddr),
		GuardAddr:             strings.TrimSpace(*guardAddr),
		PadCells:              *padCells,
		ClientPass:            *clientPass,
		DecryptTag:            *decryptTag,
		DropBaseURL:           strings.TrimSpace(*dropBaseURL),
	})
	if err != nil {
		log.Fatalf("qveil-ircd failed to start: %v", err)
	}
	defer bouncer.Close()

	mode := "local #whisper/ bridge"
	if *upstreamAddr != "" {
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(*upstreamAddr)), ".qveil") {
			mode = "native .qveil hidden IRCd -> " + *upstreamAddr
		} else if *socksAddr != "" {
			mode = "clearnet IRC via Q-Veil SOCKS5 (" + *socksAddr + ") -> " + *upstreamAddr
		} else {
			mode = "clearnet IRC -> " + *upstreamAddr
		}
	}
	log.Printf("qveil-ircd listening on %s (%s, tls=%v, padCells=%v)", bouncer.Addr, mode, *upstreamTLS, *padCells)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("qveil-ircd shutting down cleanly")
}
