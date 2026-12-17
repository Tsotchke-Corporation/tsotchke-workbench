package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func main() {
	mode := flag.String("mode", "", "Node mode: guard | exit | client | auto")
	listen := flag.String("listen", "127.0.0.1:9101", "Listen address (guard/exit) or SOCKS5 bind address (client/auto)")
	guardAddr := flag.String("guard", "", "Guard relay host:port (client mode)")
	exitAddr := flag.String("exit", "", "Exit node host:port (client mode)")
	issuerURL := flag.String("issuer", "", "Commercial Issuer & Directory URL (auto mode)")
	authorityID := flag.String("authority", "", "Pinned Ed25519+ML-DSA-87 Directory Authority IDHex (auto mode)")
	receipt := flag.String("receipt", "", "Payment receipt / Solana $TSOTCHKE tx signature (auto mode)")
	preferGuard := flag.String("prefer-guard", "", "Preferred Guard jurisdiction ISO code, e.g. CH (auto mode)")
	preferExit := flag.String("prefer-exit", "", "Preferred Exit jurisdiction ISO code, e.g. IS (auto mode)")
	statusListen := flag.String("status-listen", "", "Optional local telemetry HTTP bind (e.g. 127.0.0.1:9099)")
	padCells := flag.Bool("pad-cells", true, "Enable uniform 4096 B Q-Veil cell padding (DAITA-style size defense)")
	allowLoopback := flag.Bool("allow-loopback", false, "Allow loopback targets on exit node (for local mesh/testing only)")
	dnsListen := flag.String("dns-listen", "", "Optional local UDP DNS-over-Q-Veil stub resolver (e.g. 127.0.0.1:5353)")
	dnsUpstream := flag.String("dns-upstream", "1.1.1.1:53", "Upstream TCP DNS resolver tunneled through Exit")
	rekeyInterval := flag.Duration("rekey-interval", 5*time.Minute, "Automatic SPQR post-quantum epoch ratchet interval (0 disables)")
	daitaInterval := flag.Duration("daita-interval", 0, "DAITA cover traffic decoy cell interval (e.g. 250ms; 0 disables)")
	tunName := flag.String("tun", "", "Optional OS Layer-3 TUN interface name (e.g. utun on macOS, qveil0 on Linux; requires root)")
	flag.Parse()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	switch *mode {
	case "guard":
		g, err := qveil.StartGuard(*listen, *padCells)
		if err != nil {
			log.Fatalf("guard start failed: %v", err)
		}
		defer g.Close()
		fmt.Printf("qveild [guard] listening on %s | id=%s | padCells=%v\n", g.Listener.Addr(), g.Identity.IDHex[:16], *padCells)
		<-sigCh

	case "exit":
		e, err := qveil.StartExit(*listen, qveil.ExitPolicy{
			BlockSMTPPort25: true,
			AllowLoopback:   *allowLoopback,
		}, *padCells)
		if err != nil {
			log.Fatalf("exit start failed: %v", err)
		}
		defer e.Close()
		fmt.Printf("qveild [exit] listening on %s | id=%s | padCells=%v | blockPort25=true\n", e.Listener.Addr(), e.Identity.IDHex[:16], *padCells)
		<-sigCh

	case "client":
		c, err := qveil.StartClientSOCKS5(*listen, *guardAddr, *exitAddr, *padCells)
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
			dev, err := qveil.OpenOSTunDevice(*tunName, 1380)
			if err != nil {
				log.Fatalf("OS TUN device open failed: %v", err)
			}
			bridge := qveil.StartTunBridge(dev, c.InnerSession())
			defer bridge.Close()
			fmt.Printf("qveild [tun] Layer-3 interface %s (MTU %d) attached to 2-hop Q-Veil\n", dev.Name(), dev.MTU())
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
			go func() {
				log.Printf("qveild [status] telemetry on http://%s/status", *statusListen)
				_ = http.ListenAndServe(*statusListen, ac.StatusHandler())
			}()
		}
		fmt.Printf("qveild [auto] SOCKS5=%s | %s(%s/AS%d) -> %s(%s/AS%d) | epoch=%s\n",
			ac.VPN.SOCKSAddr,
			ac.Guard.Region, ac.Guard.Jurisdiction, ac.Guard.ASN,
			ac.Exit.Region, ac.Exit.Jurisdiction, ac.Exit.ASN,
			ac.Epoch)
		<-sigCh

	default:
		fmt.Fprintf(os.Stderr, "Usage: qveild -mode <guard|exit|client|auto> [flags]\n")
		flag.PrintDefaults()
		os.Exit(2)
	}
}
