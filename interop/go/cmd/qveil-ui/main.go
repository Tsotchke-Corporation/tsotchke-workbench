package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func init() {
	// Android has no /etc/resolv.conf, so CGO_ENABLED=0 Go falls back to [::1]:53 (connection refused).
	// Wire a pure-Go DNS resolver (1.1.1.1:53 with 8.8.8.8:53 fallback) on Android.
	if runtime.GOOS == "android" {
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

func openBrowser(url string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "linux":
		_ = exec.Command("xdg-open", url).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9099", "Local loopback bind address for Q-Veil Desktop UI")
	noOpen := flag.Bool("no-open", false, "Do not automatically open the browser window")
	flag.Parse()

	ctrl := qveil.NewDesktopController()
	defer ctrl.Close()

	// Pre-compile moonlab_pqc.wasm in background at launch so first Connect is instant on mobile & desktop
	go func() {
		_, _, _ = qveil.HQC256Keygen()
	}()

	url := "http://" + *listen
	fmt.Printf("Q-Veil VPN Desktop Controller running at %s (loopback only)\n", url)
	if !*noOpen {
		openBrowser(url)
	}
	log.Fatal(http.ListenAndServe(*listen, ctrl.Handler()))
}
