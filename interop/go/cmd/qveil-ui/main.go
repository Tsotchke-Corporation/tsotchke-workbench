package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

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

	// Wave 91: If elevated after a prior crash/SIGKILL, clean up any stale L3 split-default routes & DNS immediately.
	if os.Geteuid() == 0 && qveil.CleanupStaleDesktopL3Routes() {
		log.Println("[qveil-ui] Recovered & cleaned up stale L3 TUN routes/DNS from previous session")
	}

	ctrl := qveil.NewDesktopController()
	defer ctrl.Close()

	// Automatically attach an encrypted per-user DurableVoucherWallet so passes persist across restarts!
	// Respect QVEIL_WALLET_DIR (used when macOS elevates to root for L3 utun) before falling back to os.UserConfigDir().
	walDir := strings.TrimSpace(os.Getenv("QVEIL_WALLET_DIR"))
	if walDir == "" {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			walDir = filepath.Join(cfgDir, "qveil")
		}
	}
	if walDir != "" {
		if err := os.MkdirAll(walDir, 0o700); err == nil {
			keyPath := filepath.Join(walDir, "wallet.key")
			var pass string
			if rawKey, kErr := os.ReadFile(keyPath); kErr == nil && len(strings.TrimSpace(string(rawKey))) >= 16 {
				pass = strings.TrimSpace(string(rawKey))
			} else {
				var kb [32]byte
				if _, rErr := rand.Read(kb[:]); rErr == nil {
					pass = hex.EncodeToString(kb[:])
					_ = os.WriteFile(keyPath, []byte(pass+"\n"), 0o600)
				}
			}
			if pass != "" {
				if wal, wErr := qveil.OpenDurableVoucherWallet(filepath.Join(walDir, "wallet.enc.json"), pass); wErr == nil {
					ctrl.AttachWallet(wal)
				}
			}
			if cw, cErr := qveil.OpenDurableBlindCreditWallet(filepath.Join(walDir, "blind_credits.json")); cErr == nil {
				ctrl.AttachCreditWallet(cw, nil)
			}
			// Wave 93: When elevated to root for L3 utun, chown wallet dir & files back to the
			// real non-root user so future unprivileged launches never hit EACCES!
			if os.Geteuid() == 0 {
				if uStr, gStr := os.Getenv("QVEIL_WALLET_UID"), os.Getenv("QVEIL_WALLET_GID"); uStr != "" && gStr != "" {
					if uid, uErr := strconv.Atoi(uStr); uErr == nil && uid > 0 {
						if gid, gErr := strconv.Atoi(gStr); gErr == nil && gid >= 0 {
							_ = os.Chown(walDir, uid, gid)
							for _, name := range []string{"wallet.key", "wallet.enc.json", "blind_credits.json"} {
								_ = os.Chown(filepath.Join(walDir, name), uid, gid)
							}
						}
					}
				}
			}
		}
	}

	// Pre-compile moonlab_pqc.wasm in background at launch so first Connect is instant on mobile & desktop
	go func() {
		_, _, _ = qveil.HQC256Keygen()
	}()

	url := "http://" + *listen
	fmt.Printf("Q-Veil VPN Desktop Controller running at %s (loopback only)\n", url)
	if !*noOpen {
		openBrowser(url)
	}
	srv := &http.Server{Addr: *listen, Handler: ctrl.Handler()}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-sigCtx.Done()
		_ = ctrl.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
