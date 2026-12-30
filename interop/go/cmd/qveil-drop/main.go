package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func usage() {
	fmt.Fprintf(os.Stderr, `qveil-drop — Native Background Q-Veil Async File Drop Downloader

Usage:
  qveil-drop receive <url> [--pin 123456] [--out ~/Downloads] [--concurrency 4] [--json] [--allow-loopback-http]

Examples:
  qveil-drop receive 'https://workbench.tsotchke.net/drop#async=qd-...&ak=...'
  qveil-drop receive 'https://workbench.tsotchke.net/drop#async=qd-...&ak=...&pin=1' --pin 482913 --out ~/Downloads
`)
}

// reorderFlagsFirst allows flags both before and after the positional <url> argument.
func reorderFlagsFirst(args []string) []string {
	var flags []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			// Handle value-taking flags when passed as `--flag value` (not `--flag=value`)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && (name == "pin" || name == "out" || name == "concurrency") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return append(flags, positional...)
}

func runReceive(args []string) int {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	pin := fs.String("pin", "", "Optional 6-digit Pairing PIN (required if URL has &pin=1)")
	outDir := fs.String("out", "", "Output directory (defaults to ~/Downloads)")
	concurrency := fs.Int("concurrency", 4, "Concurrent encrypted chunk downloads (1..8)")
	allowLoopback := fs.Bool("allow-loopback-http", false, "Allow http://127.0.0.1 or http://localhost (local dev/test only)")
	jsonOut := fs.Bool("json", false, "Print final result as JSON to stdout")
	noConsume := fs.Bool("no-consume", false, "Do not call /consume after download")

	if err := fs.Parse(reorderFlagsFirst(args)); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "error: missing drop URL")
		usage()
		return 2
	}
	dropURL := strings.TrimSpace(fs.Arg(0))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var progMu sync.Mutex
	lastPrint := time.Time{}
	startedAt := time.Now()

	res, err := qveil.ReceiveAsyncDrop(ctx, qveil.AsyncDropReceiveOptions{
		URL:               dropURL,
		PIN:               *pin,
		OutputDir:         *outDir,
		Concurrency:       *concurrency,
		AllowLoopbackHTTP: *allowLoopback,
		NoConsume:         *noConsume,
		OnProgress: func(p qveil.AsyncDropProgress) {
			progMu.Lock()
			defer progMu.Unlock()
			now := time.Now()
			if p.DoneChunks < p.TotalChunks && now.Sub(lastPrint) < 200*time.Millisecond {
				return
			}
			lastPrint = now
			pct := 0.0
			if p.TotalBytes > 0 {
				pct = float64(p.BytesDone) * 100 / float64(p.TotalBytes)
			}
			elapsed := time.Since(startedAt).Seconds()
			mbps := 0.0
			if elapsed > 0.01 {
				mbps = (float64(p.BytesDone) / (1024 * 1024)) / elapsed
			}
			fmt.Fprintf(
				os.Stderr,
				"\r[qveil-drop] %s: %d/%d chunks (%.1f%% · %.2f MB/s)",
				p.Filename, p.DoneChunks, p.TotalChunks, pct, mbps,
			)
			if p.DoneChunks == p.TotalChunks {
				fmt.Fprintln(os.Stderr)
			}
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[qveil-drop] error: %v\n", err)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		burnNote := ""
		if res.Consumed {
			burnNote = " (burned on server)"
		}
		fmt.Printf("Saved: %s (%d bytes · SHA-256 %s)%s\n", res.SavedPath, res.Size, res.SHA256, burnNote)
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := strings.ToLower(strings.TrimSpace(os.Args[1]))
	switch cmd {
	case "receive", "rx", "get":
		os.Exit(runReceive(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		// Convenience: if user passes a drop URL directly without subcommand
		if strings.HasPrefix(os.Args[1], "http://") || strings.HasPrefix(os.Args[1], "https://") {
			os.Exit(runReceive(os.Args[1:]))
		}
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}
