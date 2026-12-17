package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"runtime"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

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

	url := "http://" + *listen
	fmt.Printf("Q-Veil VPN Desktop Controller running at %s (loopback only)\n", url)
	if !*noOpen {
		openBrowser(url)
	}
	log.Fatal(http.ListenAndServe(*listen, ctrl.Handler()))
}
