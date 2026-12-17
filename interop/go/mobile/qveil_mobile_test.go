package mobile

import (
	"strings"
	"testing"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
)

func TestMobileBridgeLifecycle(t *testing.T) {
	guard, err := qveil.StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	exit, err := qveil.StartExit("127.0.0.1:0", qveil.ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	socksAddr, err := StartDirectVPN("127.0.0.1:0", guard.Listener.Addr().String(), exit.Listener.Addr().String(), true)
	if err != nil || socksAddr == "" {
		t.Fatalf("StartDirectVPN failed: addr=%q err=%v", socksAddr, err)
	}
	defer StopVPN()

	if err := TriggerRekey(); err != nil {
		t.Fatalf("TriggerRekey failed: %v", err)
	}
	st := StatusJSON()
	if !strings.Contains(st, `"connected":true`) {
		t.Fatalf("unexpected mobile status: %s", st)
	}
	StopVPN()
	if !strings.Contains(StatusJSON(), `"connected":false`) {
		t.Fatalf("expected disconnected status after StopVPN: %s", StatusJSON())
	}
	t.Logf("[MEASURED MOBILE GOMOBILE BRIDGE] StartDirectVPN + SPQR-HQC256 Rekey + StatusJSON + StopVPN PASS")
}
