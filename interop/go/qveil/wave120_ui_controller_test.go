package qveil

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave120UIControllerStatusAndCredits(t *testing.T) {
	ctrl := NewDesktopController()
	defer ctrl.Close()
	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	// 1. Disconnected /api/status baseline
	resp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var st map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	resp.Body.Close()
	if st["connected"] != false {
		t.Fatalf("expected connected=false, got %v", st["connected"])
	}
	if st["l3TunActive"] != false {
		t.Fatalf("expected l3TunActive=false, got %v", st["l3TunActive"])
	}

	// 2. /api/credits/status without attached wallet reports noteCount=0
	resp, err = http.Get(srv.URL + "/api/credits/status")
	if err != nil {
		t.Fatalf("GET /api/credits/status (unattached): %v", err)
	}
	var cr0 map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&cr0); err != nil {
		t.Fatalf("decode /api/credits/status: %v", err)
	}
	resp.Body.Close()
	if cr0["enabled"] != false {
		t.Fatalf("expected enabled=false, got %v", cr0["enabled"])
	}
	if nc, ok := cr0["noteCount"].(float64); !ok || int(nc) != 0 {
		t.Fatalf("expected noteCount=0, got %#v", cr0["noteCount"])
	}

	// 3. Attach DurableBlindCreditWallet with 2 notes -> noteCount=2 & accurate balance
	dir, err := NewDenominatedKeyDirectory("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewDenominatedKeyDirectory: %v", err)
	}
	mintNote := func(denom uint64) *DenominatedNote {
		iss := dir.Issuers[denom]
		bReq, pend, err := NewBlindedVoucherRequest("2026-12", iss.PublicKey())
		if err != nil {
			t.Fatalf("NewBlindedVoucherRequest: %v", err)
		}
		bSig, err := iss.BlindSign(bReq)
		if err != nil {
			t.Fatalf("BlindSign: %v", err)
		}
		v, err := pend.Finalize(bSig)
		if err != nil {
			t.Fatalf("Finalize: %v", err)
		}
		return &DenominatedNote{Denomination: denom, Voucher: v}
	}

	wPath := filepath.Join(t.TempDir(), "credits.json")
	cw, err := OpenDurableBlindCreditWallet(wPath)
	if err != nil {
		t.Fatalf("OpenDurableBlindCreditWallet: %v", err)
	}
	n1 := mintNote(Denom1Dollar)
	n2 := mintNote(Denom10Cents)
	if added, err := cw.ImportNotes([]*DenominatedNote{n1, n2}); err != nil || added != 2 {
		t.Fatalf("ImportNotes: added=%d err=%v", added, err)
	}
	ctrl.AttachCreditWallet(cw, nil)

	resp, err = http.Get(srv.URL + "/api/credits/status")
	if err != nil {
		t.Fatalf("GET /api/credits/status (attached): %v", err)
	}
	var cr1 map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&cr1); err != nil {
		t.Fatalf("decode /api/credits/status: %v", err)
	}
	resp.Body.Close()
	if cr1["enabled"] != true {
		t.Fatalf("expected enabled=true, got %v", cr1["enabled"])
	}
	if nc, ok := cr1["noteCount"].(float64); !ok || int(nc) != 2 {
		t.Fatalf("expected noteCount=2, got %#v", cr1["noteCount"])
	}
	wantBal := float64(Denom1Dollar + Denom10Cents)
	if bal, ok := cr1["balanceMicrocredits"].(float64); !ok || bal != wantBal {
		t.Fatalf("expected balanceMicrocredits=%v, got %#v", wantBal, cr1["balanceMicrocredits"])
	}
}

func TestWave120UIControllerKillSwitchEndpoints(t *testing.T) {
	// Point kill-switch helper socket to nonexistent path so test never mutates host firewall
	t.Setenv("QVEIL_KILLSWITCH_SOCK", filepath.Join(t.TempDir(), "nonexistent.sock"))

	ctrl := NewDesktopController()
	defer ctrl.Close()
	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	post := func(path, token string, body any) *http.Response {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest %s: %v", path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-QVeil-Token", token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// 1. Missing CSRF token rejected
	rNoAuth := post("/api/killswitch/apply", "", map[string]any{"guardIp": "198.51.100.10", "guardPort": 8443})
	rNoAuth.Body.Close()
	if rNoAuth.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-QVeil-Token, got %d", rNoAuth.StatusCode)
	}

	// 2. Empty guardIp rejected
	rEmpty := post("/api/killswitch/apply", ctrl.AuthToken(), map[string]any{"guardIp": "", "guardPort": 8443})
	rEmpty.Body.Close()
	if rEmpty.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty guardIp, got %d", rEmpty.StatusCode)
	}

	// 3. Loopback guardIp (127.0.0.1 self-DoS) rejected with 400
	rLoop := post("/api/killswitch/apply", ctrl.AuthToken(), map[string]any{"guardIp": "127.0.0.1", "guardPort": 9101})
	rLoop.Body.Close()
	if rLoop.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on loopback guardIp self-DoS, got %d", rLoop.StatusCode)
	}

	// 4. Non-loopback guardIp builds valid plan with matching guardIp & guardPort
	rPlan := post("/api/killswitch/apply", ctrl.AuthToken(), map[string]any{"guardIp": "198.51.100.42", "guardPort": 8443})
	if rPlan.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(rPlan.Body)
		rPlan.Body.Close()
		t.Fatalf("expected 200 on valid guardIp, got %d: %s", rPlan.StatusCode, string(b))
	}
	var ksOut struct {
		Applied      bool            `json:"applied"`
		RequiresRoot bool            `json:"requiresRoot"`
		Error        string          `json:"error"`
		Plan         *KillSwitchPlan `json:"plan"`
	}
	if err := json.NewDecoder(rPlan.Body).Decode(&ksOut); err != nil {
		t.Fatalf("decode /api/killswitch/apply: %v", err)
	}
	rPlan.Body.Close()
	if ksOut.Plan == nil || ksOut.Plan.GuardIP != "198.51.100.42" || ksOut.Plan.GuardPort != 8443 {
		t.Fatalf("unexpected killswitch plan: %+v", ksOut.Plan)
	}

	// 5. Both /api/killswitch/release and /api/killswitch/remove are wired and return removed/released JSON
	for _, ep := range []string{"/api/killswitch/release", "/api/killswitch/remove"} {
		rUnauth := post(ep, "", nil)
		rUnauth.Body.Close()
		if rUnauth.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: expected 403 without token, got %d", ep, rUnauth.StatusCode)
		}

		rRel := post(ep, ctrl.AuthToken(), nil)
		if rRel.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(rRel.Body)
			rRel.Body.Close()
			t.Fatalf("%s: expected 200, got %d: %s", ep, rRel.StatusCode, string(b))
		}
		var relOut map[string]any
		if err := json.NewDecoder(rRel.Body).Decode(&relOut); err != nil {
			t.Fatalf("decode %s: %v", ep, err)
		}
		rRel.Body.Close()
		if _, ok := relOut["released"]; !ok {
			t.Fatalf("%s missing 'released' key: %+v", ep, relOut)
		}
		if _, ok := relOut["removed"]; !ok {
			t.Fatalf("%s missing 'removed' key: %+v", ep, relOut)
		}
	}
}

func TestWave120UIControllerFullL3TunRoundtripAndGuardAddress(t *testing.T) {
	guard, err := StartGuard("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartGuard: %v", err)
	}
	defer guard.Close()

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{BlockSMTPPort25: true, AllowLoopback: true}, true)
	if err != nil {
		t.Fatalf("StartExit: %v", err)
	}
	defer exit.Close()

	ctrl := NewDesktopController()
	defer ctrl.Close()
	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	postAuthed := func(path string, body any) *http.Response {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QVeil-Token", ctrl.AuthToken())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		return resp
	}

	// Connect with fullL3Tun=true against loopback test guard
	guardAddr := guard.Listener.Addr().String()
	exitAddr := exit.Listener.Addr().String()
	rConn := postAuthed("/api/connect", map[string]any{
		"mode":        "direct",
		"guardAddr":   guardAddr,
		"exitAddr":    exitAddr,
		"socksListen": "127.0.0.1:0",
		"padCells":    true,
		"fullL3Tun":   true,
	})
	if rConn.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(rConn.Body)
		rConn.Body.Close()
		t.Fatalf("POST /api/connect (fullL3Tun=true) failed (%d): %s", rConn.StatusCode, string(b))
	}
	var st map[string]any
	if err := json.NewDecoder(rConn.Body).Decode(&st); err != nil {
		t.Fatalf("decode connect response: %v", err)
	}
	rConn.Body.Close()

	if st["connected"] != true {
		t.Fatalf("expected connected=true, got %+v", st)
	}
	if st["fullL3TunRequested"] != true {
		t.Fatalf("expected fullL3TunRequested=true, got %+v", st)
	}
	// Loopback guard safely refuses OS route hijack and surfaces l3Error
	if st["l3TunActive"] != false {
		t.Fatalf("expected l3TunActive=false for loopback test guard, got %+v", st)
	}
	if l3Err, _ := st["l3Error"].(string); l3Err == "" {
		t.Fatalf("expected non-empty l3Error when fullL3Tun requested on loopback guard, got %+v", st)
	}
	// Verify BOTH guard.address and guard.addr are populated and match!
	gObj, ok := st["guard"].(map[string]any)
	if !ok {
		t.Fatalf("missing guard object in /api/status: %+v", st)
	}
	if gObj["address"] != guardAddr || gObj["addr"] != guardAddr {
		t.Fatalf("guard address mismatch: got address=%v addr=%v want %s", gObj["address"], gObj["addr"], guardAddr)
	}

	// Reconnect with fullL3Tun=false -> fullL3TunRequested=false and no l3Error
	rConn2 := postAuthed("/api/connect", map[string]any{
		"mode":        "direct",
		"guardAddr":   guardAddr,
		"exitAddr":    exitAddr,
		"socksListen": "127.0.0.1:0",
		"padCells":    true,
		"fullL3Tun":   false,
	})
	if rConn2.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(rConn2.Body)
		rConn2.Body.Close()
		t.Fatalf("POST /api/connect (fullL3Tun=false) failed (%d): %s", rConn2.StatusCode, string(b))
	}
	var st2 map[string]any
	if err := json.NewDecoder(rConn2.Body).Decode(&st2); err != nil {
		t.Fatalf("decode connect2 response: %v", err)
	}
	rConn2.Body.Close()
	if st2["fullL3TunRequested"] != false {
		t.Fatalf("expected fullL3TunRequested=false, got %+v", st2)
	}
	if _, hasErr := st2["l3Error"]; hasErr {
		t.Fatalf("expected no l3Error when fullL3Tun=false, got %v", st2["l3Error"])
	}

	rDisc := postAuthed("/api/disconnect", nil)
	rDisc.Body.Close()
}

func TestWave120UIDashboardHTMLContracts(t *testing.T) {
	ctrl := NewDesktopController()
	defer ctrl.Close()
	srv := httptest.NewServer(ctrl.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	html := string(raw)

	mustContain := []string{
		"s.guard.address || s.guard.addr",
		`id="fullL3Tun"`,
		"fullL3Tun:",
		"Full System Tunnel (L3 TUN Active)",
		"SOCKS5 Only (",
		"/api/killswitch/release",
		"/api/killswitch/apply",
		ctrl.AuthToken(),
	}
	for _, needle := range mustContain {
		if !strings.Contains(html, needle) {
			t.Errorf("dashboard HTML missing required contract substring %q", needle)
		}
	}
}
