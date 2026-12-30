package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func encodeCertToken(t *testing.T, cert AgentApprovalCert) string {
	t.Helper()
	raw, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func TestWave106_Chaos1_PQCertTamperAndParserFuzz(t *testing.T) {
	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	agentPub := testAgentPubKeyHex(t)
	validToken, validCert, err := auth.ApproveAgent(
		"agent-chaos-1",
		"Chaos Target",
		agentPub,
		[]string{ScopeDropListen, ScopeWhisperRead},
		2*time.Hour,
	)
	if err != nil {
		t.Fatalf("ApproveAgent: %v", err)
	}
	verifyTime := time.Unix(validCert.NotBefore+10, 0).UTC()
	if _, err := auth.VerifyAgentCert(validToken, ScopeDropListen, verifyTime); err != nil {
		t.Fatalf("baseline VerifyAgentCert failed: %v", err)
	}

	baseSig, err := decodeDualSigHex(validCert.SignatureHex)
	if err != nil {
		t.Fatalf("decodeDualSigHex: %v", err)
	}

	// 1. 500-iteration randomized PQ cert tamper campaign across all signature families & fields.
	rng := mrand.New(mrand.NewSource(106))
	const iterations = 500
	for i := 0; i < iterations; i++ {
		tampered := *validCert
		tampered.Scopes = append([]string(nil), validCert.Scopes...)

		attackKind := i % 9
		switch attackKind {
		case 0: // Flip random bit in Ed25519Sig
			sig := DualSig{
				EdSig:  append([]byte(nil), baseSig.EdSig...),
				SlhSig: append([]byte(nil), baseSig.SlhSig...),
				DsaSig: append([]byte(nil), baseSig.DsaSig...),
			}
			idx := rng.Intn(len(sig.EdSig))
			sig.EdSig[idx] ^= byte(1 << uint(rng.Intn(8)))
			tampered.SignatureHex = encodeDualSigHex(sig)

		case 1: // Flip random bit in MLDSA87Sig
			sig := DualSig{
				EdSig:  append([]byte(nil), baseSig.EdSig...),
				SlhSig: append([]byte(nil), baseSig.SlhSig...),
				DsaSig: append([]byte(nil), baseSig.DsaSig...),
			}
			idx := rng.Intn(len(sig.DsaSig))
			sig.DsaSig[idx] ^= byte(1 << uint(rng.Intn(8)))
			tampered.SignatureHex = encodeDualSigHex(sig)

		case 2: // Flip random bit in SLHDSASig
			sig := DualSig{
				EdSig:  append([]byte(nil), baseSig.EdSig...),
				SlhSig: append([]byte(nil), baseSig.SlhSig...),
				DsaSig: append([]byte(nil), baseSig.DsaSig...),
			}
			idx := rng.Intn(len(sig.SlhSig))
			sig.SlhSig[idx] ^= byte(1 << uint(rng.Intn(8)))
			tampered.SignatureHex = encodeDualSigHex(sig)

		case 3: // Flip random bit in AgentID
			b := []byte(tampered.AgentID)
			idx := rng.Intn(len(b))
			b[idx] ^= byte(1 << uint(rng.Intn(7)))
			if string(b) == validCert.AgentID {
				b[idx] ^= 1
			}
			tampered.AgentID = string(b)

		case 4: // Tamper Scopes
			switch rng.Intn(3) {
			case 0:
				tampered.Scopes = append(tampered.Scopes, ScopeMeshExpose)
			case 1:
				tampered.Scopes = []string{ScopeDropListen}
			default:
				tampered.Scopes = []string{ScopeWhisperSend, ScopeStreamView}
			}

		case 5: // Flip random bit in Serial
			bit := uint64(1) << uint(rng.Intn(63))
			tampered.Serial ^= bit

		case 6: // Flip random bit in RevocationEpoch
			bit := uint64(1) << uint(rng.Intn(63))
			tampered.RevocationEpoch ^= bit

		case 7: // Flip random bit in NotBefore
			delta := int64(rng.Intn(300) + 1)
			if rng.Intn(2) == 0 {
				tampered.NotBefore -= delta
			} else {
				tampered.NotBefore += delta
			}

		case 8: // Flip random bit in ExpiresAt
			delta := int64(rng.Intn(3600) + 1)
			if rng.Intn(2) == 0 {
				tampered.ExpiresAt += delta
			} else {
				tampered.ExpiresAt -= delta
			}
		}

		tamperedToken := encodeCertToken(t, tampered)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC on tamper iter=%d attackKind=%d: %v", i, attackKind, r)
				}
			}()
			if _, err := auth.VerifyAgentCert(tamperedToken, "", verifyTime); err == nil {
				t.Fatalf("iter=%d attackKind=%d: tampered cert unexpectedly ACCEPTED", i, attackKind)
			}
		}()
	}

	// 2. Parser fuzzing: truncated, garbage, non-UTF8, deeply nested JSON, 65537-byte oversized tokens.
	deepNest := strings.Repeat(`{"a":`, 2000) + `1` + strings.Repeat(`}`, 2000)
	nonUTF8 := []byte{0xff, 0xfe, 0xfd, 0x80, 0x00, 0xc0, 0xaf}
	malformedInputs := []string{
		"",
		AgentApprovalCertPrefix,
		AgentApprovalCertPrefix[:10],
		"WRONG-PREFIX:" + strings.TrimPrefix(validToken, AgentApprovalCertPrefix),
		validToken[:len(validToken)/2],
		validToken[:len(AgentApprovalCertPrefix)+5],
		AgentApprovalCertPrefix + "!!!not-base64url!!!",
		AgentApprovalCertPrefix + string(nonUTF8),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString(nonUTF8),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(deepNest)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"machineId":`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`[]`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`null`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`12345`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`"string"`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"machineId":"x"}{}`)),
		AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte("{\"agentId\":\"\xff\"}")),
		AgentApprovalCertPrefix + strings.Repeat("A", 65537-len(AgentApprovalCertPrefix)), // exact 65537 bytes
		AgentApprovalCertPrefix + strings.Repeat("B", 70000),
	}

	// Also add 50 random garbage tokens (both raw and prefixed).
	for i := 0; i < 50; i++ {
		buf := make([]byte, rng.Intn(512)+1)
		_, _ = rng.Read(buf)
		if i%2 == 0 {
			malformedInputs = append(malformedInputs, string(buf))
		} else {
			malformedInputs = append(malformedInputs, AgentApprovalCertPrefix+base64.RawURLEncoding.EncodeToString(buf))
		}
	}

	for idx, bad := range malformedInputs {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("PANIC in ParseAgentApprovalCert/VerifyAgentCert on malformed input #%d: %v", idx, r)
				}
			}()
			if _, err := ParseAgentApprovalCert(bad); err == nil {
				t.Fatalf("malformed input #%d unexpectedly parsed cleanly", idx)
			}
			if _, err := auth.VerifyAgentCert(bad, "", verifyTime); err == nil {
				t.Fatalf("malformed input #%d unexpectedly verified", idx)
			}
		}()
	}

	// Verify base64url("null") and malformed SignatureHex never panic and fail VerifyAgentCert.
	nullToken := AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString([]byte("null"))
	if _, err := auth.VerifyAgentCert(nullToken, "", verifyTime); err == nil {
		t.Fatal("null JSON cert unexpectedly verified")
	}

	badSigCerts := []string{
		"",
		"zz",
		"000000",
		"ffffffff",
		"00000004deadbeef",
		hex.EncodeToString([]byte{0, 0, 0, 1, 0xaa, 0, 0, 0, 1, 0xbb, 0, 0, 0, 1, 0xcc, 0xff}), // trailing byte
	}
	for _, sigHex := range badSigCerts {
		c := *validCert
		c.SignatureHex = sigHex
		tok := encodeCertToken(t, c)
		if _, err := auth.VerifyAgentCert(tok, "", verifyTime); !errors.Is(err, ErrAgentCertInvalidSig) {
			t.Fatalf("bad signatureHex %q: expected ErrAgentCertInvalidSig, got %v", sigHex, err)
		}
	}

	// 3. Clock-skew boundary: NotBefore = now + 29s (PASS), NotBefore = now + 35s (FAIL).
	now29Before := time.Unix(validCert.NotBefore-29, 0).UTC()
	if _, err := auth.VerifyAgentCert(validToken, ScopeDropListen, now29Before); err != nil {
		t.Fatalf("clock-skew NotBefore = now + 29s must PASS, got: %v", err)
	}
	now35Before := time.Unix(validCert.NotBefore-35, 0).UTC()
	if _, err := auth.VerifyAgentCert(validToken, ScopeDropListen, now35Before); !errors.Is(err, ErrAgentCertNotYetValid) {
		t.Fatalf("clock-skew NotBefore = now + 35s must FAIL with ErrAgentCertNotYetValid, got: %v", err)
	}

	// 4. Re-approval scope-narrowing attack.
	xPub := testAgentPubKeyHex(t)
	broadToken, _, err := auth.ApproveAgent("agent-x", "Agent X", xPub, []string{ScopeDropListen, ScopeWhisperSend}, 1*time.Hour)
	if err != nil {
		t.Fatalf("ApproveAgent(agent-x broad): %v", err)
	}
	narrowToken, _, err := auth.ApproveAgent("agent-x", "Agent X", xPub, []string{ScopeDropListen}, 1*time.Hour)
	if err != nil {
		t.Fatalf("ApproveAgent(agent-x narrow): %v", err)
	}
	now := time.Now().UTC()
	if _, err := auth.VerifyAgentCert(broadToken, ScopeWhisperSend, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("older broader cert (whisper:send) must be REJECTED with ErrAgentCertRevoked, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(broadToken, ScopeDropListen, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("older broader cert (drop:listen) must be REJECTED with ErrAgentCertRevoked, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(narrowToken, ScopeDropListen, now); err != nil {
		t.Fatalf("newer narrower cert (drop:listen) must PASS, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(narrowToken, ScopeWhisperSend, now); !errors.Is(err, ErrAgentCertScopeDenied) {
		t.Fatalf("newer narrower cert (whisper:send) must FAIL with ErrAgentCertScopeDenied, got: %v", err)
	}
}

func runCLIWithStdin(bin string, stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command(bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cmd %v failed: %w (stderr: %s)", args, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func TestWave106_Chaos2_ConcurrentCLIApproveRevokeRace(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "qveil-agent")

	// Build qveil-agent CLI binary into t.TempDir().
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/qveil-agent")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build qveil-agent failed: %v\n%s", err, string(out))
	}

	rootPath := filepath.Join(tmpDir, "machine-root.enc")
	pubPath := filepath.Join(tmpDir, "machine-root.pub.json")
	passphrase := "wave106-chaos-cli-passphrase\n"

	// Initialize root file with -passphrase-stdin.
	initOut, err := runCLIWithStdin(binPath, passphrase, "init", "-root", rootPath, "-passphrase-stdin")
	if err != nil {
		t.Fatalf("qveil-agent init failed: %v", err)
	}
	var initResp struct {
		MachineID string `json:"machineId"`
	}
	if err := json.Unmarshal(initOut, &initResp); err != nil || initResp.MachineID == "" {
		t.Fatalf("unexpected init output: %s (err=%v)", string(initOut), err)
	}

	type approveResult struct {
		token string
		err   error
	}
	results := make([]approveResult, 8)
	pubKeys := make([]string, 8)
	for i := 0; i < 8; i++ {
		pubKeys[i] = testAgentPubKeyHex(t)
	}

	// Spawn 8 concurrent OS processes running qveil-agent approve for agent-0..agent-7.
	// Once agent-0's approve exits, immediately fire concurrent revoke of agent-0 and
	// export-pub while the remaining approve processes are still contending for the flock!
	var wg sync.WaitGroup
	agent0Done := make(chan struct{})
	var revokeErr, exportErr error

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx == 0 {
				defer close(agent0Done)
			}
			agentID := fmt.Sprintf("agent-%d", idx)
			out, err := runCLIWithStdin(
				binPath,
				passphrase,
				"approve",
				"-root", rootPath,
				"-passphrase-stdin",
				"-agent-id", agentID,
				"-name", "Chaos Worker "+agentID,
				"-pubkey", pubKeys[idx],
				"-scopes", "drop:listen,whisper:read",
				"-ttl", "2h",
			)
			if err != nil {
				results[idx] = approveResult{err: err}
				return
			}
			var resp struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(out, &resp); err != nil || resp.Token == "" {
				results[idx] = approveResult{err: fmt.Errorf("bad approve JSON for %s: %s", agentID, string(out))}
				return
			}
			results[idx] = approveResult{token: resp.Token}
		}(i)
	}

	// Concurrent revoke of agent-0 triggered immediately after agent-0 is approved.
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-agent0Done
		_, revokeErr = runCLIWithStdin(
			binPath,
			passphrase,
			"revoke",
			"-root", rootPath,
			"-passphrase-stdin",
			"-agent-id", "agent-0",
		)
	}()

	// Concurrent export-pub against the same root file while approves/revoke are in flight.
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, exportErr = runCLIWithStdin(
			binPath,
			passphrase,
			"export-pub",
			"-root", rootPath,
			"-passphrase-stdin",
			"-out", pubPath,
		)
	}()

	wg.Wait()

	for i, res := range results {
		if res.err != nil {
			t.Fatalf("concurrent approve agent-%d failed: %v", i, res.err)
		}
	}
	if revokeErr != nil {
		t.Fatalf("concurrent revoke agent-0 failed: %v", revokeErr)
	}
	if exportErr != nil {
		t.Fatalf("concurrent export-pub failed: %v", exportErr)
	}

	// Verify exported public bundle works via `qveil-agent verify -pubkey-file` for agent-1..agent-7.
	for i := 1; i < 8; i++ {
		if _, err := runCLIWithStdin(
			binPath,
			"",
			"verify",
			"-pubkey-file", pubPath,
			"-token", results[i].token,
			"-scope", ScopeDropListen,
		); err != nil {
			t.Fatalf("CLI verify -pubkey-file failed for agent-%d: %v", i, err)
		}
	}

	// Reload the root file and verify zero corruption, zero lost updates, agent-1..agent-7 valid, agent-0 revoked.
	reloaded, err := LoadMachineRoot(rootPath, strings.TrimSpace(passphrase))
	if err != nil {
		t.Fatalf("LoadMachineRoot after 8-process race failed: %v", err)
	}
	defer reloaded.Close()

	if reloaded.MachineID() != initResp.MachineID {
		t.Fatalf("reloaded MachineID=%s != init MachineID=%s", reloaded.MachineID(), initResp.MachineID)
	}

	listed := reloaded.ListApprovedAgents()
	if len(listed) != 7 {
		ids := make([]string, len(listed))
		for i, c := range listed {
			ids[i] = c.AgentID
		}
		t.Fatalf("expected 7 approved agents (agent-1..agent-7), got %d: %v", len(listed), ids)
	}

	present := make(map[string]bool, len(listed))
	for _, c := range listed {
		present[c.AgentID] = true
	}
	if present["agent-0"] {
		t.Fatal("agent-0 must NOT be in ListApprovedAgents after revoke")
	}

	now := time.Now().UTC()
	if _, err := reloaded.VerifyAgentCert(results[0].token, ScopeDropListen, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected agent-0 token to be rejected with ErrAgentCertRevoked, got: %v", err)
	}

	for i := 1; i < 8; i++ {
		agentID := fmt.Sprintf("agent-%d", i)
		if !present[agentID] {
			t.Fatalf("lost update: %s missing from reloaded ListApprovedAgents", agentID)
		}
		if _, err := reloaded.VerifyAgentCert(results[i].token, ScopeDropListen, now); err != nil {
			t.Fatalf("reloaded VerifyAgentCert failed for %s: %v", agentID, err)
		}
	}
}

func TestWave106_Chaos3_CorruptRootFilesAndMaliciousQRNG(t *testing.T) {
	tmpDir := t.TempDir()
	passphrase := "wave106-chaos3-pass"

	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	validPath := filepath.Join(tmpDir, "valid-root.enc")
	if err := auth.SaveMachineRoot(validPath, passphrase); err != nil {
		t.Fatalf("SaveMachineRoot: %v", err)
	}
	validBytes, err := os.ReadFile(validPath)
	if err != nil {
		t.Fatalf("ReadFile(valid): %v", err)
	}

	// 1. Truncated root file (50% and 10 bytes).
	truncHalf := filepath.Join(tmpDir, "truncated-half.enc")
	if err := os.WriteFile(truncHalf, validBytes[:len(validBytes)/2], 0600); err != nil {
		t.Fatalf("write truncated-half: %v", err)
	}
	if _, err := LoadMachineRoot(truncHalf, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject half-truncated file")
	}

	truncTiny := filepath.Join(tmpDir, "truncated-10.enc")
	if err := os.WriteFile(truncTiny, validBytes[:10], 0600); err != nil {
		t.Fatalf("write truncated-10: %v", err)
	}
	if _, err := LoadMachineRoot(truncTiny, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject 10-byte truncated file")
	}

	// 2. Random-noise file.
	noisePath := filepath.Join(tmpDir, "noise.enc")
	noise := make([]byte, 4096)
	if _, err := rand.Read(noise); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	if err := os.WriteFile(noisePath, noise, 0600); err != nil {
		t.Fatalf("write noise: %v", err)
	}
	if _, err := LoadMachineRoot(noisePath, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject random-noise file")
	}

	// 3. Empty file.
	emptyPath := filepath.Join(tmpDir, "empty.enc")
	if err := os.WriteFile(emptyPath, nil, 0600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if _, err := LoadMachineRoot(emptyPath, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject empty file")
	}

	// 4. Directory path.
	if _, err := LoadMachineRoot(tmpDir, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject directory path")
	}

	// 5. Wrong passphrase.
	if _, err := LoadMachineRoot(validPath, "definitely-wrong-passphrase"); err == nil {
		t.Fatal("expected LoadMachineRoot to reject wrong passphrase")
	}

	// 6. Oversized >16 MiB file (must reject fast without OOM).
	oversizedPath := filepath.Join(tmpDir, "oversized.enc")
	f, err := os.OpenFile(oversizedPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("create oversized file: %v", err)
	}
	if err := f.Truncate(16*1024*1024 + 1024); err != nil {
		_ = f.Close()
		t.Fatalf("truncate oversized file: %v", err)
	}
	_ = f.Close()

	start := time.Now()
	if _, err := LoadMachineRoot(oversizedPath, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject >16 MiB file")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("LoadMachineRoot took too long (%v) to reject >16 MiB file", elapsed)
	}

	// 7. Malicious Argon2id memory bomb envelope (must reject fast without allocating RAM).
	var env machineRootEncryptedEnvelope
	if err := json.Unmarshal(validBytes, &env); err != nil {
		t.Fatalf("unmarshal valid envelope: %v", err)
	}
	env.ArgonMemoryKiB = 1024 * 1024 * 4 // 4 GiB DoS attempt
	bombBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal bomb envelope: %v", err)
	}
	bombPath := filepath.Join(tmpDir, "argon-bomb.enc")
	if err := os.WriteFile(bombPath, bombBytes, 0600); err != nil {
		t.Fatalf("write argon-bomb: %v", err)
	}
	startBomb := time.Now()
	if _, err := LoadMachineRoot(bombPath, passphrase); err == nil {
		t.Fatal("expected LoadMachineRoot to reject excessive Argon2id memory parameter")
	}
	if elapsed := time.Since(startBomb); elapsed > 500*time.Millisecond {
		t.Fatalf("LoadMachineRoot took too long (%v) to reject Argon2id memory bomb", elapsed)
	}

	// 8. Malicious qRNG server: 302 Redirect MUST be rejected and redirect target MUST NEVER be contacted.
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("redirected-evil-entropy"))
	}))
	defer targetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirectSrv.Close()

	ctx := context.Background()
	if err := auth.FetchAndMixQRNG(ctx, redirectSrv.URL); err == nil {
		t.Fatal("expected FetchAndMixQRNG to reject 302 Redirect")
	}
	if hits := targetHits.Load(); hits != 0 {
		t.Fatalf("FetchAndMixQRNG followed 302 redirect! targetHits=%d, want 0", hits)
	}

	// 9. Non-loopback plain HTTP and non-HTTP schemes MUST be rejected.
	for _, badURL := range []string{
		"http://example.com/qrng",
		"http://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
		"ftp://127.0.0.1/qrng",
	} {
		if err := auth.FetchAndMixQRNG(ctx, badURL); err == nil {
			t.Fatalf("expected FetchAndMixQRNG to reject %q", badURL)
		}
	}
}
