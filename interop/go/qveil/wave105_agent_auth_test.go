package qveil

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAgentPubKeyHex(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return hex.EncodeToString(pub)
}

func TestWave105_MachineRootSaveReloadAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "nested", "machine-root.enc")
	passphrase := "quantum-root-passphrase-105"

	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	auth.MixEntropy([]byte("simulated-api.tsotchke.net-qrng-entropy-bytes"))

	agentPub := testAgentPubKeyHex(t)
	token, cert, err := auth.ApproveAgent(
		"agent-alpha",
		"Claude Listener",
		agentPub,
		[]string{ScopeDropListen, ScopeWhisperRead},
		1*time.Hour,
	)
	if err != nil {
		t.Fatalf("ApproveAgent: %v", err)
	}
	if !strings.HasPrefix(token, AgentApprovalCertPrefix) {
		t.Fatalf("expected token prefix %q, got %q", AgentApprovalCertPrefix, token[:min(len(token), 24)])
	}
	if cert.MachineID != auth.MachineID() {
		t.Fatalf("cert.MachineID=%s != auth.MachineID()=%s", cert.MachineID, auth.MachineID())
	}

	if err := auth.SaveMachineRoot(rootPath, passphrase); err != nil {
		t.Fatalf("SaveMachineRoot: %v", err)
	}

	info, err := os.Stat(rootPath)
	if err != nil {
		t.Fatalf("stat saved root: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 permissions on machine root file, got %04o", perm)
	}

	// Wrong passphrase MUST fail closed.
	if _, err := LoadMachineRoot(rootPath, "wrong-passphrase-999"); err == nil {
		t.Fatal("expected LoadMachineRoot with wrong passphrase to fail closed")
	}

	// Empty passphrase MUST fail closed.
	if _, err := LoadMachineRoot(rootPath, ""); err == nil {
		t.Fatal("expected LoadMachineRoot with empty passphrase to fail closed")
	}

	// Correct passphrase reloads exact MachineID, epoch, and verifies previously issued cert.
	reloaded, err := LoadMachineRoot(rootPath, passphrase)
	if err != nil {
		t.Fatalf("LoadMachineRoot: %v", err)
	}
	defer reloaded.Close()

	if reloaded.MachineID() != auth.MachineID() {
		t.Fatalf("reloaded MachineID=%s != original=%s", reloaded.MachineID(), auth.MachineID())
	}
	if reloaded.RevocationEpoch() != auth.RevocationEpoch() {
		t.Fatalf("reloaded RevocationEpoch=%d != original=%d", reloaded.RevocationEpoch(), auth.RevocationEpoch())
	}
	listed := reloaded.ListApprovedAgents()
	if len(listed) != 1 || listed[0].AgentID != "agent-alpha" {
		t.Fatalf("expected 1 approved agent 'agent-alpha' after reload, got %+v", listed)
	}

	verified, err := reloaded.VerifyAgentCert(token, ScopeDropListen, time.Now().UTC())
	if err != nil {
		t.Fatalf("reloaded VerifyAgentCert failed: %v", err)
	}
	if verified.AgentID != "agent-alpha" {
		t.Fatalf("verified AgentID=%q, want agent-alpha", verified.AgentID)
	}
}

func TestWave105_AgentCertApproveVerifyEdgeCases(t *testing.T) {
	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	otherAuth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority(other): %v", err)
	}
	defer otherAuth.Close()

	agentPub := testAgentPubKeyHex(t)
	token, cert, err := auth.ApproveAgent(
		"agent-beta",
		"Whisper Agent",
		agentPub,
		[]string{ScopeDropListen, ScopeWhisperRead, ScopeStreamView},
		30*time.Minute,
	)
	if err != nil {
		t.Fatalf("ApproveAgent: %v", err)
	}

	now := time.Unix(cert.NotBefore+60, 0).UTC()

	// 1. Valid scope passes.
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, now); err != nil {
		t.Fatalf("expected valid scope %s to pass: %v", ScopeDropListen, err)
	}
	if _, err := auth.VerifyAgentCert(token, ScopeWhisperRead, now); err != nil {
		t.Fatalf("expected valid scope %s to pass: %v", ScopeWhisperRead, err)
	}

	// 2. Missing scope fails closed.
	if _, err := auth.VerifyAgentCert(token, ScopeMeshExpose, now); !errors.Is(err, ErrAgentCertScopeDenied) {
		t.Fatalf("expected ErrAgentCertScopeDenied for missing scope, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(token, ScopeWhisperSend, now); !errors.Is(err, ErrAgentCertScopeDenied) {
		t.Fatalf("expected ErrAgentCertScopeDenied for missing scope, got: %v", err)
	}

	// 3. Expired cert fails closed (exact ExpiresAt and past ExpiresAt).
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.ExpiresAt, 0).UTC()); !errors.Is(err, ErrAgentCertExpired) {
		t.Fatalf("expected ErrAgentCertExpired at exact ExpiresAt, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.ExpiresAt+3600, 0).UTC()); !errors.Is(err, ErrAgentCertExpired) {
		t.Fatalf("expected ErrAgentCertExpired past ExpiresAt, got: %v", err)
	}

	// 4. Not-yet-valid cert: 30s clock-skew leeway is allowed, >30s fails closed.
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.NotBefore-15, 0).UTC()); err != nil {
		t.Fatalf("expected 15s clock-skew leeway before NotBefore to pass, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.NotBefore-30, 0).UTC()); err != nil {
		t.Fatalf("expected exact 30s clock-skew leeway before NotBefore to pass, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.NotBefore-31, 0).UTC()); !errors.Is(err, ErrAgentCertNotYetValid) {
		t.Fatalf("expected ErrAgentCertNotYetValid at NotBefore-31s, got: %v", err)
	}

	// 5. Tampered token payload fails closed (escalated scope without re-signing).
	tampered := *cert
	tampered.Scopes = append(append([]string(nil), cert.Scopes...), ScopeMeshExpose)
	tamperedJSON, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered cert: %v", err)
	}
	tamperedToken := AgentApprovalCertPrefix + base64.RawURLEncoding.EncodeToString(tamperedJSON)
	if _, err := auth.VerifyAgentCert(tamperedToken, ScopeMeshExpose, now); !errors.Is(err, ErrAgentCertInvalidSig) {
		t.Fatalf("expected ErrAgentCertInvalidSig for tampered token, got: %v", err)
	}

	// 6. Cert issued by a different MachineRootAuthority fails closed.
	if _, err := otherAuth.VerifyAgentCert(token, ScopeDropListen, now); !errors.Is(err, ErrAgentCertWrongMachine) {
		t.Fatalf("expected ErrAgentCertWrongMachine for foreign authority, got: %v", err)
	}
}

func TestWave105_PerAgentRevokeIsolatesOthersAndRevokeAllInvalidatesAll(t *testing.T) {
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "machine-root.enc")
	passphrase := "revoke-ratchet-pass-105"

	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	initialEpoch := auth.RevocationEpoch()
	agentAPub := testAgentPubKeyHex(t)
	agentBPub := testAgentPubKeyHex(t)

	tokenA, certA, err := auth.ApproveAgent(
		"agent-A",
		"Swarm Seeder A",
		agentAPub,
		[]string{ScopeSwarmSeed, ScopeDropListen},
		2*time.Hour,
	)
	if err != nil {
		t.Fatalf("ApproveAgent(agent-A): %v", err)
	}
	tokenB, certB, err := auth.ApproveAgent(
		"agent-B",
		"Drop Listener B",
		agentBPub,
		[]string{ScopeDropListen, ScopeWhisperRead},
		2*time.Hour,
	)
	if err != nil {
		t.Fatalf("ApproveAgent(agent-B): %v", err)
	}
	if certA.RevocationEpoch != initialEpoch || certB.RevocationEpoch != initialEpoch {
		t.Fatalf("cert epochs (%d, %d) != initialEpoch (%d)", certA.RevocationEpoch, certB.RevocationEpoch, initialEpoch)
	}

	now := time.Now().UTC()
	if _, err := auth.VerifyAgentCert(tokenA, ScopeSwarmSeed, now); err != nil {
		t.Fatalf("expected agent-A cert to verify before revocation: %v", err)
	}
	if _, err := auth.VerifyAgentCert(tokenB, ScopeDropListen, now); err != nil {
		t.Fatalf("expected agent-B cert to verify before revocation: %v", err)
	}

	// Revoking agent-A MUST reject agent-A WITHOUT incrementing global epoch or killing agent-B.
	epochAfterSingle := auth.RevokeAgent("agent-A")
	if epochAfterSingle != initialEpoch {
		t.Fatalf("RevokeAgent incremented global epoch to %d, want unchanged %d", epochAfterSingle, initialEpoch)
	}
	if _, err := auth.VerifyAgentCert(tokenA, ScopeSwarmSeed, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected ErrAgentCertRevoked for revoked agent-A, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(tokenB, ScopeDropListen, now); err != nil {
		t.Fatalf("expected agent-B to remain valid after revoking agent-A, got: %v", err)
	}
	if listed := auth.ListApprovedAgents(); len(listed) != 1 || listed[0].AgentID != "agent-B" {
		t.Fatalf("expected only agent-B in ListApprovedAgents, got: %+v", listed)
	}

	// Persistence preserves per-agent revocation across reload.
	if err := auth.SaveMachineRoot(rootPath, passphrase); err != nil {
		t.Fatalf("SaveMachineRoot: %v", err)
	}
	reloaded, err := LoadMachineRoot(rootPath, passphrase)
	if err != nil {
		t.Fatalf("LoadMachineRoot: %v", err)
	}
	defer reloaded.Close()

	if reloaded.RevocationEpoch() != initialEpoch {
		t.Fatalf("reloaded epoch=%d, want %d", reloaded.RevocationEpoch(), initialEpoch)
	}
	if _, err := reloaded.VerifyAgentCert(tokenA, ScopeSwarmSeed, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected ErrAgentCertRevoked for agent-A after reload, got: %v", err)
	}
	if _, err := reloaded.VerifyAgentCert(tokenB, ScopeDropListen, now); err != nil {
		t.Fatalf("expected agent-B to remain valid after reload, got: %v", err)
	}

	// Re-approving agent-A issues a fresh valid cert with a newer serial, while old tokenA stays rejected.
	freshTokenA, _, err := reloaded.ApproveAgent("agent-A", "Swarm Seeder A", agentAPub, []string{ScopeSwarmSeed}, 2*time.Hour)
	if err != nil {
		t.Fatalf("re-ApproveAgent(agent-A): %v", err)
	}
	if _, err := reloaded.VerifyAgentCert(freshTokenA, ScopeSwarmSeed, time.Now().UTC()); err != nil {
		t.Fatalf("expected fresh agent-A cert to verify: %v", err)
	}
	if _, err := reloaded.VerifyAgentCert(tokenA, ScopeSwarmSeed, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected old revoked tokenA to stay rejected after re-approval, got: %v", err)
	}

	// RevokeAllAgents() ratchets global epoch and invalidates ALL prior certs (both agent-A and agent-B).
	newEpoch := reloaded.RevokeAllAgents()
	if newEpoch != initialEpoch+1 {
		t.Fatalf("RevokeAllAgents returned epoch %d, want %d", newEpoch, initialEpoch+1)
	}
	if _, err := reloaded.VerifyAgentCert(freshTokenA, ScopeSwarmSeed, time.Now().UTC()); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected freshTokenA rejected after RevokeAllAgents, got: %v", err)
	}
	if _, err := reloaded.VerifyAgentCert(tokenB, ScopeDropListen, time.Now().UTC()); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected tokenB rejected after RevokeAllAgents, got: %v", err)
	}
	if listed := reloaded.ListApprovedAgents(); len(listed) != 0 {
		t.Fatalf("expected 0 approved agents after RevokeAllAgents, got %d", len(listed))
	}
}

func TestWave105_HardeningTokenCapNarrowingQRNGPublicBundleAndFileSize(t *testing.T) {
	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	// P4-9: Token length cap (> 65536 bytes rejected).
	hugeToken := AgentApprovalCertPrefix + strings.Repeat("A", 65537)
	if _, err := ParseAgentApprovalCert(hugeToken); err == nil {
		t.Fatal("expected ParseAgentApprovalCert to reject token > 65536 bytes")
	}

	// P4-9: Re-approval narrowing rejects older broader-scope cert.
	agentPub := testAgentPubKeyHex(t)
	broadToken, _, err := auth.ApproveAgent("agent-narrow", "Narrow Test", agentPub, []string{ScopeDropListen, ScopeMeshExpose}, 1*time.Hour)
	if err != nil {
		t.Fatalf("ApproveAgent(broad): %v", err)
	}
	narrowToken, _, err := auth.ApproveAgent("agent-narrow", "Narrow Test", agentPub, []string{ScopeDropListen}, 1*time.Hour)
	if err != nil {
		t.Fatalf("ApproveAgent(narrow): %v", err)
	}
	now := time.Now().UTC()
	if _, err := auth.VerifyAgentCert(broadToken, ScopeMeshExpose, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected older broader-scope cert to be rejected with ErrAgentCertRevoked, got: %v", err)
	}
	if _, err := auth.VerifyAgentCert(narrowToken, ScopeDropListen, now); err != nil {
		t.Fatalf("expected newer narrower-scope cert to verify for granted scope: %v", err)
	}
	if _, err := auth.VerifyAgentCert(narrowToken, ScopeMeshExpose, now); !errors.Is(err, ErrAgentCertScopeDenied) {
		t.Fatalf("expected newer narrower-scope cert to deny removed scope, got: %v", err)
	}

	// P3-12: Public-key-only verification via ExportPublicBundle.
	bundle, err := auth.ExportPublicBundle()
	if err != nil {
		t.Fatalf("ExportPublicBundle: %v", err)
	}
	if _, err := VerifyAgentCertWithPublicBundle(bundle, narrowToken, ScopeDropListen, now); err != nil {
		t.Fatalf("VerifyAgentCertWithPublicBundle failed: %v", err)
	}

	// P4-8: FetchAndMixQRNG rejects non-HTTPS non-loopback URLs and rejects redirects.
	ctx := context.Background()
	if err := auth.FetchAndMixQRNG(ctx, "http://example.com/v1/qrng"); err == nil {
		t.Fatal("expected FetchAndMixQRNG to reject non-HTTPS non-loopback URL")
	}
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer redirectSrv.Close()
	if err := auth.FetchAndMixQRNG(ctx, redirectSrv.URL); err == nil {
		t.Fatal("expected FetchAndMixQRNG to reject HTTP redirect")
	}
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("quantum-entropy-bytes-1234567890"))
	}))
	defer okSrv.Close()
	if err := auth.FetchAndMixQRNG(ctx, okSrv.URL); err != nil {
		t.Fatalf("expected FetchAndMixQRNG to accept loopback 200 OK, got: %v", err)
	}

	// P5-6: LoadMachineRoot rejects oversized files (> 16 MiB).
	bigFile := filepath.Join(t.TempDir(), "oversized.enc")
	if err := os.WriteFile(bigFile, make([]byte, 16*1024*1024+1), 0600); err != nil {
		t.Fatalf("write oversized file: %v", err)
	}
	if _, err := LoadMachineRoot(bigFile, "any-pass"); err == nil {
		t.Fatal("expected LoadMachineRoot to reject file > 16 MiB")
	}

	// P3-12: Close zeroes keys and clears rootID.
	auth.Close()
	if auth.MachineID() != "" {
		t.Fatalf("expected empty MachineID after Close, got %q", auth.MachineID())
	}
}

func TestWave105_ConcurrentAuthorityOperationsRace(t *testing.T) {
	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	agentPub := testAgentPubKeyHex(t)
	token, _, err := auth.ApproveAgent("agent-concurrent", "Concurrent Agent", agentPub, []string{ScopeDropListen, ScopeStreamView}, 1*time.Hour)
	if err != nil {
		t.Fatalf("ApproveAgent: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			auth.MixEntropy([]byte{byte(idx), 0xAA, 0x55})
			if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Now().UTC()); err != nil {
				t.Errorf("concurrent VerifyAgentCert[%d] failed: %v", idx, err)
			}
			_ = auth.ListApprovedAgents()
			_ = auth.RevocationEpoch()
		}(i)
	}
	wg.Wait()
}
