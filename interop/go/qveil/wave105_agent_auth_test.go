package qveil

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	// 4. Not-yet-valid cert fails closed.
	if _, err := auth.VerifyAgentCert(token, ScopeDropListen, time.Unix(cert.NotBefore-1, 0).UTC()); !errors.Is(err, ErrAgentCertNotYetValid) {
		t.Fatalf("expected ErrAgentCertNotYetValid before NotBefore, got: %v", err)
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

func TestWave105_OneClickRevokeRatchetsEpochAndRejectsImmediately(t *testing.T) {
	dir := t.TempDir()
	rootPath := filepath.Join(dir, "machine-root.enc")
	passphrase := "revoke-ratchet-pass-105"

	auth, err := NewMachineRootAuthority()
	if err != nil {
		t.Fatalf("NewMachineRootAuthority: %v", err)
	}
	defer auth.Close()

	initialEpoch := auth.RevocationEpoch()
	agentPub := testAgentPubKeyHex(t)
	token, cert, err := auth.ApproveAgent(
		"agent-gamma",
		"Swarm Seeder",
		agentPub,
		[]string{ScopeSwarmSeed, ScopeDropListen},
		2*time.Hour,
	)
	if err != nil {
		t.Fatalf("ApproveAgent: %v", err)
	}
	if cert.RevocationEpoch != initialEpoch {
		t.Fatalf("cert.RevocationEpoch=%d, want %d", cert.RevocationEpoch, initialEpoch)
	}

	now := time.Now().UTC()
	if _, err := auth.VerifyAgentCert(token, ScopeSwarmSeed, now); err != nil {
		t.Fatalf("expected cert to verify before revocation: %v", err)
	}

	// 1-click revocation ratchets RevocationEpoch.
	newEpoch := auth.RevokeAgent("agent-gamma")
	if newEpoch != initialEpoch+1 {
		t.Fatalf("RevokeAgent returned epoch %d, want %d", newEpoch, initialEpoch+1)
	}
	if auth.RevocationEpoch() != newEpoch {
		t.Fatalf("auth.RevocationEpoch()=%d, want %d", auth.RevocationEpoch(), newEpoch)
	}

	// Revoked cert is immediately rejected.
	if _, err := auth.VerifyAgentCert(token, ScopeSwarmSeed, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected ErrAgentCertRevoked immediately after RevokeAgent, got: %v", err)
	}
	if listed := auth.ListApprovedAgents(); len(listed) != 0 {
		t.Fatalf("expected 0 active approved agents after revoke, got %d", len(listed))
	}

	// Persistence preserves ratcheted revocation epoch across reload.
	if err := auth.SaveMachineRoot(rootPath, passphrase); err != nil {
		t.Fatalf("SaveMachineRoot: %v", err)
	}
	reloaded, err := LoadMachineRoot(rootPath, passphrase)
	if err != nil {
		t.Fatalf("LoadMachineRoot: %v", err)
	}
	defer reloaded.Close()

	if reloaded.RevocationEpoch() != newEpoch {
		t.Fatalf("reloaded epoch=%d, want %d", reloaded.RevocationEpoch(), newEpoch)
	}
	if _, err := reloaded.VerifyAgentCert(token, ScopeSwarmSeed, now); !errors.Is(err, ErrAgentCertRevoked) {
		t.Fatalf("expected ErrAgentCertRevoked after reload, got: %v", err)
	}

	// Re-approving at the new epoch issues a fresh valid cert at newEpoch.
	freshToken, freshCert, err := reloaded.ApproveAgent("agent-gamma", "Swarm Seeder", agentPub, []string{ScopeSwarmSeed}, 2*time.Hour)
	if err != nil {
		t.Fatalf("re-ApproveAgent: %v", err)
	}
	if freshCert.RevocationEpoch != newEpoch {
		t.Fatalf("freshCert.RevocationEpoch=%d, want %d", freshCert.RevocationEpoch, newEpoch)
	}
	if _, err := reloaded.VerifyAgentCert(freshToken, ScopeSwarmSeed, time.Now().UTC()); err != nil {
		t.Fatalf("expected fresh cert at new epoch to verify: %v", err)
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
