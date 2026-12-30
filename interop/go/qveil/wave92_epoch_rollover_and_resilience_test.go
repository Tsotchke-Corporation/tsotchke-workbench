package qveil

import (
	"path/filepath"
	"testing"
	"time"
)

// Wave 92 Tests:
// 1. Seamless Dec 2026 -> Jan 2027 monthly epoch rollover:
//    - Issuer RotateEpoch("2027-01", keepPrev=true) publishes PreviousEpoch="2026-12" in SignedDirectory
//    - Updates PoWVerifier.Epoch to "2027-01"
//    - Guard VoucherVerifier synced from SignedDirectory accepts BOTH 2026-12 paid vouchers AND 2027-01 vouchers,
//      while rejecting stale 2025-01 vouchers and double-spends!
// 2. Cryptographically verified offline directory cache fallback.

func TestWave92_EpochRollover_ZeroDowntimeGraceWindow(t *testing.T) {
	if got := PreviousMonthEpoch("2027-01"); got != "2026-12" {
		t.Fatalf("PreviousMonthEpoch(2027-01) = %q, want 2026-12", got)
	}
	if got := PreviousMonthEpoch("2026-12"); got != "2026-11" {
		t.Fatalf("PreviousMonthEpoch(2026-12) = %q, want 2026-11", got)
	}

	issDec, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer(2026-12): %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	srv, err := NewIssuerHTTPServer(issDec, auth, nil, &StripeReceiptVerifier{SigningSecret: []byte("0123456789abcdef0123456789abcdef")}, time.Hour)
	if err != nil {
		t.Fatalf("NewIssuerHTTPServer: %v", err)
	}
	srv.PoWVerifier = &PoWTrialVerifier{Epoch: "2026-12", DifficultyBits: 16}

	// Mint a paid voucher in 2026-12 BEFORE rollover
	bDec, pendDec, err := NewBlindedVoucherRequest("2026-12", issDec.PublicKey())
	if err != nil {
		t.Fatalf("blind 2026-12: %v", err)
	}
	sigDec, err := issDec.BlindSign(bDec)
	if err != nil {
		t.Fatalf("sign 2026-12: %v", err)
	}
	vDec, err := pendDec.Finalize(sigDec)
	if err != nil {
		t.Fatalf("finalize 2026-12: %v", err)
	}

	// Rotate Issuer to 2027-01 with keepPrevEpoch=true
	issJan, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer(2027-01): %v", err)
	}
	if err := srv.RotateEpoch(issJan, true); err != nil {
		t.Fatalf("RotateEpoch(2027-01): %v", err)
	}
	if srv.PoWVerifier.GetEpoch() != "2027-01" {
		t.Fatalf("PoWVerifier.Epoch = %q, want 2027-01", srv.PoWVerifier.GetEpoch())
	}
	// Verify UpdateLiveRelays() (called every 60s by DirectoryHealthProber) preserves PreviousEpoch & PreviousIssuerRSAPubDER!
	if err := srv.UpdateLiveRelays(nil); err != nil {
		t.Fatalf("UpdateLiveRelays after RotateEpoch: %v", err)
	}

	// Verify SignedDirectory advertises BOTH 2027-01 and PreviousEpoch 2026-12
	srv.mu.RLock()
	sd := srv.signedDir
	srv.mu.RUnlock()
	if sd.Payload.Epoch != "2027-01" || sd.Payload.PreviousEpoch != "2026-12" || sd.Payload.PreviousIssuerRSAPubDER == "" {
		t.Fatalf("unexpected rotated directory payload: epoch=%q prev=%q hasPrevKey=%v",
			sd.Payload.Epoch, sd.Payload.PreviousEpoch, sd.Payload.PreviousIssuerRSAPubDER != "")
	}

	// Mint a new voucher in 2027-01
	bJan, pendJan, err := NewBlindedVoucherRequest("2027-01", issJan.PublicKey())
	if err != nil {
		t.Fatalf("blind 2027-01: %v", err)
	}
	sigJan, err := issJan.BlindSign(bJan)
	if err != nil {
		t.Fatalf("sign 2027-01: %v", err)
	}
	vJan, err := pendJan.Finalize(sigJan)
	if err != nil {
		t.Fatalf("finalize 2027-01: %v", err)
	}

	// Guard VoucherVerifier synced from rotated SignedDirectory
	actPK, err := ParseRSAPublicKeyDER(sd.Payload.IssuerRSAPubDER)
	if err != nil {
		t.Fatalf("parse active PK: %v", err)
	}
	prevPK, err := ParseRSAPublicKeyDER(sd.Payload.PreviousIssuerRSAPubDER)
	if err != nil {
		t.Fatalf("parse prev PK: %v", err)
	}
	guardVV, err := NewVoucherVerifier("2026-12", prevPK)
	if err != nil {
		t.Fatalf("NewVoucherVerifier: %v", err)
	}
	if err := guardVV.SetActiveAndGraceEpochs(sd.Payload.Epoch, actPK, sd.Payload.PreviousEpoch, prevPK); err != nil {
		t.Fatalf("SetActiveAndGraceEpochs: %v", err)
	}

	// BOTH 2026-12 (grace) and 2027-01 (active) MUST redeem cleanly!
	if err := guardVV.Redeem(vDec); err != nil {
		t.Fatalf("paid 2026-12 voucher rejected during grace window: %v", err)
	}
	if err := guardVV.Redeem(vJan); err != nil {
		t.Fatalf("new 2027-01 voucher rejected after rollover: %v", err)
	}
	// Replay of 2026-12 voucher MUST be rejected!
	if err := guardVV.Redeem(vDec); err == nil {
		t.Fatalf("double-spend of 2026-12 grace voucher succeeded!")
	}
	// Bogus stale epoch MUST be rejected!
	vOld := &AccessVoucher{Epoch: "2025-01", PreparedMessage: vDec.PreparedMessage, Signature: vDec.Signature}
	if err := guardVV.Redeem(vOld); err == nil {
		t.Fatalf("stale 2025-01 voucher was not rejected!")
	}
}

func TestWave92_SignedDirectoryCacheFallback(t *testing.T) {
	cacheFile := filepath.Join(t.TempDir(), "directory-cache.json")
	t.Setenv("QVEIL_DIRECTORY_CACHE", cacheFile)

	iss, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatalf("NewVoucherIssuer: %v", err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity: %v", err)
	}
	rsaDER, _ := EncodeRSAPublicKeyDER(iss.PublicKey())
	now := time.Now().UTC()
	sd, err := SignDirectory(DirectoryPayload{
		Version:         "QVEIL-DIR-V1",
		Epoch:           "2026-12",
		IssuedAtUnix:    now.Unix(),
		ExpiresAtUnix:   now.Add(time.Hour).Unix(),
		IssuerRSAPubDER: rsaDER,
	}, auth)
	if err != nil {
		t.Fatalf("SignDirectory: %v", err)
	}

	saveCachedSignedDirectory(sd)

	gotDir, gotPub, err := loadCachedSignedDirectory(auth.IDHex)
	if err != nil || gotDir == nil || gotPub == nil {
		t.Fatalf("loadCachedSignedDirectory failed: %v", err)
	}
	if gotDir.Payload.Epoch != "2026-12" {
		t.Fatalf("cached epoch = %q, want 2026-12", gotDir.Payload.Epoch)
	}

	// Wrong pinned authority MUST fail closed!
	if _, _, err := loadCachedSignedDirectory("0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatalf("expected wrong pinned authority to be rejected by cached directory loader")
	}
}
