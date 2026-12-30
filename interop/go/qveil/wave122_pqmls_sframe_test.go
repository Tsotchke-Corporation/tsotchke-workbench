package qveil

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"testing"
)

func cloneCommitForTamper(src *PQMLSCommit) *PQMLSCommit {
	cp := *src
	cp.ActiveMembers = append([]string(nil), src.ActiveMembers...)
	if src.TargetLeaf != nil {
		tl := cloneLeafPublic(src.TargetLeaf.MemberID, *src.TargetLeaf)
		cp.TargetLeaf = &tl
	}
	cp.EncryptedShares = make(map[string]PQMLSEncryptedShare, len(src.EncryptedShares))
	for k, sh := range src.EncryptedShares {
		cp.EncryptedShares[k] = PQMLSEncryptedShare{
			MemberID:   sh.MemberID,
			EphX25519:  append([]byte(nil), sh.EphX25519...),
			MLKEMCt:    append([]byte(nil), sh.MLKEMCt...),
			Nonce:      append([]byte(nil), sh.Nonce...),
			Ciphertext: append([]byte(nil), sh.Ciphertext...),
		}
	}
	cp.Signature = PQMLSHybridSignature{
		SignerID:   src.Signature.SignerID,
		Ed25519Pub: append([]byte(nil), src.Signature.Ed25519Pub...),
		MLDSAPub:   append([]byte(nil), src.Signature.MLDSAPub...),
		Ed25519Sig: append([]byte(nil), src.Signature.Ed25519Sig...),
		MLDSASig:   append([]byte(nil), src.Signature.MLDSASig...),
	}
	return &cp
}

func cloneWelcomeForTamper(src *PQMLSWelcome) *PQMLSWelcome {
	cp := *src
	cp.ActiveMembers = append([]string(nil), src.ActiveMembers...)
	cp.MemberLeaves = make(map[string]PQMLSLeafPublic, len(src.MemberLeaves))
	for k, leaf := range src.MemberLeaves {
		cp.MemberLeaves[k] = cloneLeafPublic(k, leaf)
	}
	cp.EncryptedShare = PQMLSEncryptedShare{
		MemberID:   src.EncryptedShare.MemberID,
		EphX25519:  append([]byte(nil), src.EncryptedShare.EphX25519...),
		MLKEMCt:    append([]byte(nil), src.EncryptedShare.MLKEMCt...),
		Nonce:      append([]byte(nil), src.EncryptedShare.Nonce...),
		Ciphertext: append([]byte(nil), src.EncryptedShare.Ciphertext...),
	}
	cp.Signature = PQMLSHybridSignature{
		SignerID:   src.Signature.SignerID,
		Ed25519Pub: append([]byte(nil), src.Signature.Ed25519Pub...),
		MLDSAPub:   append([]byte(nil), src.Signature.MLDSAPub...),
		Ed25519Sig: append([]byte(nil), src.Signature.Ed25519Sig...),
		MLDSASig:   append([]byte(nil), src.Signature.MLDSASig...),
	}
	return &cp
}

func TestWave122PQMLS_SignedCommitAndWelcomeVerification(t *testing.T) {
	const groupID = "qveil-wave122-signed-mls"

	alice, err := NewPQMLSGroup(groupID, "alice")
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}

	bobLeaf, err := GeneratePQMLSLeafKeyPair("bob")
	if err != nil {
		t.Fatalf("GeneratePQMLSLeafKeyPair(bob): %v", err)
	}
	_, bobWelcome, err := alice.AddMember("bob", bobLeaf.Public)
	if err != nil {
		t.Fatalf("AddMember(bob): %v", err)
	}

	// --- Welcome tamper & signature rejection checks ---
	t.Run("WelcomeRejectsEd25519BitFlip", func(t *testing.T) {
		bad := cloneWelcomeForTamper(bobWelcome)
		bad.Signature.Ed25519Sig[0] ^= 0x01
		if _, err := JoinPQMLSGroup(bad, bobLeaf); !errors.Is(err, ErrInvalidWelcomeSignature) {
			t.Fatalf("expected ErrInvalidWelcomeSignature on Ed25519 bit-flip, got %v", err)
		}
	})

	t.Run("WelcomeRejectsMLDSA87BitFlip", func(t *testing.T) {
		bad := cloneWelcomeForTamper(bobWelcome)
		bad.Signature.MLDSASig[len(bad.Signature.MLDSASig)/2] ^= 0x01
		if _, err := JoinPQMLSGroup(bad, bobLeaf); !errors.Is(err, ErrInvalidWelcomeSignature) {
			t.Fatalf("expected ErrInvalidWelcomeSignature on ML-DSA-87 bit-flip, got %v", err)
		}
	})

	t.Run("WelcomeRejectsTamperedEncryptedShare", func(t *testing.T) {
		bad := cloneWelcomeForTamper(bobWelcome)
		bad.EncryptedShare.Ciphertext[0] ^= 0x80
		if _, err := JoinPQMLSGroup(bad, bobLeaf); !errors.Is(err, ErrInvalidWelcomeSignature) {
			t.Fatalf("expected ErrInvalidWelcomeSignature on tampered EncryptedShare, got %v", err)
		}
	})

	t.Run("WelcomeRejectsMITMSenderKeySubstitution", func(t *testing.T) {
		malloryLeaf, err := GeneratePQMLSLeafKeyPair("alice")
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(mallory): %v", err)
		}
		forged := cloneWelcomeForTamper(bobWelcome)
		// Attacker replaces alice's public leaf & re-signs Welcome with attacker's keys
		forged.MemberLeaves["alice"] = cloneLeafPublic("alice", malloryLeaf.Public)
		forged.TreeHash = computeMLSTreeHash(forged.GroupID, forged.MemberLeaves)
		if err := signWelcome(forged, malloryLeaf); err != nil {
			t.Fatalf("signWelcome(forged): %v", err)
		}
		// With pinned expected sender identity, MITM key swap MUST fail closed!
		if _, err := ProcessWelcome(forged, bobLeaf, &alice.SelfLeaf.Public); !errors.Is(err, ErrUnauthorizedCommitSigner) {
			t.Fatalf("expected ErrUnauthorizedCommitSigner on MITM welcome key substitution, got %v", err)
		}
		// Also test unpinned signature-pubkey mismatch against MemberLeaves
		mismatch := cloneWelcomeForTamper(bobWelcome)
		mismatch.Signature.Ed25519Pub = append([]byte(nil), malloryLeaf.Public.Ed25519Pub...)
		if _, err := JoinPQMLSGroup(mismatch, bobLeaf); !errors.Is(err, ErrUnauthorizedCommitSigner) {
			t.Fatalf("expected ErrUnauthorizedCommitSigner on mismatched welcome signer pubkey, got %v", err)
		}
	})

	// Valid Welcome with pinned sender succeeds
	bob, err := ProcessWelcome(bobWelcome, bobLeaf, &alice.SelfLeaf.Public)
	if err != nil {
		t.Fatalf("ProcessWelcome(valid): %v", err)
	}

	// Add Carol -> produces a Commit for Bob to verify
	carolLeaf, err := GeneratePQMLSLeafKeyPair("carol")
	if err != nil {
		t.Fatalf("GeneratePQMLSLeafKeyPair(carol): %v", err)
	}
	addCarolCommit, carolWelcome, err := alice.AddMember("carol", carolLeaf.Public)
	if err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}

	// --- Commit tamper & signature rejection checks (MUST NOT mutate Bob's state!) ---
	origBobEpoch := bob.CurrentEpoch()
	origBobMembers := bob.MemberCount()
	origBobTree := bob.treeHash
	origBobTranscript := bob.transcriptHash

	assertBobUnchanged := func(t *testing.T, label string) {
		t.Helper()
		if bob.CurrentEpoch() != origBobEpoch || bob.MemberCount() != origBobMembers ||
			bob.treeHash != origBobTree || bob.transcriptHash != origBobTranscript {
			t.Fatalf("%s mutated Bob's group state! epoch=%d members=%d", label, bob.CurrentEpoch(), bob.MemberCount())
		}
	}

	t.Run("CommitRejectsEd25519BitFlip", func(t *testing.T) {
		bad := cloneCommitForTamper(addCarolCommit)
		bad.Signature.Ed25519Sig[17] ^= 0x04
		if err := bob.ProcessCommit(bad); !errors.Is(err, ErrInvalidCommitSignature) {
			t.Fatalf("expected ErrInvalidCommitSignature on Ed25519 bit-flip, got %v", err)
		}
		assertBobUnchanged(t, "Ed25519BitFlip")
	})

	t.Run("CommitRejectsMLDSA87BitFlip", func(t *testing.T) {
		bad := cloneCommitForTamper(addCarolCommit)
		bad.Signature.MLDSASig[1024] ^= 0x02
		if err := bob.ProcessCommit(bad); !errors.Is(err, ErrInvalidCommitSignature) {
			t.Fatalf("expected ErrInvalidCommitSignature on ML-DSA-87 bit-flip, got %v", err)
		}
		assertBobUnchanged(t, "MLDSA87BitFlip")
	})

	t.Run("CommitRejectsTamperedEncryptedShare", func(t *testing.T) {
		bad := cloneCommitForTamper(addCarolCommit)
		sh := bad.EncryptedShares["bob"]
		sh.MLKEMCt[0] ^= 0x01
		bad.EncryptedShares["bob"] = sh
		if err := bob.ProcessCommit(bad); !errors.Is(err, ErrInvalidCommitSignature) {
			t.Fatalf("expected ErrInvalidCommitSignature on tampered MLKEMCt, got %v", err)
		}
		assertBobUnchanged(t, "TamperedMLKEMCt")
	})

	t.Run("CommitRejectsMITMKeySwap", func(t *testing.T) {
		mallory, err := GeneratePQMLSLeafKeyPair("alice")
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(mallory): %v", err)
		}
		forged := cloneCommitForTamper(addCarolCommit)
		if err := signCommit(forged, mallory); err != nil {
			t.Fatalf("signCommit(mallory): %v", err)
		}
		if err := bob.ProcessCommit(forged); !errors.Is(err, ErrUnauthorizedCommitSigner) {
			t.Fatalf("expected ErrUnauthorizedCommitSigner on MITM key swap, got %v", err)
		}
		assertBobUnchanged(t, "MITMKeySwap")
	})

	t.Run("CommitRejectsUnknownSigner", func(t *testing.T) {
		stranger, err := GeneratePQMLSLeafKeyPair("mallory-stranger")
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(stranger): %v", err)
		}
		forged := cloneCommitForTamper(addCarolCommit)
		forged.ActorID = "mallory-stranger"
		if err := signCommit(forged, stranger); err != nil {
			t.Fatalf("signCommit(stranger): %v", err)
		}
		if err := bob.ProcessCommit(forged); !errors.Is(err, ErrUnauthorizedCommitSigner) {
			t.Fatalf("expected ErrUnauthorizedCommitSigner on unknown signer, got %v", err)
		}
		assertBobUnchanged(t, "UnknownSigner")
	})

	t.Run("CommitRejectsWrongEpoch", func(t *testing.T) {
		wrongEp := cloneCommitForTamper(addCarolCommit)
		wrongEp.Epoch = addCarolCommit.Epoch + 5
		if err := bob.ProcessCommit(wrongEp); err == nil {
			t.Fatal("expected error on wrong-epoch commit")
		}
		assertBobUnchanged(t, "WrongEpoch")
	})

	// Valid Commit succeeds on Bob and Carol joins cleanly
	if err := bob.ApplyCommit(addCarolCommit); err != nil {
		t.Fatalf("bob ApplyCommit(valid): %v", err)
	}
	carol, err := JoinPQMLSGroup(carolWelcome, carolLeaf)
	if err != nil {
		t.Fatalf("JoinPQMLSGroup(carol): %v", err)
	}

	// Remove Carol -> Carol CANNOT subsequently sign a valid commit for Alice or Bob!
	removeCarolCommit, err := alice.RemoveMember("carol")
	if err != nil {
		t.Fatalf("RemoveMember(carol): %v", err)
	}
	if err := bob.ProcessCommit(removeCarolCommit); err != nil {
		t.Fatalf("bob ProcessCommit(remove carol): %v", err)
	}
	if err := carol.ProcessCommit(removeCarolCommit); !errors.Is(err, ErrMemberRevoked) {
		t.Fatalf("expected ErrMemberRevoked for carol processing own removal, got %v", err)
	}

	// Construct a commit signed by removed member Carol at epoch 4 and attempt delivery to Bob
	ghostLeaf, err := GeneratePQMLSLeafKeyPair("ghost")
	if err != nil {
		t.Fatalf("GeneratePQMLSLeafKeyPair(ghost): %v", err)
	}
	removedCommit := &PQMLSCommit{
		GroupID:        groupID,
		Epoch:          bob.CurrentEpoch() + 1,
		Action:         "add",
		ActorID:        "carol",
		TargetMemberID: "ghost",
		TargetLeaf:     &ghostLeaf.Public,
		ActiveMembers:  []string{"alice", "bob", "ghost"},
	}
	if err := signCommit(removedCommit, carolLeaf); err != nil {
		t.Fatalf("signCommit(removed carol): %v", err)
	}
	if err := bob.ProcessCommit(removedCommit); !errors.Is(err, ErrUnauthorizedCommitSigner) {
		t.Fatalf("expected ErrUnauthorizedCommitSigner for commit from removed member carol, got %v", err)
	}
}

func TestWave122PQMLS_UpdateLeafRotationAndPCS(t *testing.T) {
	const groupID = "qveil-wave122-update-pcs"

	alice, err := NewPQMLSGroup(groupID, "alice")
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	bobLeaf, err := GeneratePQMLSLeafKeyPair("bob")
	if err != nil {
		t.Fatalf("GeneratePQMLSLeafKeyPair(bob): %v", err)
	}
	_, bobWelcome, err := alice.AddMember("bob", bobLeaf.Public)
	if err != nil {
		t.Fatalf("AddMember(bob): %v", err)
	}
	bob, err := JoinPQMLSGroup(bobWelcome, bobLeaf)
	if err != nil {
		t.Fatalf("JoinPQMLSGroup(bob): %v", err)
	}

	carolLeaf, err := GeneratePQMLSLeafKeyPair("carol")
	if err != nil {
		t.Fatalf("GeneratePQMLSLeafKeyPair(carol): %v", err)
	}
	addCarolCommit, carolWelcome, err := alice.AddMember("carol", carolLeaf.Public)
	if err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}
	if err := bob.ProcessCommit(addCarolCommit); err != nil {
		t.Fatalf("bob ProcessCommit(add carol): %v", err)
	}
	carol, err := JoinPQMLSGroup(carolWelcome, carolLeaf)
	if err != nil {
		t.Fatalf("JoinPQMLSGroup(carol): %v", err)
	}

	// Capture Bob's pre-Update leaf keys (simulating compromise of Bob's old leaf KEM keys!)
	compromisedOldBobLeaf := &PQMLSLeafKeyPair{
		MemberID:    bob.SelfLeaf.MemberID,
		X25519Priv:  bob.SelfLeaf.X25519Priv,
		MLKEMPriv:   bob.SelfLeaf.MLKEMPriv,
		Ed25519Priv: bob.SelfLeaf.Ed25519Priv,
		MLDSAPriv:   bob.SelfLeaf.MLDSAPriv,
		Public:      cloneLeafPublic("bob", bob.SelfLeaf.Public),
	}
	epBefore := bob.CurrentEpoch()
	keyBefore, _, err := bob.ExportSFrameKey("alice", epBefore)
	if err != nil {
		t.Fatalf("ExportSFrameKey(before): %v", err)
	}

	// Bob executes Update() -> rotates X25519 + ML-KEM-1024 leaf keys & advances epoch!
	updateCommit, err := bob.Update()
	if err != nil {
		t.Fatalf("bob.Update(): %v", err)
	}
	if updateCommit.Action != "update" || updateCommit.ActorID != "bob" || updateCommit.TargetMemberID != "bob" {
		t.Fatalf("unexpected update commit metadata: %+v", updateCommit)
	}
	if bob.CurrentEpoch() != epBefore+1 {
		t.Fatalf("expected epoch %d after Update, got %d", epBefore+1, bob.CurrentEpoch())
	}

	// Verify KEM keys rotated while identity signing keys remained pinned!
	if bytes.Equal(compromisedOldBobLeaf.Public.X25519Pub, bob.SelfLeaf.Public.X25519Pub) {
		t.Fatal("Update() did not rotate Bob's X25519 leaf key")
	}
	if bytes.Equal(compromisedOldBobLeaf.Public.MLKEMPub, bob.SelfLeaf.Public.MLKEMPub) {
		t.Fatal("Update() did not rotate Bob's ML-KEM-1024 leaf key")
	}
	if !bytes.Equal(compromisedOldBobLeaf.Public.Ed25519Pub, bob.SelfLeaf.Public.Ed25519Pub) ||
		!bytes.Equal(compromisedOldBobLeaf.Public.MLDSAPub, bob.SelfLeaf.Public.MLDSAPub) {
		t.Fatal("Update() must preserve long-term Ed25519 + ML-DSA-87 identity signing keys")
	}

	// Tampered Update commit (trying to hijack another member or mutate signature) MUST be rejected
	badUpdate := cloneCommitForTamper(updateCommit)
	badUpdate.Signature.MLDSASig[0] ^= 0x01
	if err := alice.ProcessCommit(badUpdate); !errors.Is(err, ErrInvalidCommitSignature) {
		t.Fatalf("expected ErrInvalidCommitSignature on tampered Update commit, got %v", err)
	}

	// Alice and Carol apply Bob's signed Update commit
	if err := alice.ProcessCommit(updateCommit); err != nil {
		t.Fatalf("alice ProcessCommit(update): %v", err)
	}
	if err := carol.ProcessCommit(updateCommit); err != nil {
		t.Fatalf("carol ProcessCommit(update): %v", err)
	}

	epAfter := bob.CurrentEpoch()
	aliceKey, aliceSalt, err := alice.ExportSFrameKey("alice", epAfter)
	if err != nil {
		t.Fatalf("alice ExportSFrameKey(epAfter): %v", err)
	}
	bobKey, bobSalt, err := bob.ExportSFrameKey("alice", epAfter)
	if err != nil {
		t.Fatalf("bob ExportSFrameKey(epAfter): %v", err)
	}
	carolKey, carolSalt, err := carol.ExportSFrameKey("alice", epAfter)
	if err != nil {
		t.Fatalf("carol ExportSFrameKey(epAfter): %v", err)
	}
	if aliceKey != bobKey || aliceKey != carolKey || aliceSalt != bobSalt || aliceSalt != carolSalt {
		t.Fatal("post-Update SFrame keys diverged across group members")
	}
	if aliceKey == keyBefore {
		t.Fatal("PCS violation: post-Update epoch key equals pre-Update epoch key")
	}

	// PCS proof: Alice issues a next commit (Update) -> encrypted share for Bob MUST NOT decrypt
	// with Bob's compromised old leaf KEM keys, but MUST decrypt with Bob's rotated leaf keys!
	aliceUpdate, err := alice.Update()
	if err != nil {
		t.Fatalf("alice.Update(): %v", err)
	}
	bobShare := aliceUpdate.EncryptedShares["bob"]
	aad := buildMLSShareAAD(groupID, aliceUpdate.Epoch, "bob", "commit-update", aliceUpdate.TreeHash, aliceUpdate.TranscriptHash)
	if _, err := openPQMLSShare(compromisedOldBobLeaf, bobShare, aad); err == nil {
		t.Fatal("PCS VIOLATION: compromised pre-Update leaf KEM keys decrypted post-Update share for Bob")
	}
	if err := bob.ProcessCommit(aliceUpdate); err != nil {
		t.Fatalf("bob ProcessCommit(aliceUpdate) with rotated keys failed: %v", err)
	}
	if err := carol.ProcessCommit(aliceUpdate); err != nil {
		t.Fatalf("carol ProcessCommit(aliceUpdate): %v", err)
	}
}

func TestWave122PQMLS_ForwardSecretEpochEvictionAndZeroization(t *testing.T) {
	const groupID = "qveil-wave122-epoch-eviction"

	alice, err := NewPQMLSGroup(groupID, "alice")
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	if alice.MaxRetainedEpochs() != MaxRetainedEpochs || MaxRetainedEpochs != 2 {
		t.Fatalf("expected default MaxRetainedEpochs=2, got %d (const %d)", alice.MaxRetainedEpochs(), MaxRetainedEpochs)
	}

	// Capture heap pointers to epoch 0, 1, 2 secret buffers so we can verify in-place zeroization!
	ep0Ptr := alice.epochSecrets[0]
	if ep0Ptr == nil || *ep0Ptr == ([32]byte{}) {
		t.Fatal("epoch 0 secret should be non-zero initially")
	}

	// Encrypt a frame at epoch 0 before eviction
	ep0Key, ep0Salt, err := alice.ExportSFrameKey("alice", 0)
	if err != nil {
		t.Fatalf("ExportSFrameKey(0): %v", err)
	}
	ep0Ct, err := SFrameEncrypt(ep0Key, ep0Salt, 1, 1, []byte("ep0"), []byte("secret-at-epoch-0"))
	if err != nil {
		t.Fatalf("SFrameEncrypt(ep0): %v", err)
	}

	// Advance epoch 0 -> 1 via Update(): both {0, 1} retained (grace window = 2)
	if _, err := alice.Update(); err != nil {
		t.Fatalf("Update(->1): %v", err)
	}
	ep1Ptr := alice.epochSecrets[1]
	if ep1Ptr == nil || *ep1Ptr == ([32]byte{}) {
		t.Fatal("epoch 1 secret should be non-zero")
	}
	if alice.RetainedEpochCount() != 2 {
		t.Fatalf("at epoch 1 expected 2 retained epochs, got %d", alice.RetainedEpochCount())
	}
	if _, _, err := alice.ExportSFrameKey("alice", 0); err != nil {
		t.Fatalf("epoch 0 should still be in grace window at epoch 1: %v", err)
	}

	// Advance epoch 1 -> 2: epoch 0 MUST be evicted AND zeroized byte-for-byte!
	if _, err := alice.Update(); err != nil {
		t.Fatalf("Update(->2): %v", err)
	}
	if alice.RetainedEpochCount() != 2 {
		t.Fatalf("at epoch 2 expected 2 retained epochs, got %d", alice.RetainedEpochCount())
	}
	var allZero [32]byte
	if *ep0Ptr != allZero {
		t.Fatalf("FORWARD SECRECY VIOLATION: evicted epoch 0 secret buffer was NOT zeroized: %x", *ep0Ptr)
	}
	if _, exists := alice.epochSecrets[0]; exists {
		t.Fatal("evicted epoch 0 still present in epochSecrets map")
	}
	if _, _, err := alice.ExportSFrameKey("alice", 0); !errors.Is(err, ErrEpochEvicted) {
		t.Fatalf("expected ErrEpochEvicted for evicted epoch 0, got %v", err)
	}
	if _, err := alice.DecryptSFrame("alice", 0, 1, 1, []byte("ep0"), ep0Ct); !errors.Is(err, ErrEpochEvicted) {
		t.Fatalf("expected ErrEpochEvicted from DecryptSFrame on evicted epoch 0, got %v", err)
	}
	// Epoch 1 is still in grace window
	if _, _, err := alice.ExportSFrameKey("alice", 1); err != nil {
		t.Fatalf("epoch 1 should remain available in grace window at epoch 2: %v", err)
	}

	// Advance epoch 2 -> 3: epoch 1 MUST be evicted & zeroized!
	if _, err := alice.Update(); err != nil {
		t.Fatalf("Update(->3): %v", err)
	}
	if *ep1Ptr != allZero {
		t.Fatalf("FORWARD SECRECY VIOLATION: evicted epoch 1 secret buffer was NOT zeroized: %x", *ep1Ptr)
	}
	if _, _, err := alice.ExportSFrameKey("alice", 1); !errors.Is(err, ErrEpochEvicted) {
		t.Fatalf("expected ErrEpochEvicted for evicted epoch 1, got %v", err)
	}

	// Tighten retention window to 1 -> immediately evicts and zeroizes epoch 2!
	ep2Ptr := alice.epochSecrets[2]
	alice.SetMaxRetainedEpochs(1)
	if alice.RetainedEpochCount() != 1 {
		t.Fatalf("expected 1 retained epoch after SetMaxRetainedEpochs(1), got %d", alice.RetainedEpochCount())
	}
	if *ep2Ptr != allZero {
		t.Fatalf("expected epoch 2 secret buffer zeroized after SetMaxRetainedEpochs(1), got %x", *ep2Ptr)
	}
	if _, _, err := alice.ExportSFrameKey("alice", 2); !errors.Is(err, ErrEpochEvicted) {
		t.Fatalf("expected ErrEpochEvicted for epoch 2 after SetMaxRetainedEpochs(1), got %v", err)
	}
	if _, _, err := alice.ExportSFrameKey("alice", 3); err != nil {
		t.Fatalf("current epoch 3 must still be retained: %v", err)
	}
}

func TestWave122PQMLS_SFrame1024BitReplayWindow(t *testing.T) {
	const (
		groupID = "qveil-wave122-sframe-replay"
		sender  = "alice"
		kid     = uint64(0x1220001)
		epoch   = uint64(0)
	)
	alice, err := NewPQMLSGroup(groupID, sender)
	if err != nil {
		t.Fatalf("NewPQMLSGroup: %v", err)
	}
	key, salt, err := alice.ExportSFrameKey(sender, epoch)
	if err != nil {
		t.Fatalf("ExportSFrameKey: %v", err)
	}

	dec := NewSFrameDecryptor()
	meta := []byte("wave122-meta")

	seal := func(k [32]byte, s [12]byte, senderKID, ctr uint64, msg string) []byte {
		ct, err := SFrameEncrypt(k, s, senderKID, ctr, meta, []byte(msg))
		if err != nil {
			t.Fatalf("SFrameEncrypt(ctr=%d): %v", ctr, err)
		}
		return ct
	}

	// 1. Sequential frames 0..5 succeed
	saved := make(map[uint64][]byte)
	for ctr := uint64(0); ctr <= 5; ctr++ {
		ct := seal(key, salt, kid, ctr, fmt.Sprintf("pkt-%d", ctr))
		saved[ctr] = ct
		plain, err := dec.Decrypt(epoch, key, salt, kid, ctr, meta, ct)
		if err != nil {
			t.Fatalf("Decrypt(ctr=%d): %v", ctr, err)
		}
		if string(plain) != fmt.Sprintf("pkt-%d", ctr) {
			t.Fatalf("plaintext mismatch at ctr=%d", ctr)
		}
	}

	// 2. Exact duplicate replay MUST fail with ErrSFrameReplay
	if _, err := dec.Decrypt(epoch, key, salt, kid, 3, meta, saved[3]); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("expected ErrSFrameReplay on duplicate ctr=3, got %v", err)
	}

	// 3. CRITICAL DoS INVARIANT: Forged packet with counter=999999 MUST fail AEAD
	//    and MUST NOT advance maxCounter!
	forgedHigh := seal(key, salt, kid, 999999, "forged")
	forgedHigh[len(forgedHigh)-1] ^= 0x01 // corrupt GCM tag
	if _, err := dec.Decrypt(epoch, key, salt, kid, 999999, meta, forgedHigh); err == nil {
		t.Fatal("forged ciphertext with ctr=999999 MUST fail authentication")
	} else if errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("forged high counter should fail AEAD, not replay: %v", err)
	}
	maxCtr, initd := dec.WindowState(epoch, kid)
	if !initd || maxCtr != 5 {
		t.Fatalf("FORGED PACKET POISONED WINDOW: maxCounter=%d (want 5)", maxCtr)
	}
	// Legitimate counter 6 MUST still succeed cleanly!
	ct6 := seal(key, salt, kid, 6, "pkt-6")
	if plain, err := dec.Decrypt(epoch, key, salt, kid, 6, meta, ct6); err != nil || string(plain) != "pkt-6" {
		t.Fatalf("legitimate ctr=6 failed after forged ctr=999999: plain=%q err=%v", plain, err)
	}

	// Unseen (epoch, kid) with forged packet MUST NOT allocate/initialize a window
	if _, err := dec.Decrypt(99, key, salt, 0xdeadbeef, 12345, meta, forgedHigh); err == nil {
		t.Fatal("forged packet on unseen (epoch, kid) must fail")
	}
	if _, unseenInit := dec.WindowState(99, 0xdeadbeef); unseenInit {
		t.Fatal("forged packet initialized replay window for unseen (epoch, kid)")
	}

	// 4. Advance maxCounter to 2000 and verify exact 1024-bit sliding window boundaries:
	//    - Valid out-of-order range: [2000 - 1023, 1999] = [977, 1999]
	//    - Invalid (too old): <= 976 (since 976 + 1024 <= 2000)
	ct2000 := seal(key, salt, kid, 2000, "pkt-2000")
	if _, err := dec.Decrypt(epoch, key, salt, kid, 2000, meta, ct2000); err != nil {
		t.Fatalf("Decrypt(2000): %v", err)
	}
	for _, ooo := range []uint64{1999, 1936, 1500, 1024, 978, 977} {
		ct := seal(key, salt, kid, ooo, fmt.Sprintf("ooo-%d", ooo))
		plain, err := dec.Decrypt(epoch, key, salt, kid, ooo, meta, ct)
		if err != nil || string(plain) != fmt.Sprintf("ooo-%d", ooo) {
			t.Fatalf("out-of-order ctr=%d (delta=%d) should succeed: plain=%q err=%v", ooo, 2000-ooo, plain, err)
		}
		// Exact replay of every accepted out-of-order counter (including lower boundary 977!) MUST fail!
		if _, err := dec.Decrypt(epoch, key, salt, kid, ooo, meta, ct); !errors.Is(err, ErrSFrameReplay) {
			t.Fatalf("replay of out-of-order ctr=%d must return ErrSFrameReplay, got %v", ooo, err)
		}
	}

	// Exact out-of-window boundary: ctr = 976 (976 + 1024 == 2000 <= maxCounter) MUST fail!
	for _, old := range []uint64{976, 975, 500, 0} {
		ct := seal(key, salt, kid, old, fmt.Sprintf("old-%d", old))
		if _, err := dec.Decrypt(epoch, key, salt, kid, old, meta, ct); !errors.Is(err, ErrSFrameReplay) {
			t.Fatalf("out-of-window ctr=%d (max=2000) must return ErrSFrameReplay, got %v", old, err)
		}
	}

	// 5. Word-boundary shifts (63, 64, 65, 1023) & uint64 MaxUint64 overflow safety
	var w SFrameReplayWindow
	if err := w.Mark(0); err != nil {
		t.Fatalf("Mark(0): %v", err)
	}
	if err := w.Mark(64); err != nil {
		t.Fatalf("Mark(64): %v", err)
	}
	if err := w.Check(0); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("after shift 64, ctr=0 should be marked seen, got %v", err)
	}
	if err := w.Mark(1023); err != nil {
		t.Fatalf("Mark(1023): %v", err)
	}
	if err := w.Check(0); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("at max=1023, ctr=0 (bit 1023) must still be marked seen, got %v", err)
	}
	if err := w.Check(64); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("at max=1023, ctr=64 must still be marked seen, got %v", err)
	}
	if err := w.Check(1); err != nil {
		t.Fatalf("at max=1023, unseen ctr=1 must be allowed, got %v", err)
	}
	if err := w.Mark(1024); err != nil {
		t.Fatalf("Mark(1024): %v", err)
	}
	if err := w.Check(0); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("at max=1024, ctr=0 (delta 1024) must be rejected, got %v", err)
	}

	// MaxUint64 overflow-safety check
	var maxWin SFrameReplayWindow
	if err := maxWin.Mark(math.MaxUint64); err != nil {
		t.Fatalf("Mark(MaxUint64): %v", err)
	}
	if err := maxWin.Check(math.MaxUint64 - 1023); err != nil {
		t.Fatalf("MaxUint64 - 1023 must be inside window (no uint64 overflow): %v", err)
	}
	if err := maxWin.Mark(math.MaxUint64 - 1023); err != nil {
		t.Fatalf("Mark(MaxUint64 - 1023): %v", err)
	}
	if err := maxWin.Check(math.MaxUint64 - 1023); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("replay of MaxUint64 - 1023 must fail, got %v", err)
	}
	if err := maxWin.Check(math.MaxUint64 - 1024); !errors.Is(err, ErrSFrameReplay) {
		t.Fatalf("MaxUint64 - 1024 must be rejected as out-of-window, got %v", err)
	}

	// 6. Per-(epoch, kid) isolation
	ctOtherKID := seal(key, salt, kid+1, 2000, "other-kid")
	if _, err := dec.Decrypt(epoch, key, salt, kid+1, 2000, meta, ctOtherKID); err != nil {
		t.Fatalf("distinct KID must have independent replay window: %v", err)
	}
	ctOtherEpoch := seal(key, salt, kid, 2000, "other-epoch")
	if _, err := dec.Decrypt(epoch+1, key, salt, kid, 2000, meta, ctOtherEpoch); err != nil {
		t.Fatalf("distinct epoch must have independent replay window: %v", err)
	}

	// 7. Concurrent -race duplicate + out-of-order stress test on PQMLSGroup.DecryptSFrame
	const totalUnique = 200
	cts := make([][]byte, totalUnique)
	for i := 0; i < totalUnique; i++ {
		cts[i] = seal(key, salt, kid, uint64(i), fmt.Sprintf("race-%d", i))
	}

	// Launch 2 goroutines per counter (1 legitimate + 1 racing duplicate) in reverse/interleaved order
	var accepted atomic.Int64
	var replayed atomic.Int64
	var wg sync.WaitGroup
	for round := 0; round < 2; round++ {
		for i := totalUnique - 1; i >= 0; i-- {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := alice.DecryptSFrame(sender, epoch, kid, uint64(idx), meta, cts[idx])
				if err == nil {
					accepted.Add(1)
				} else if errors.Is(err, ErrSFrameReplay) {
					replayed.Add(1)
				} else {
					t.Errorf("unexpected error on ctr=%d: %v", idx, err)
				}
			}()
		}
	}
	wg.Wait()
	if accepted.Load() != totalUnique || replayed.Load() != totalUnique {
		t.Fatalf("concurrent replay race mismatch: accepted=%d replayed=%d (want %d/%d)",
			accepted.Load(), replayed.Load(), totalUnique, totalUnique)
	}
}

func TestWave122PQMLS_UFTMeshMidUploadEpochRotationAndRevocation(t *testing.T) {
	t.Run("MidUploadMemberRemovalRotatesChunkEpoch", func(t *testing.T) {
		const (
			groupID      = "qveil-wave122-midupload-rotate"
			publisherID  = "studio-pub"
			publisherKID = uint32(0x122A01)
			modelID      = "georefine-wave122"
			shardID      = "expert-mid-epoch-rotate"
			shardBytes   = 8 * SwarmChunkSize // 8 x 16 KiB = 128 KiB
		)

		pubID, err := GenerateScopedIdentity("wave122-pub")
		if err != nil {
			t.Fatalf("GenerateScopedIdentity: %v", err)
		}
		relay := NewBlindMeshRelay()
		pubGroup, err := NewPQMLSGroup(groupID, publisherID)
		if err != nil {
			t.Fatalf("NewPQMLSGroup: %v", err)
		}
		pubNode, err := NewUFTMeshNode(publisherID, publisherKID, pubGroup, relay, pubID)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(pub): %v", err)
		}

		// Add authorized peer + soon-to-be-revoked peer
		authLeaf, err := GeneratePQMLSLeafKeyPair("auth-peer")
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(auth): %v", err)
		}
		_, authWelcome, err := pubGroup.AddMember("auth-peer", authLeaf.Public)
		if err != nil {
			t.Fatalf("AddMember(auth): %v", err)
		}
		authGroup, err := JoinPQMLSGroup(authWelcome, authLeaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(auth): %v", err)
		}
		authNode, err := NewUFTMeshNode("auth-peer", 0x2001, authGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(auth): %v", err)
		}
		authNode.RegisterSender(publisherKID, publisherID)
		authCh, err := authNode.Subscribe(2, 2, 64)
		if err != nil {
			t.Fatalf("Subscribe(auth): %v", err)
		}
		defer authNode.Unsubscribe()

		revLeaf, err := GeneratePQMLSLeafKeyPair("revoked-peer")
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(revoked): %v", err)
		}
		addRevCommit, revWelcome, err := pubGroup.AddMember("revoked-peer", revLeaf.Public)
		if err != nil {
			t.Fatalf("AddMember(revoked): %v", err)
		}
		if err := authGroup.ProcessCommit(addRevCommit); err != nil {
			t.Fatalf("authGroup ProcessCommit(add revoked): %v", err)
		}
		revGroup, err := JoinPQMLSGroup(revWelcome, revLeaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(revoked): %v", err)
		}
		revNode, err := NewUFTMeshNode("revoked-peer", 0x2002, revGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(revoked): %v", err)
		}
		revNode.RegisterSender(publisherKID, publisherID)
		revCh, err := revNode.Subscribe(2, 2, 64)
		if err != nil {
			t.Fatalf("Subscribe(revoked): %v", err)
		}
		defer revNode.Unsubscribe()

		initialEpoch := pubGroup.CurrentEpoch()
		blob := make([]byte, shardBytes)
		if _, err := io.ReadFull(rand.Reader, blob); err != nil {
			t.Fatalf("rand blob: %v", err)
		}
		wantSum := sha256.Sum256(blob)
		wantHex := hex.EncodeToString(wantSum[:])

		// Mid-upload: right before chunk index 4, remove revoked-peer -> epoch rotates initialEpoch -> initialEpoch+1!
		var removeErr error
		pubNode.beforeWeightChunkHook = func(chunkIdx int) {
			if chunkIdx == 4 {
				rmCommit, err := pubGroup.RemoveMember("revoked-peer")
				if err != nil {
					removeErr = err
					return
				}
				if err := authGroup.ProcessCommit(rmCommit); err != nil {
					removeErr = err
					return
				}
				_ = revGroup.ProcessCommit(rmCommit) // expected ErrMemberRevoked
			}
		}

		res, err := pubNode.PublishWeightShard(modelID, shardID, "puc-q4", "sha256:tok", ShardKindExpert, blob)
		if err != nil {
			t.Fatalf("PublishWeightShard: %v", err)
		}
		if removeErr != nil {
			t.Fatalf("mid-upload RemoveMember hook error: %v", removeErr)
		}
		if res.Epoch != initialEpoch+1 {
			t.Fatalf("expected final publish epoch %d, got %d", initialEpoch+1, res.Epoch)
		}

		// Authorized peer receives chunks 0..3 at initialEpoch and chunks 4..7 at initialEpoch+1,
		// decrypts ALL 8, verifies Merkle proofs, and reassembles bit-exact!
		authReassembler, err := NewUFTWeightReassembler(res.Manifest, pubID.Public().IDHex, shardID)
		if err != nil {
			t.Fatalf("NewUFTWeightReassembler(auth): %v", err)
		}
		var firstWire []byte
		seenPre := 0
		seenPost := 0
		for i := 0; i < 8; i++ {
			raw := <-authCh
			if i == 0 {
				firstWire = append([]byte(nil), raw...)
			}
			hdr, meta, _, err := authNode.ReceiveWeightLeaf(raw, "", authReassembler)
			if err != nil {
				t.Fatalf("authNode ReceiveWeightLeaf(i=%d): %v", i, err)
			}
			if meta.ChunkIndex < 4 {
				if uint64(hdr.Epoch) != initialEpoch {
					t.Fatalf("chunk %d expected epoch %d, got %d", meta.ChunkIndex, initialEpoch, hdr.Epoch)
				}
				seenPre++
			} else {
				if uint64(hdr.Epoch) != initialEpoch+1 {
					t.Fatalf("LEAK: chunk %d encrypted under revoked epoch %d instead of %d",
						meta.ChunkIndex, hdr.Epoch, initialEpoch+1)
				}
				seenPost++
			}
		}
		if seenPre != 4 || seenPost != 4 {
			t.Fatalf("expected 4 pre-rotation and 4 post-rotation chunks, got %d/%d", seenPre, seenPost)
		}
		assembled, err := authReassembler.Assemble()
		if err != nil {
			t.Fatalf("authReassembler.Assemble: %v", err)
		}
		gotSum := sha256.Sum256(assembled)
		if hex.EncodeToString(gotSum[:]) != wantHex {
			t.Fatalf("reassembled SHA-256 mismatch across mid-upload epoch rotation")
		}

		// Replaying chunk 0 into authNode MUST be rejected by 1024-bit anti-replay window!
		if _, _, err := authNode.DecryptFrame(firstWire, ""); !errors.Is(err, ErrSFrameReplay) {
			t.Fatalf("expected ErrSFrameReplay on replayed UFTv2 frame, got %v", err)
		}

		// Revoked peer receives all 8 raw frames from blind relay, can decrypt ONLY pre-revocation
		// chunks 0..3, and MUST FAIL on ALL post-revocation chunks 4..7!
		revReassembler, err := NewUFTWeightReassembler(res.Manifest, pubID.Public().IDHex, shardID)
		if err != nil {
			t.Fatalf("NewUFTWeightReassembler(revoked): %v", err)
		}
		revOK := 0
		revFailed := 0
		for i := 0; i < 8; i++ {
			raw := <-revCh
			hdr, _, _, err := revNode.ReceiveWeightLeaf(raw, "", revReassembler)
			if i < 4 {
				if err != nil {
					t.Fatalf("revoked peer unexpectedly failed pre-revocation chunk %d: %v", i, err)
				}
				revOK++
			} else {
				if err == nil {
					t.Fatalf("REVOKED-EPOCH LEAK: revoked peer decrypted post-revocation chunk %d (epoch %d)!", i, hdr.Epoch)
				}
				revFailed++
			}
		}
		if revOK != 4 || revFailed != 4 {
			t.Fatalf("expected revoked peer 4 pre-revocation OK / 4 post-revocation rejected, got %d/%d", revOK, revFailed)
		}
	})

	t.Run("MidUploadLocalPublisherRevocationAbortsImmediately", func(t *testing.T) {
		const (
			groupID      = "qveil-wave122-pub-revoked"
			publisherID  = "pub-to-revoke"
			publisherKID = uint32(0x122B01)
		)
		relay := NewBlindMeshRelay()
		adminGroup, err := NewPQMLSGroup(groupID, "admin")
		if err != nil {
			t.Fatalf("NewPQMLSGroup: %v", err)
		}
		pubLeaf, err := GeneratePQMLSLeafKeyPair(publisherID)
		if err != nil {
			t.Fatalf("GeneratePQMLSLeafKeyPair(pub): %v", err)
		}
		_, pubWelcome, err := adminGroup.AddMember(publisherID, pubLeaf.Public)
		if err != nil {
			t.Fatalf("AddMember(pub): %v", err)
		}
		pubGroup, err := JoinPQMLSGroup(pubWelcome, pubLeaf)
		if err != nil {
			t.Fatalf("JoinPQMLSGroup(pub): %v", err)
		}
		pubNode, err := NewUFTMeshNode(publisherID, publisherKID, pubGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(pub): %v", err)
		}
		adminNode, err := NewUFTMeshNode("admin", 0x3001, adminGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode(admin): %v", err)
		}
		adminCh, err := adminNode.Subscribe(2, 2, 64)
		if err != nil {
			t.Fatalf("Subscribe(admin): %v", err)
		}
		defer adminNode.Unsubscribe()

		blob := make([]byte, 8*SwarmChunkSize)
		if _, err := io.ReadFull(rand.Reader, blob); err != nil {
			t.Fatalf("rand blob: %v", err)
		}

		// Right before chunk 3, admin revokes publisher and delivers authenticated removeCommit to pubGroup.
		pubNode.beforeWeightChunkHook = func(chunkIdx int) {
			if chunkIdx == 3 {
				rmCommit, err := adminGroup.RemoveMember(publisherID)
				if err != nil {
					t.Errorf("admin RemoveMember(pub): %v", err)
					return
				}
				if err := pubGroup.ProcessCommit(rmCommit); !errors.Is(err, ErrMemberRevoked) {
					t.Errorf("expected ErrMemberRevoked on pubGroup.ProcessCommit, got %v", err)
				}
			}
		}

		_, err = pubNode.PublishWeightShard("m1", "s1", "puc-q4", "sha256:t", ShardKindExpert, blob)
		if !errors.Is(err, ErrMemberRevoked) {
			t.Fatalf("expected PublishWeightShard to abort with ErrMemberRevoked, got %v", err)
		}
		// Exactly 3 chunks (0, 1, 2) must have been emitted before revocation at chunk 3!
		if len(adminCh) != 3 {
			t.Fatalf("expected exactly 3 chunks emitted before mid-upload revocation, got %d", len(adminCh))
		}
	})

	t.Run("ConcurrentEpochUpdateDuringUploadRaceFree", func(t *testing.T) {
		const (
			groupID      = "qveil-wave122-concurrent-rotate"
			publisherID  = "pub-race"
			publisherKID = uint32(0x122C01)
		)
		relay := NewBlindMeshRelay()
		pubGroup, err := NewPQMLSGroup(groupID, publisherID)
		if err != nil {
			t.Fatalf("NewPQMLSGroup: %v", err)
		}
		pubGroup.SetMaxRetainedEpochs(4)
		pubNode, err := NewUFTMeshNode(publisherID, publisherKID, pubGroup, relay, nil)
		if err != nil {
			t.Fatalf("NewUFTMeshNode: %v", err)
		}
		subCh, err := relay.Subscribe("observer", 2, 2, 64)
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		defer relay.Unsubscribe("observer")

		blob := make([]byte, 16*SwarmChunkSize)
		if _, err := io.ReadFull(rand.Reader, blob); err != nil {
			t.Fatalf("rand blob: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2; i++ {
				if _, err := pubGroup.Update(); err != nil {
					t.Errorf("concurrent pubGroup.Update(%d): %v", i, err)
				}
			}
		}()

		res, err := pubNode.PublishWeightShard("m-race", "s-race", "puc-q4", "sha256:r", ShardKindExpert, blob)
		wg.Wait()
		if err != nil {
			t.Fatalf("PublishWeightShard under concurrent Update: %v", err)
		}
		if res.ChunksSent != 16 {
			t.Fatalf("expected 16 chunks sent, got %d", res.ChunksSent)
		}
		// Every single emitted frame must decrypt cleanly under its own header epoch!
		for i := 0; i < 16; i++ {
			raw := <-subCh
			if _, _, err := pubNode.DecryptFrame(raw, publisherID); err != nil {
				t.Fatalf("DecryptFrame(chunk %d) under concurrent epoch rotation failed: %v", i, err)
			}
		}
	})
}
