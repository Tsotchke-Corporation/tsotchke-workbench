package qveil

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestQVeilWhisperEndToEndRatchetDeadDropAndAdversarial(t *testing.T) {
	alice, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewWhisperProfile()
	if err != nil {
		t.Fatal(err)
	}

	// 1. PreKeyBundle triple-family signature verification (and tamper rejection)
	if err := VerifyPreKeyBundle(bob.Bundle); err != nil {
		t.Fatalf("valid PreKeyBundle rejected: %v", err)
	}
	tampered := bob.Bundle
	tampered.KEMPub.HQCPub = append([]byte(nil), bob.Bundle.KEMPub.HQCPub...)
	tampered.KEMPub.HQCPub[0] ^= 0xff
	if err := VerifyPreKeyBundle(tampered); err == nil {
		t.Fatal("SECURITY FAILURE: tampered HQC-256 PreKeyBundle was accepted!")
	}

	// 2. Establish Zero-Lattice-SPOF (X25519 + HQC-256 + ML-KEM-1024) sessions
	aliceSess, err := NewWhisperInitiatorSession(alice, bob.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	bobSess, err := NewWhisperResponderSession(bob, alice.Identity.IDHex)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Alice sends short ("ok") and long messages -> wire ciphertext length MUST be identical (4112 bytes)
	env1, err := aliceSess.Encrypt([]byte("ok"), false)
	if err != nil {
		t.Fatal(err)
	}
	env2, err := aliceSess.Encrypt([]byte("This is a much longer confidential post-quantum message testing uniform 4096-byte padding!"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(env1.Ciphertext) != len(env2.Ciphertext) || len(env1.Ciphertext) != WhisperCellSize+16 {
		t.Fatalf("SIDE-CHANNEL FAILURE: non-uniform ciphertext lengths %d vs %d", len(env1.Ciphertext), len(env2.Ciphertext))
	}

	// 4. Route env1 through a Zero-Metadata RAM-only Dead-Drop Mailbox (authenticated burn-on-fetch)
	dd := NewWhisperDeadDropServer(time.Hour)
	dd.BurnSecret = []byte("test-whisper-burn-secret")
	ts := httptest.NewServer(dd.Handler())
	defer ts.Close()

	boxTag := WhisperMailboxTag(bob.Identity.IDHex, "2026-12-20")
	env1JSON, _ := json.Marshal(env1)
	dropResp, err := http.Post(ts.URL+"/v1/whisper/drop/"+boxTag, "application/json", bytes.NewReader(env1JSON))
	if err != nil || dropResp.StatusCode != http.StatusOK {
		t.Fatalf("dead-drop store failed: err=%v status=%v", err, dropResp)
	}
	dropResp.Body.Close()

	fetchReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/whisper/fetch/"+boxTag+"?burn=1", nil)
	fetchReq.Header.Set("X-QVeil-Burn-Secret", string(dd.BurnSecret))
	fetchResp, err := http.DefaultClient.Do(fetchReq)
	if err != nil || fetchResp.StatusCode != http.StatusOK {
		t.Fatalf("dead-drop fetch failed: err=%v status=%v", err, fetchResp)
	}
	var fetched struct {
		Messages []struct {
			Envelope WhisperEnvelope `json:"envelope"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(fetchResp.Body).Decode(&fetched); err != nil {
		t.Fatal(err)
	}
	fetchResp.Body.Close()
	if len(fetched.Messages) != 1 {
		t.Fatalf("expected 1 dead-drop message, got %d", len(fetched.Messages))
	}

	// Burn-on-fetch: second fetch MUST return 0 messages (zero trace in RAM)
	fetch2, _ := http.Get(ts.URL + "/v1/whisper/fetch/" + boxTag)
	var fetched2 struct {
		Messages []any `json:"messages"`
	}
	_ = json.NewDecoder(fetch2.Body).Decode(&fetched2)
	fetch2.Body.Close()
	if len(fetched2.Messages) != 0 {
		t.Fatalf("burn-on-fetch failed: %d messages remained in RAM", len(fetched2.Messages))
	}

	// 5. Bob decrypts env1 & env2
	pt1, err := bobSess.Decrypt(&fetched.Messages[0].Envelope)
	if err != nil || string(pt1) != "ok" {
		t.Fatalf("Bob decrypt env1 failed: err=%v pt=%q", err, string(pt1))
	}
	pt2, err := bobSess.Decrypt(env2)
	if err != nil || string(pt2) != "This is a much longer confidential post-quantum message testing uniform 4096-byte padding!" {
		t.Fatalf("Bob decrypt env2 failed: err=%v pt=%q", err, string(pt2))
	}

	// 6. Adversarial: replay env2 MUST FAIL CLOSED
	if _, err := bobSess.Decrypt(env2); err == nil {
		t.Fatal("SECURITY FAILURE: replayed whisper envelope was accepted!")
	}

	// 7. Continuous SPQR Post-Quantum Ratchet (Bob -> Alice with fresh X25519 + HQC-256 + ML-KEM-1024 break-in recovery!)
	replyEnv, err := bobSess.Encrypt([]byte("Ratcheted PQ reply from Bob!"), true)
	if err != nil {
		t.Fatal(err)
	}
	if replyEnv.Epoch != 1 || replyEnv.KEMCT == nil {
		t.Fatalf("expected PQ SPQR ratchet epoch=1 with KEMCT, got epoch=%d", replyEnv.Epoch)
	}
	replyPT, err := aliceSess.Decrypt(replyEnv)
	if err != nil || string(replyPT) != "Ratcheted PQ reply from Bob!" {
		t.Fatalf("Alice decrypt ratcheted PQ reply failed: err=%v pt=%q", err, string(replyPT))
	}

	// 8. Post-Quantum Group Channel with Forward-Secret Member Eviction
	grp, err := NewWhisperGroupChannel("ops-room-1", []string{alice.Identity.IDHex, bob.Identity.IDHex})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, ep, num, err := grp.SealGroupMessage(alice.Identity.IDHex, []byte("group secret"))
	if err != nil {
		t.Fatal(err)
	}
	gpt, err := grp.OpenGroupMessage(alice.Identity.IDHex, ep, num, nonce, ct)
	if err != nil || string(gpt) != "group secret" {
		t.Fatalf("group decrypt failed: %v", err)
	}
	if _, _, err := grp.RemoveMemberAndRekey(bob.Identity.IDHex); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := grp.SealGroupMessage(bob.Identity.IDHex, []byte("evicted")); err == nil {
		t.Fatal("SECURITY FAILURE: evicted group member was allowed to send!")
	}
}
