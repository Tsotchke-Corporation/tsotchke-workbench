package qveil

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestWave29IPv6SubnetRateLimiting verifies that rotating the lower 64 bits of an IPv6 address
// within the same /64 prefix shares ONE rate-limit bucket (defeats IPv6 DoS bypass).
func TestWave29IPv6SubnetRateLimiting(t *testing.T) {
	rl := NewIPRateLimiter(1, 2)
	if !rl.Allow("[2001:db8:abcd:0001::1]:443") {
		t.Fatal("1st request should be allowed")
	}
	if !rl.Allow("[2001:db8:abcd:0001::2]:443") {
		t.Fatal("2nd burst request should be allowed")
	}
	// 3rd request from a DIFFERENT lower-64 host in the SAME /64 MUST be blocked!
	if rl.Allow("[2001:db8:abcd:0001::dead:beef]:443") {
		t.Fatal("IPv6 /64 rate-limit bypass: rotating low 64 bits bypassed bucket!")
	}
	// Different /64 subnet MUST still be allowed
	if !rl.Allow("[2001:db8:abcd:0002::1]:443") {
		t.Fatal("distinct /64 subnet was wrongly rate-limited")
	}
}

// TestWave29HandshakeFrameCapRejectsOversizedPreAuth verifies readJSONFrame enforces 128 KiB cap.
func TestWave29HandshakeFrameCapRejectsOversizedPreAuth(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(MaxHandshakeFrame+1))
	buf.Write(hdr[:])
	var dst map[string]any
	if err := readJSONFrame(&buf, &dst); err == nil || !strings.Contains(err.Error(), "invalid handshake frame length") {
		t.Fatalf("expected handshake frame cap rejection, got err=%v", err)
	}
}

// TestWave29PersistentRelayIdentityPreservesPinnedIDHex verifies StartGuardWithIdentity &
// StartExitWithIdentity preserve exact pinned IDHex across restarts.
func TestWave29PersistentRelayIdentityPreservesPinnedIDHex(t *testing.T) {
	guardID, err := GenerateScopedIdentity("guard_relay")
	if err != nil {
		t.Fatal(err)
	}
	g1, err := StartGuardWithIdentity("127.0.0.1:0", true, nil, guardID)
	if err != nil {
		t.Fatal(err)
	}
	id1 := g1.Identity.IDHex
	_ = g1.Close()

	g2, err := StartGuardWithIdentity("127.0.0.1:0", true, nil, guardID)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	if g2.Identity.IDHex != id1 {
		t.Fatalf("persistent guard identity changed across restart: %s != %s", g2.Identity.IDHex, id1)
	}
}

// TestWave29WhisperDeadDropGlobalBoxCapPreventsOOM verifies the 4096-box global cap rejects floods.
func TestWave29WhisperDeadDropGlobalBoxCapPreventsOOM(t *testing.T) {
	dd := NewWhisperDeadDropServer(time.Hour)
	// Pre-populate 4096 non-expired boxes
	dd.mu.Lock()
	for i := 0; i < 4096; i++ {
		tag := strings.Repeat("0", 60) + string([]byte{
			"0123456789abcdef"[(i>>12)&0xf],
			"0123456789abcdef"[(i>>8)&0xf],
			"0123456789abcdef"[(i>>4)&0xf],
			"0123456789abcdef"[i&0xf],
		})
		dd.boxes[tag] = []deadDropItem{{ID: "x", ExpiresAt: time.Now().Add(time.Hour)}}
	}
	dd.mu.Unlock()

	env := WhisperEnvelope{Ciphertext: make([]byte, WhisperCellSize+16)}
	raw, _ := json.Marshal(env)
	rec := httptest.NewRecorder()
	dd.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/whisper/drop/"+strings.Repeat("f", 64), bytes.NewReader(raw)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests at global dead-drop cap, got %d", rec.Code)
	}
}
