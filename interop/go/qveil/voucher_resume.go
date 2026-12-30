package qveil

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const DefaultResumptionTicketTTL = 24 * time.Hour

// ResumptionTicketIssuer mints and verifies RAM-only AEAD session resumption tickets
// on Guard relays. When a client redeems an RFC 9474 blind access pass, the Guard
// returns an opaque 24-hour ticket inside MsgVoucherAccepted so Wi-Fi blinks, 5G
// handoffs, and laptop sleeps can auto-reconnect via MsgVoucherResume WITHOUT burning
// another pass from the user's wallet and with ZERO disk state or payment linkability.
type ResumptionTicketIssuer struct {
	key []byte
	ttl time.Duration
}

// ResumptionClaims holds the verified claims of a RAM-only AEAD resumption ticket.
type ResumptionClaims struct {
	Epoch     string `json:"epoch"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

type voucherAcceptedPayload struct {
	ResumeTicket string `json:"resumeTicket,omitempty"`
}

func NewResumptionTicketIssuer(ttl time.Duration) *ResumptionTicketIssuer {
	if ttl <= 0 {
		ttl = DefaultResumptionTicketTTL
	}
	key := make([]byte, chacha20poly1305.KeySize)
	_, _ = io.ReadFull(rand.Reader, key)
	return &ResumptionTicketIssuer{key: key, ttl: ttl}
}

func (r *ResumptionTicketIssuer) Mint(epoch string) (string, error) {
	if r == nil || len(r.key) != chacha20poly1305.KeySize {
		return "", errors.New("resumption issuer not initialized")
	}
	aead, err := chacha20poly1305.New(r.key)
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims, err := json.Marshal(ResumptionClaims{
		Epoch:     epoch,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(r.ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, claims, []byte("qveil-resume-v1"))
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// VerifyForEpochs authenticates ticketB64, enforces expiration, and verifies that claims.Epoch
// matches activeEpoch or graceEpoch when either is non-empty.
func (r *ResumptionTicketIssuer) VerifyForEpochs(ticketB64, activeEpoch, graceEpoch string) (*ResumptionClaims, error) {
	if r == nil || len(r.key) != chacha20poly1305.KeySize {
		return nil, errors.New("resumption issuer not initialized")
	}
	raw, err := base64.RawURLEncoding.DecodeString(ticketB64)
	if err != nil {
		return nil, errors.New("malformed resumption ticket")
	}
	aead, err := chacha20poly1305.New(r.key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(raw) < ns+aead.Overhead() {
		return nil, errors.New("truncated resumption ticket")
	}
	pt, err := aead.Open(nil, raw[:ns], raw[ns:], []byte("qveil-resume-v1"))
	if err != nil {
		return nil, errors.New("invalid or rotated resumption ticket")
	}
	var claims ResumptionClaims
	if err := json.Unmarshal(pt, &claims); err != nil {
		return nil, errors.New("corrupt resumption ticket claims")
	}
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, errors.New("resumption ticket expired")
	}
	if activeEpoch != "" || graceEpoch != "" {
		matchesActive := activeEpoch != "" && claims.Epoch == activeEpoch
		matchesGrace := graceEpoch != "" && claims.Epoch == graceEpoch
		if !matchesActive && !matchesGrace {
			return nil, errors.New("resumption ticket epoch mismatch")
		}
	}
	return &claims, nil
}

func (r *ResumptionTicketIssuer) Verify(ticketB64 string) error {
	_, err := r.VerifyForEpochs(ticketB64, "", "")
	return err
}

func encodeVoucherAccepted(ticket string) []byte {
	if ticket == "" {
		return nil
	}
	b, _ := json.Marshal(voucherAcceptedPayload{ResumeTicket: ticket})
	return b
}

func decodeVoucherAcceptedTicket(payload []byte) string {
	if len(payload) == 0 {
		return ""
	}
	var p voucherAcceptedPayload
	if err := json.Unmarshal(payload, &p); err != nil {
		return ""
	}
	return p.ResumeTicket
}
