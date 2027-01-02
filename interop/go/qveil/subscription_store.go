package qveil

import (
	"bufio"
	"crypto/rand"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Subscription status constants.
const (
	SubStatusActive   = "active"
	SubStatusPastDue  = "past_due"
	SubStatusCanceled = "canceled"
)

var (
	ErrSubscriptionNotFound = errors.New("subscription access key not found")
	ErrSubscriptionInactive = errors.New("subscription is not active")
	ErrSubscriptionExpired  = errors.New("subscription has expired")
	ErrMonthlyCapExceeded   = errors.New("monthly blind-pass allowance exceeded")
	ErrInvalidAccessKey     = errors.New("invalid access key format")
)

// accessKeyAlphabet is a 32-character uppercase Crockford-style alphabet excluding
// visually confusing characters (0, O, I, L). Exact length 32 ensures zero modulo bias
// when mapping CSPRNG bytes via (b & 31).
const accessKeyAlphabet = "123456789ABCDEFGHJKMNPQRSTUVWXYZ"

var accessKeyFormatRe = regexp.MustCompile(`^QV-[A-Z0-9]{4}(-[A-Z0-9]{4}){3,7}$`)

// GenerateAccessKey generates 128 bits of crypto/rand entropy formatted as
// QV-XXXX-XXXX-XXXX-XXXX using an unambiguous uppercase Crockford-style base32 alphabet
// (no 0/O/I/L characters).
func GenerateAccessKey() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate access key entropy: %w", err)
	}
	var b strings.Builder
	b.Grow(22) // "QV-" + 16 chars + 3 hyphens
	b.WriteString("QV-")
	for i := 0; i < 16; i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(accessKeyAlphabet[raw[i]&31])
	}
	return b.String(), nil
}

// NormalizeAccessKey canonicalizes a user-supplied QV-... key before hashing.
func NormalizeAccessKey(raw string) string {
	return strings.ToUpper(strings.TrimSpace(raw))
}

// IsValidAccessKeyFormat performs fast structural validation on an access key.
func IsValidAccessKeyFormat(raw string) bool {
	return accessKeyFormatRe.MatchString(NormalizeAccessKey(raw))
}

// HashAccessKey returns the 64-char lowercase hex SHA3-256 digest of the canonical access key.
// Only this irreversible hash is ever stored on disk or indexed in SubscriptionStore.
func HashAccessKey(rawAccessKey string) string {
	sum := sha3.Sum256([]byte(NormalizeAccessKey(rawAccessKey)))
	return hex.EncodeToString(sum[:])
}

// SubscriptionRecord stores zero-PII recurring subscription entitlements indexed strictly
// by KeyHash = hex(SHA3-256(accessKey)). Never contains emails, names, IPs, or raw keys.
type SubscriptionRecord struct {
	KeyHash         string    `json:"keyHash"`
	StripeSubID     string    `json:"stripeSubId"`
	PlanID          string    `json:"planId"`
	Tier            string    `json:"tier"`   // "pro" | "sovereign" | "team"
	Status          string    `json:"status"` // "active" | "past_due" | "canceled"
	ActiveUntil     time.Time `json:"activeUntil"`
	Epoch           string    `json:"epoch"`
	MintedThisEpoch int       `json:"mintedThisEpoch"`
	MonthlyCap      int       `json:"monthlyCap"`
	RefCode         string    `json:"refCode,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// RemainingPasses returns the remaining blind-pass allowance for the given epoch.
func (r *SubscriptionRecord) RemainingPasses(epoch string) int {
	if r == nil || r.MonthlyCap <= 0 {
		return 0
	}
	base := BaseVoucherEpoch(epoch)
	if base != "" && r.Epoch != "" && r.Epoch != base {
		return r.MonthlyCap
	}
	rem := r.MonthlyCap - r.MintedThisEpoch
	if rem < 0 {
		return 0
	}
	return rem
}

// EphemeralSessionKey holds a newly minted Access Key in RAM ONLY for 15 minutes
// so /checkout/success can display it once immediately after Stripe redirect.
// Never written to disk.
type EphemeralSessionKey struct {
	AccessKey   string
	StripeSubID string
	PlanID      string
	Tier        string
	MonthlyCap  int
	ActiveUntil time.Time
	ExpiresAt   time.Time
}

const (
	sessionKeyCacheTTL = 15 * time.Minute
	maxSessionCacheCap = 4096
)

// SubscriptionStore is a zero-account, zero-PII, crash-safe append-only WAL store
// mapping SHA3-256(accessKey) -> SubscriptionRecord.
type SubscriptionStore struct {
	mu           sync.RWMutex
	path         string
	byKeyHash    map[string]SubscriptionRecord
	bySubID      map[string]string
	sessionCache map[string]EphemeralSessionKey
}

// NewSubscriptionStore creates an in-memory ephemeral SubscriptionStore (ideal for unit tests).
func NewSubscriptionStore() *SubscriptionStore {
	return &SubscriptionStore{
		byKeyHash:    make(map[string]SubscriptionRecord),
		bySubID:      make(map[string]string),
		sessionCache: make(map[string]EphemeralSessionKey),
	}
}

// OpenSubscriptionStore opens or creates a crash-safe append-only JSONL WAL at path.
// When path == "", returns an ephemeral in-memory store. Tolerates truncated trailing lines
// caused by SIGKILL or power loss.
func OpenSubscriptionStore(path string) (*SubscriptionStore, error) {
	store := NewSubscriptionStore()
	if strings.TrimSpace(path) == "" {
		return store, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create subscription WAL dir: %w", err)
	}
	store.path = path

	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open subscription WAL: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec SubscriptionRecord
		// Silently discard truncated/corrupt crash tails.
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if !IsValidSHA256Hex(rec.KeyHash) {
			continue
		}
		store.applyLocked(rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan subscription WAL: %w", err)
	}
	return store, nil
}

func (s *SubscriptionStore) applyLocked(rec SubscriptionRecord) {
	if prev, exists := s.byKeyHash[rec.KeyHash]; exists {
		if prev.StripeSubID != "" && prev.StripeSubID != rec.StripeSubID {
			if curHash, ok := s.bySubID[prev.StripeSubID]; ok && curHash == rec.KeyHash {
				delete(s.bySubID, prev.StripeSubID)
			}
		}
	}
	s.byKeyHash[rec.KeyHash] = rec
	if rec.StripeSubID != "" {
		s.bySubID[rec.StripeSubID] = rec.KeyHash
	}
}

func (s *SubscriptionStore) appendWALLocked(rec SubscriptionRecord) error {
	if s.path == "" {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_SYNC, 0o600)
	if err != nil {
		return fmt.Errorf("open subscription WAL for append: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write subscription WAL: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync subscription WAL: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close subscription WAL: %w", err)
	}
	return nil
}

// Upsert atomically persists and indexes a SubscriptionRecord (keyed strictly by KeyHash).
func (s *SubscriptionStore) Upsert(rec SubscriptionRecord) error {
	if !IsValidSHA256Hex(rec.KeyHash) {
		return errors.New("subscription record requires 64-char hex KeyHash")
	}
	if rec.Tier == "" {
		rec.Tier = TierPro
	}
	if rec.Status == "" {
		rec.Status = SubStatusActive
	}
	now := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, exists := s.byKeyHash[rec.KeyHash]; exists && rec.CreatedAt.IsZero() {
		rec.CreatedAt = prev.CreatedAt
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if err := s.appendWALLocked(rec); err != nil {
		return err
	}
	s.applyLocked(rec)
	return nil
}

// Verify checks whether rawAccessKey corresponds to an active, non-expired subscription at now.
// Returns a copy of the SubscriptionRecord on match (even when inactive/expired, alongside the error).
func (s *SubscriptionStore) Verify(rawAccessKey string, now time.Time) (*SubscriptionRecord, error) {
	if !IsValidAccessKeyFormat(rawAccessKey) {
		return nil, ErrInvalidAccessKey
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	kh := HashAccessKey(rawAccessKey)

	s.mu.RLock()
	rec, ok := s.byKeyHash[kh]
	s.mu.RUnlock()
	if !ok {
		return nil, ErrSubscriptionNotFound
	}
	// Present fresh monthly quota if epoch rolled over since last mint.
	curEpoch := now.UTC().Format("2006-01")
	if rec.Epoch != "" && rec.Epoch != curEpoch {
		rec.Epoch = curEpoch
		rec.MintedThisEpoch = 0
	}
	if rec.Status != SubStatusActive {
		return &rec, fmt.Errorf("%w: status=%s", ErrSubscriptionInactive, rec.Status)
	}
	if !rec.ActiveUntil.IsZero() && now.UTC().After(rec.ActiveUntil.UTC()) {
		return &rec, ErrSubscriptionExpired
	}
	return &rec, nil
}

// ConsumeMintBatch atomically verifies active status + expiry + monthly cap for epoch,
// deducts count passes, durably appends to WAL, and returns the updated SubscriptionRecord.
func (s *SubscriptionStore) ConsumeMintBatch(rawAccessKey, epoch string, count int, now time.Time) (*SubscriptionRecord, error) {
	if !IsValidAccessKeyFormat(rawAccessKey) {
		return nil, ErrInvalidAccessKey
	}
	if count < 1 || count > 30 {
		return nil, errors.New("mint batch count must be between 1 and 30")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	baseEpoch := BaseVoucherEpoch(epoch)
	if baseEpoch == "" {
		baseEpoch = now.UTC().Format("2006-01")
	}
	kh := HashAccessKey(rawAccessKey)

	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byKeyHash[kh]
	if !ok {
		return nil, ErrSubscriptionNotFound
	}
	if rec.Status != SubStatusActive {
		return nil, fmt.Errorf("%w: status=%s", ErrSubscriptionInactive, rec.Status)
	}
	if !rec.ActiveUntil.IsZero() && now.UTC().After(rec.ActiveUntil.UTC()) {
		return nil, ErrSubscriptionExpired
	}
	if rec.Epoch != baseEpoch {
		rec.Epoch = baseEpoch
		rec.MintedThisEpoch = 0
	}
	if rec.MintedThisEpoch+count > rec.MonthlyCap {
		return nil, fmt.Errorf("%w: requested %d, remaining %d/%d for epoch %s",
			ErrMonthlyCapExceeded, count, rec.MonthlyCap-rec.MintedThisEpoch, rec.MonthlyCap, baseEpoch)
	}
	rec.MintedThisEpoch += count
	rec.UpdatedAt = now.UTC()
	if err := s.appendWALLocked(rec); err != nil {
		return nil, err
	}
	s.applyLocked(rec)
	cp := rec
	return &cp, nil
}

// UpdateBySubID atomically updates status and (if non-zero) activeUntil by Stripe subscription ID.
func (s *SubscriptionStore) UpdateBySubID(subID, status string, activeUntil time.Time) (*SubscriptionRecord, error) {
	if strings.TrimSpace(subID) == "" {
		return nil, ErrSubscriptionNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kh, ok := s.bySubID[subID]
	if !ok {
		return nil, ErrSubscriptionNotFound
	}
	rec, ok := s.byKeyHash[kh]
	if !ok {
		return nil, ErrSubscriptionNotFound
	}
	if status != "" {
		rec.Status = status
	}
	if !activeUntil.IsZero() {
		rec.ActiveUntil = activeUntil.UTC()
	}
	rec.UpdatedAt = time.Now().UTC()
	if err := s.appendWALLocked(rec); err != nil {
		return nil, err
	}
	s.applyLocked(rec)
	cp := rec
	return &cp, nil
}

// LookupBySubID returns a copy of the SubscriptionRecord for a Stripe subscription ID if present.
func (s *SubscriptionStore) LookupBySubID(subID string) (*SubscriptionRecord, bool) {
	if strings.TrimSpace(subID) == "" {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	kh, ok := s.bySubID[subID]
	if !ok {
		return nil, false
	}
	rec, ok := s.byKeyHash[kh]
	if !ok {
		return nil, false
	}
	cp := rec
	return &cp, true
}

// RenewBySubIDIfEligible atomically transitions a subscription back to active and extends
// ActiveUntil upon invoice.paid, while refusing to resurrect a SubStatusCanceled account unless
// invoicePeriodEnd strictly exceeds rec.UpdatedAt (blocking stale/out-of-order invoice retries).
func (s *SubscriptionStore) RenewBySubIDIfEligible(subID string, newUntil time.Time, invoicePeriodEnd time.Time) (*SubscriptionRecord, bool, error) {
	if strings.TrimSpace(subID) == "" {
		return nil, false, ErrSubscriptionNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	kh, ok := s.bySubID[subID]
	if !ok {
		return nil, false, ErrSubscriptionNotFound
	}
	rec, ok := s.byKeyHash[kh]
	if !ok {
		return nil, false, ErrSubscriptionNotFound
	}
	if rec.Status == SubStatusCanceled {
		if invoicePeriodEnd.IsZero() || !invoicePeriodEnd.UTC().After(rec.UpdatedAt.UTC()) {
			cp := rec
			return &cp, false, nil
		}
	}
	rec.Status = SubStatusActive
	if !newUntil.IsZero() {
		rec.ActiveUntil = newUntil.UTC()
	}
	rec.UpdatedAt = time.Now().UTC()
	if err := s.appendWALLocked(rec); err != nil {
		return nil, false, err
	}
	s.applyLocked(rec)
	cp := rec
	return &cp, true, nil
}

// ProvisionOnce atomically checks bySubID, runs build() to generate a fresh Access Key & record,
// durably appends to WAL, indexes byKeyHash/bySubID, and stashes the ephemeral raw key in RAM
// while holding s.mu.Lock() across the entire critical section. Concurrent webhook + browser
// session-verify races can NEVER mint duplicate or orphaned keys.
func (s *SubscriptionStore) ProvisionOnce(
	sessionID, subID string,
	build func() (rawKey string, rec SubscriptionRecord, err error),
) (rawKey string, rec SubscriptionRecord, created bool, err error) {
	if build == nil {
		return "", SubscriptionRecord{}, false, errors.New("provision builder callback is required")
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneSessionCacheLocked(now)

	if subID != "" {
		if kh, ok := s.bySubID[subID]; ok {
			existing := s.byKeyHash[kh]
			if sessionID != "" {
				if ent, ok := s.sessionCache[sessionID]; ok && !now.After(ent.ExpiresAt) {
					return ent.AccessKey, existing, false, nil
				}
			}
			return "", existing, false, nil
		}
	}
	if sessionID != "" {
		if ent, ok := s.sessionCache[sessionID]; ok && !now.After(ent.ExpiresAt) {
			if kh, exists := s.bySubID[ent.StripeSubID]; exists {
				return ent.AccessKey, s.byKeyHash[kh], false, nil
			}
		}
	}

	rawKey, rec, err = build()
	if err != nil {
		return "", SubscriptionRecord{}, false, err
	}
	if !IsValidSHA256Hex(rec.KeyHash) {
		return "", SubscriptionRecord{}, false, errors.New("subscription record requires 64-char hex KeyHash")
	}
	if rec.Tier == "" {
		rec.Tier = TierPro
	}
	if rec.Status == "" {
		rec.Status = SubStatusActive
	}
	if rec.StripeSubID == "" {
		rec.StripeSubID = subID
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = now
	}
	if err := s.appendWALLocked(rec); err != nil {
		return "", SubscriptionRecord{}, false, err
	}
	s.applyLocked(rec)

	if sessionID != "" && rawKey != "" {
		s.stashSessionKeyLocked(sessionID, EphemeralSessionKey{
			AccessKey:   rawKey,
			StripeSubID: rec.StripeSubID,
			PlanID:      rec.PlanID,
			Tier:        rec.Tier,
			MonthlyCap:  rec.MonthlyCap,
			ActiveUntil: rec.ActiveUntil,
			ExpiresAt:   now.Add(sessionKeyCacheTTL),
		}, now)
	}
	return rawKey, rec, true, nil
}

func (s *SubscriptionStore) pruneSessionCacheLocked(now time.Time) {
	for sid, ent := range s.sessionCache {
		if now.After(ent.ExpiresAt) {
			delete(s.sessionCache, sid)
		}
	}
}

func (s *SubscriptionStore) stashSessionKeyLocked(sessionID string, entry EphemeralSessionKey, now time.Time) {
	s.pruneSessionCacheLocked(now)
	if len(s.sessionCache) >= maxSessionCacheCap {
		var oldestSID string
		var oldestExp time.Time
		for sid, ent := range s.sessionCache {
			if oldestSID == "" || ent.ExpiresAt.Before(oldestExp) {
				oldestSID = sid
				oldestExp = ent.ExpiresAt
			}
		}
		if oldestSID != "" {
			delete(s.sessionCache, oldestSID)
		}
	}
	s.sessionCache[sessionID] = entry
}

// StashSessionAccessKey stores a newly created Access Key in a short-lived RAM-only map
// (15-minute TTL, NEVER persisted to disk) so /checkout/success can display it once to the buyer.
func (s *SubscriptionStore) StashSessionAccessKey(sessionID string, entry EphemeralSessionKey) {
	if sessionID == "" || entry.AccessKey == "" {
		return
	}
	now := time.Now().UTC()
	if entry.ExpiresAt.IsZero() {
		entry.ExpiresAt = now.Add(sessionKeyCacheTTL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stashSessionKeyLocked(sessionID, entry, now)
}

// ClaimBySessionID atomically retrieves AND deletes the short-lived RAM-only EphemeralSessionKey
// for sessionID so the raw Access Key is disclosed at most once over HTTP.
func (s *SubscriptionStore) ClaimBySessionID(sessionID string) (EphemeralSessionKey, bool) {
	if sessionID == "" {
		return EphemeralSessionKey{}, false
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.sessionCache[sessionID]
	if !ok {
		return EphemeralSessionKey{}, false
	}
	delete(s.sessionCache, sessionID)
	if now.After(ent.ExpiresAt) {
		return EphemeralSessionKey{}, false
	}
	return ent, true
}

// LookupBySessionID retrieves the short-lived RAM-only EphemeralSessionKey for a Stripe checkout
// session ID if it has not expired. Returns ok=false after TTL expiry, claim, or restart.
// HTTP response handlers MUST use ClaimBySessionID instead for strict one-time disclosure.
func (s *SubscriptionStore) LookupBySessionID(sessionID string) (EphemeralSessionKey, bool) {
	if sessionID == "" {
		return EphemeralSessionKey{}, false
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.sessionCache[sessionID]
	if !ok {
		return EphemeralSessionKey{}, false
	}
	if now.After(ent.ExpiresAt) {
		delete(s.sessionCache, sessionID)
		return EphemeralSessionKey{}, false
	}
	return ent, true
}
