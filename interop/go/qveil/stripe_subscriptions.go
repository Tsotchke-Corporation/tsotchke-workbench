package qveil

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// StripeSubscriptionPlan defines a recurring commercial Q-Veil subscription SKU.
// Recurring subscriptions issue a zero-account QV-... Access Key backed strictly by
// SHA3-256(accessKey) in SubscriptionStore and silently auto-mint unlinkable RFC 9474 passes.
type StripeSubscriptionPlan struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	AmountCents  int64  `json:"amountCents"`
	Currency     string `json:"currency"`
	Interval     string `json:"interval"` // "month" | "year"
	Tier         string `json:"tier"`     // "pro" | "sovereign" | "team"
	MonthlyCap   int    `json:"monthlyCap"`
	DurationDays int    `json:"durationDays"` // 35 for monthly (5-day billing grace), 370 for yearly
}

// RecurringSubscriptionPlans defines the Wave 132 commercial recurring Stripe plans.
// Legacy one-time SKUs in DefaultStripePlans (vpn_monthly, vpn_yearly, zk_pack_10, zk_pack_50)
// remain 100% intact for backwards compatibility.
var RecurringSubscriptionPlans = map[string]StripeSubscriptionPlan{
	"pro_monthly": {
		ID:           "pro_monthly",
		Name:         "Q-Veil Pro Monthly ($7/mo · Unlimited Speed · 300 Passes/mo)",
		Description:  "Zero-account recurring subscription: unlimited bandwidth, 2-hop & 3-hop post-quantum routing across 7 bare-metal cities, and up to 300 unlinkable RFC 9474 blind passes/month.",
		AmountCents:  700,
		Currency:     "usd",
		Interval:     "month",
		Tier:         TierPro,
		MonthlyCap:   300,
		DurationDays: 35,
	},
	"pro_yearly": {
		ID:           "pro_yearly",
		Name:         "Q-Veil Pro Yearly ($59/yr · Save 30% · 300 Passes/mo)",
		Description:  "Annual zero-account Q-Veil Pro subscription: unlimited speed, 2-hop & 3-hop PQC routing across 7 cities, and 300 unlinkable blind passes/month.",
		AmountCents:  5900,
		Currency:     "usd",
		Interval:     "year",
		Tier:         TierPro,
		MonthlyCap:   300,
		DurationDays: 370,
	},
	"sovereign_monthly": {
		ID:           "sovereign_monthly",
		Name:         "Q-Veil Sovereign Monthly ($19/mo · 1,000 Passes/mo + ZK-AI & Workbench)",
		Description:  "Full Tsotchke privacy suite: unlimited Q-Veil VPN speed, 3-hop routing, 1,000 unlinkable RFC 9474 passes/month, priority api.tsotchke.ai ZK-AI inference, and Workbench access.",
		AmountCents:  1900,
		Currency:     "usd",
		Interval:     "month",
		Tier:         TierSovereign,
		MonthlyCap:   1000,
		DurationDays: 35,
	},
	"sovereign_yearly": {
		ID:           "sovereign_yearly",
		Name:         "Q-Veil Sovereign Yearly ($179/yr · Save 21% · 1,000 Passes/mo)",
		Description:  "Annual full Tsotchke privacy suite: unlimited Q-Veil VPN speed, 1,000 unlinkable passes/month, priority ZK-AI inference, and Workbench access.",
		AmountCents:  17900,
		Currency:     "usd",
		Interval:     "year",
		Tier:         TierSovereign,
		MonthlyCap:   1000,
		DurationDays: 370,
	},
	"team_seat": {
		ID:           "team_seat",
		Name:         "Q-Veil Team Seat ($15/seat/mo · 1,000 Passes/mo)",
		Description:  "Commercial team seat with unlimited post-quantum multi-hop bandwidth, 1,000 unlinkable blind passes/month, and zero-account team access keys.",
		AmountCents:  1500,
		Currency:     "usd",
		Interval:     "month",
		Tier:         TierTeam,
		MonthlyCap:   1000,
		DurationDays: 35,
	},
}

var refCodePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{2,32}$`)

// SanitizeRefCode validates an optional creator promo/referral code with zero cookies and zero PII.
// Returns "" if the input does not match ^[A-Za-z0-9_-]{2,32}$.
func SanitizeRefCode(raw string) string {
	s := strings.TrimSpace(raw)
	if !refCodePattern.MatchString(s) {
		return ""
	}
	return s
}

// grantSubscriptionPlan validates that a completed Stripe Checkout session strictly matches
// a Q-Veil recurring subscription SKU (protecting against unrelated Stripe products like Selene
// and rejecting one-time SKUs like vpn_monthly sent with mode=subscription).
func (s stripeCheckoutSession) grantSubscriptionPlan() (StripeSubscriptionPlan, bool) {
	if !stripeSessionIDPattern.MatchString(s.ID) || s.Mode != "subscription" ||
		s.Status != "complete" || s.PaymentStatus != "paid" ||
		s.Metadata["application"] != stripeCheckoutApplication {
		return StripeSubscriptionPlan{}, false
	}
	plan, ok := RecurringSubscriptionPlans[s.Metadata["plan_id"]]
	if !ok || s.Currency != plan.Currency {
		return StripeSubscriptionPlan{}, false
	}
	if plan.ID == "team_seat" {
		if s.AmountTotal < plan.AmountCents || s.AmountTotal%plan.AmountCents != 0 {
			return StripeSubscriptionPlan{}, false
		}
	} else if s.AmountTotal != plan.AmountCents {
		return StripeSubscriptionPlan{}, false
	}
	return plan, true
}

type stripeInvoiceWebhookObj struct {
	ID           string `json:"id"`
	Subscription string `json:"subscription"`
	Status       string `json:"status"`
	PeriodEnd    int64  `json:"period_end"`
	Parent       *struct {
		SubscriptionDetails *struct {
			Subscription string            `json:"subscription"`
			Metadata     map[string]string `json:"metadata"`
		} `json:"subscription_details"`
	} `json:"parent"`
	Lines *struct {
		Data []struct {
			Period *struct {
				End int64 `json:"end"`
			} `json:"period"`
		} `json:"data"`
	} `json:"lines"`
}

func (inv *stripeInvoiceWebhookObj) maxPeriodEndUnix() int64 {
	if inv == nil {
		return 0
	}
	maxEnd := inv.PeriodEnd
	if inv.Lines != nil {
		for _, line := range inv.Lines.Data {
			if line.Period != nil && line.Period.End > maxEnd {
				maxEnd = line.Period.End
			}
		}
	}
	return maxEnd
}

func (inv *stripeInvoiceWebhookObj) subscriptionID() string {
	if inv == nil {
		return ""
	}
	if s := strings.TrimSpace(inv.Subscription); s != "" {
		return s
	}
	if inv.Parent != nil && inv.Parent.SubscriptionDetails != nil {
		return strings.TrimSpace(inv.Parent.SubscriptionDetails.Subscription)
	}
	return ""
}

type stripeSubscriptionDeletedObj struct {
	ID       string            `json:"id"`
	Status   string            `json:"status"`
	Metadata map[string]string `json:"metadata"`
}

// ensureSubscriptionStore lazily initializes an in-memory SubscriptionStore if none was attached.
func (s *IssuerHTTPServer) ensureSubscriptionStore() *SubscriptionStore {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Subscriptions == nil {
		s.Subscriptions = NewSubscriptionStore()
	}
	return s.Subscriptions
}

// AttachSubscriptionStore binds a durable SubscriptionStore (e.g. OpenSubscriptionStore(walPath)).
func (s *IssuerHTTPServer) AttachSubscriptionStore(store *SubscriptionStore) {
	s.mu.Lock()
	s.Subscriptions = store
	s.mu.Unlock()
}

// AttachTierRing binds a (typically persisted) TierVoucherRing to the issuer, registers
// all active and grace-window tier keys in MultiEpoch, and re-signs DirectoryPayload with
// TierRSAPubDER covered by the authority's dual PQ signature.
func (s *IssuerHTTPServer) AttachTierRing(ring *TierVoucherRing) error {
	if ring == nil {
		return errors.New("nil TierVoucherRing")
	}
	s.mu.Lock()
	s.TierRing = ring
	mev := s.MultiEpoch
	if mev != nil {
		if err := ring.RegisterIntoVerifier(mev); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	err := s.resignDirectoryLocked()
	s.mu.Unlock()
	return err
}

// ensureTierRing lazily initializes TierVoucherRing, registers all tier keys into MultiEpoch,
// and re-signs the DirectoryPayload so TierRSAPubDER is cryptographically signed.
func (s *IssuerHTTPServer) ensureTierRing() (*TierVoucherRing, error) {
	s.mu.Lock()
	if s.TierRing != nil {
		ring := s.TierRing
		s.mu.Unlock()
		return ring, nil
	}
	baseEpoch := ""
	if s.Issuer != nil {
		baseEpoch = s.Issuer.Epoch
	}
	legacyIss := s.Issuer
	trialIss := s.TrialIssuer
	s.mu.Unlock()

	ring, err := NewTierVoucherRing(baseEpoch, legacyIss, trialIss)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if s.TierRing != nil {
		existing := s.TierRing
		s.mu.Unlock()
		return existing, nil
	}
	s.TierRing = ring
	mev := s.MultiEpoch
	if mev != nil {
		_ = ring.RegisterIntoVerifier(mev)
	}
	_ = s.resignDirectoryLocked()
	s.mu.Unlock()
	return ring, nil
}

// provisionSubscriptionFromSession atomically provisions (or reuses an already-provisioned)
// zero-account QV-... Access Key for a verified Stripe subscription checkout session via
// store.ProvisionOnce. Leaves the ephemeral raw key in RAM for ONE subsequent browser claim.
func (s *IssuerHTTPServer) provisionSubscriptionFromSession(session stripeCheckoutSession, plan StripeSubscriptionPlan) (EphemeralSessionKey, bool, error) {
	store := s.ensureSubscriptionStore()
	subID := strings.TrimSpace(session.Subscription)
	if subID == "" {
		subID = "sub_" + session.ID
	}
	epoch := BaseVoucherEpoch(s.CurrentEpoch())
	if epoch == "" {
		epoch = time.Now().UTC().Format("2006-01")
	}
	refCode := SanitizeRefCode(session.Metadata["ref_code"])

	rawKey, rec, created, err := store.ProvisionOnce(session.ID, subID, func() (string, SubscriptionRecord, error) {
		key, gErr := GenerateAccessKey()
		if gErr != nil {
			return "", SubscriptionRecord{}, gErr
		}
		now := time.Now().UTC()
		activeUntil := now.Add(time.Duration(plan.DurationDays) * 24 * time.Hour)
		return key, SubscriptionRecord{
			KeyHash:         HashAccessKey(key),
			StripeSubID:     subID,
			PlanID:          plan.ID,
			Tier:            plan.Tier,
			Status:          SubStatusActive,
			ActiveUntil:     activeUntil,
			Epoch:           epoch,
			MintedThisEpoch: 0,
			MonthlyCap:      plan.MonthlyCap,
			RefCode:         refCode,
			CreatedAt:       now,
			UpdatedAt:       now,
		}, nil
	})
	if err != nil {
		return EphemeralSessionKey{}, false, err
	}
	return EphemeralSessionKey{
		AccessKey:   rawKey,
		StripeSubID: rec.StripeSubID,
		PlanID:      rec.PlanID,
		Tier:        rec.Tier,
		MonthlyCap:  rec.MonthlyCap,
		ActiveUntil: rec.ActiveUntil,
	}, created, nil
}

// claimProvisionedSubscriptionForSession atomically ensures the Stripe subscription is
// provisioned (via ProvisionOnce) and performs a strict ONE-TIME claim of the raw Access Key
// via ClaimBySessionID (deleting it from RAM immediately on disclosure).
func (s *IssuerHTTPServer) claimProvisionedSubscriptionForSession(session stripeCheckoutSession, plan StripeSubscriptionPlan) (EphemeralSessionKey, error) {
	entry, _, err := s.provisionSubscriptionFromSession(session, plan)
	if err != nil {
		return EphemeralSessionKey{}, err
	}
	store := s.ensureSubscriptionStore()
	if claimed, ok := store.ClaimBySessionID(session.ID); ok {
		return claimed, nil
	}
	// Already claimed or TTL expired — NEVER disclose a raw key a second time!
	entry.AccessKey = ""
	return entry, nil
}

// handleStripeSubscriptionWebhookEvent processes Stripe subscription lifecycle webhooks:
//   - checkout.session.completed (mode == "subscription")
//   - invoice.paid
//   - customer.subscription.deleted
//   - invoice.payment_failed
//
// Returns handled=true if this function already wrote the HTTP response.
func (s *IssuerHTTPServer) handleStripeSubscriptionWebhookEvent(w http.ResponseWriter, eventID, eventType string, rawObj json.RawMessage) bool {
	switch eventType {
	case "checkout.session.completed":
		var session stripeCheckoutSession
		if err := json.Unmarshal(rawObj, &session); err != nil || session.Mode != "subscription" {
			return false
		}
		plan, eligible := session.grantSubscriptionPlan()
		if !eligible {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":        true,
				"ignored":   true,
				"eventId":   eventID,
				"eventType": eventType,
			})
			return true
		}
		if !s.recordWebhookEventOnce(eventID) {
			http.Error(w, "stripe event already processed", http.StatusConflict)
			return true
		}
		entry, _, err := s.provisionSubscriptionFromSession(session, plan)
		if err != nil {
			http.Error(w, "subscription provisioning failed", http.StatusInternalServerError)
			return true
		}
		if s.Analytics != nil {
			s.Analytics.RecordStripeCompletedOnce(session.ID)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"eventId":        eventID,
			"eventType":      eventType,
			"mode":           "subscription",
			"subscriptionId": entry.StripeSubID,
			"planId":         entry.PlanID,
			"tier":           entry.Tier,
			"activeUntil":    entry.ActiveUntil.UTC().Format(time.RFC3339),
		})
		return true

	case "invoice.paid":
		var inv stripeInvoiceWebhookObj
		if err := json.Unmarshal(rawObj, &inv); err != nil {
			return false
		}
		subID := inv.subscriptionID()
		store := s.ensureSubscriptionStore()
		rec, exists := store.LookupBySubID(subID)
		if !exists {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":        true,
				"ignored":   true,
				"eventId":   eventID,
				"eventType": eventType,
			})
			return true
		}
		if !s.recordWebhookEventOnce(eventID) {
			http.Error(w, "stripe event already processed", http.StatusConflict)
			return true
		}
		days := 35
		if plan, ok := RecurringSubscriptionPlans[rec.PlanID]; ok && plan.DurationDays > 0 {
			days = plan.DurationDays
		}
		now := time.Now().UTC()
		newUntil := now.Add(time.Duration(days) * 24 * time.Hour)
		maxPeriodEndUnix := inv.maxPeriodEndUnix()
		var invoicePeriodEnd time.Time
		if maxPeriodEndUnix > 0 {
			invoicePeriodEnd = time.Unix(maxPeriodEndUnix, 0).UTC()
			cand := invoicePeriodEnd.Add(5 * 24 * time.Hour)
			if cand.After(newUntil) {
				newUntil = cand
			}
		}
		updated, renewed, err := store.RenewBySubIDIfEligible(subID, newUntil, invoicePeriodEnd)
		if err != nil {
			http.Error(w, "subscription renewal update failed", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		if !renewed {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":             true,
				"ignored":        true,
				"reason":         "stale invoice cannot reactivate canceled subscription",
				"eventId":        eventID,
				"eventType":      eventType,
				"subscriptionId": subID,
				"status":         updated.Status,
			})
			return true
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"eventId":        eventID,
			"eventType":      eventType,
			"subscriptionId": subID,
			"status":         updated.Status,
			"activeUntil":    updated.ActiveUntil.UTC().Format(time.RFC3339),
		})
		return true

	case "customer.subscription.deleted":
		var sub stripeSubscriptionDeletedObj
		if err := json.Unmarshal(rawObj, &sub); err != nil {
			return false
		}
		store := s.ensureSubscriptionStore()
		if _, exists := store.LookupBySubID(sub.ID); !exists {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":        true,
				"ignored":   true,
				"eventId":   eventID,
				"eventType": eventType,
			})
			return true
		}
		if !s.recordWebhookEventOnce(eventID) {
			http.Error(w, "stripe event already processed", http.StatusConflict)
			return true
		}
		updated, err := store.UpdateBySubID(sub.ID, SubStatusCanceled, time.Time{})
		if err != nil {
			http.Error(w, "subscription cancellation update failed", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"eventId":        eventID,
			"eventType":      eventType,
			"subscriptionId": sub.ID,
			"status":         updated.Status,
		})
		return true

	case "invoice.payment_failed":
		var inv stripeInvoiceWebhookObj
		if err := json.Unmarshal(rawObj, &inv); err != nil {
			return false
		}
		subID := inv.subscriptionID()
		store := s.ensureSubscriptionStore()
		if _, exists := store.LookupBySubID(subID); !exists {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":        true,
				"ignored":   true,
				"eventId":   eventID,
				"eventType": eventType,
			})
			return true
		}
		if !s.recordWebhookEventOnce(eventID) {
			http.Error(w, "stripe event already processed", http.StatusConflict)
			return true
		}
		updated, err := store.UpdateBySubID(subID, SubStatusPastDue, time.Time{})
		if err != nil {
			http.Error(w, "subscription past_due update failed", http.StatusInternalServerError)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":             true,
			"eventId":        eventID,
			"eventType":      eventType,
			"subscriptionId": subID,
			"status":         updated.Status,
		})
		return true
	}
	return false
}

const (
	webhookEventMemoryTTL = 72 * time.Hour // Matches Stripe's 72-hour webhook retry window
	maxWebhookEventsMem   = 10000
)

func (s *IssuerHTTPServer) recordWebhookEventOnce(eventID string) bool {
	if eventID == "" {
		return false
	}
	now := time.Now().UTC()
	h := sha3.Sum256([]byte("stripe_evt:" + eventID))
	storeKey := hex.EncodeToString(h[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.webhookEvents == nil {
		s.webhookEvents = make(map[string]struct{})
	}
	if s.webhookEventSeenAt == nil {
		s.webhookEventSeenAt = make(map[string]time.Time)
	}
	if _, dup := s.webhookEvents[eventID]; dup {
		return false
	}
	if s.receiptStore != nil {
		ok, err := s.receiptStore.MarkSpent(storeKey)
		if err != nil {
			return false
		}
		if !ok {
			s.webhookEvents[eventID] = struct{}{}
			s.webhookEventSeenAt[eventID] = now
			return false
		}
	}
	// TTL-based pruning instead of wiping the entire map at 10,000 entries.
	if len(s.webhookEvents) >= maxWebhookEventsMem {
		cutoff := now.Add(-webhookEventMemoryTTL)
		for id, ts := range s.webhookEventSeenAt {
			if ts.Before(cutoff) {
				delete(s.webhookEventSeenAt, id)
				delete(s.webhookEvents, id)
			}
		}
		if len(s.webhookEvents) >= maxWebhookEventsMem {
			type evStamp struct {
				id string
				ts time.Time
			}
			all := make([]evStamp, 0, len(s.webhookEvents))
			for id := range s.webhookEvents {
				all = append(all, evStamp{id: id, ts: s.webhookEventSeenAt[id]})
			}
			sort.Slice(all, func(i, j int) bool { return all[i].ts.Before(all[j].ts) })
			evictN := len(all) / 10
			if evictN < 1 {
				evictN = 1
			}
			for i := 0; i < evictN; i++ {
				delete(s.webhookEvents, all[i].id)
				delete(s.webhookEventSeenAt, all[i].id)
			}
		}
	}
	s.webhookEvents[eventID] = struct{}{}
	s.webhookEventSeenAt[eventID] = now
	return true
}

func validateBlindedRSAInput(vi *VoucherIssuer, blinded []byte) error {
	if vi == nil || vi.sk == nil {
		return errors.New("voucher issuer unavailable")
	}
	k := vi.sk.Size()
	if len(blinded) != k {
		return fmt.Errorf("invalid blinded message length: got %d want %d", len(blinded), k)
	}
	m := new(big.Int).SetBytes(blinded)
	one := big.NewInt(1)
	nMinusOne := new(big.Int).Sub(vi.sk.N, one)
	if m.Cmp(one) <= 0 || m.Cmp(nMinusOne) >= 0 {
		return errors.New("degenerate blinded message rejected (must satisfy 1 < m < N-1)")
	}
	return nil
}

// handleSubscriptionAutoMint implements POST /v1/subscriptions/auto-mint.
// Silently auto-mints 1..30 unlinkable tier-tagged RFC 9474 blind passes against an active
// zero-account QV-... Access Key with zero linkage between the access key and unblinded nullifiers.
func (s *IssuerHTTPServer) handleSubscriptionAutoMint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(clientIPFromRequest(r)) {
		http.Error(w, "too many auto-mint requests — please wait a moment", http.StatusTooManyRequests)
		return
	}
	var req struct {
		AccessKey       string   `json:"accessKey"`
		BlindedMessages []string `json:"blindedMessages"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}
	if len(req.BlindedMessages) < 1 || len(req.BlindedMessages) > 30 {
		http.Error(w, "blindedMessages must contain 1..30 items", http.StatusBadRequest)
		return
	}
	decodedMsgs := make([][]byte, 0, len(req.BlindedMessages))
	for _, b64 := range req.BlindedMessages {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			http.Error(w, "invalid base64 blindedMessage", http.StatusBadRequest)
			return
		}
		decodedMsgs = append(decodedMsgs, raw)
	}

	now := time.Now().UTC()
	store := s.ensureSubscriptionStore()
	// Pre-verify key and validate RSA blinded inputs BEFORE deducting monthly quota so
	// malformed requests never burn passes.
	recPreview, err := store.Verify(req.AccessKey, now)
	if err != nil {
		http.Error(w, "subscription inactive or invalid: "+err.Error(), http.StatusForbidden)
		return
	}
	ring, err := s.ensureTierRing()
	if err != nil {
		http.Error(w, "tier ring initialization failed", http.StatusInternalServerError)
		return
	}
	tierIssuer, tierEpoch, err := ring.IssuerForTier(recPreview.Tier)
	if err != nil {
		http.Error(w, "unsupported subscription tier", http.StatusForbidden)
		return
	}
	for _, msg := range decodedMsgs {
		if err := validateBlindedRSAInput(tierIssuer, msg); err != nil {
			http.Error(w, "invalid blinded message: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	baseEpoch := BaseVoucherEpoch(tierEpoch)
	updatedRec, err := store.ConsumeMintBatch(req.AccessKey, baseEpoch, len(decodedMsgs), now)
	if err != nil {
		if errors.Is(err, ErrMonthlyCapExceeded) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		http.Error(w, "subscription inactive or invalid: "+err.Error(), http.StatusForbidden)
		return
	}

	sigs := make([]string, 0, len(decodedMsgs))
	for _, msg := range decodedMsgs {
		sig, err := tierIssuer.BlindSign(msg)
		if err != nil {
			http.Error(w, "blind signing failed: "+err.Error(), http.StatusBadRequest)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}
	if s.Analytics != nil {
		s.Analytics.VouchersMinted.Add(uint64(len(sigs)))
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"epoch":             tierEpoch,
		"tier":              updatedRec.Tier,
		"blindedSignatures": sigs,
		"remainingPasses":   updatedRec.RemainingPasses(baseEpoch),
		"activeUntil":       updatedRec.ActiveUntil.UTC().Format(time.RFC3339),
	})
}

func (s *IssuerHTTPServer) ensureSubVerifyAuthLimiter() *IPRateLimiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subVerifyAuthLimiter == nil {
		s.subVerifyAuthLimiter = NewIPRateLimiter(5, 15)
	}
	return s.subVerifyAuthLimiter
}

// handleSubscriptionVerify implements POST /v1/subscriptions/verify for workbench.tsotchke.net
// (Abuse Wall) and api.tsotchke.ai. FAILS CLOSED (503 Service Unavailable) whenever
// len(WallSharedSecret) < 16 (unless AllowUnauthenticatedSubVerifyForTest is explicitly true)
// and enforces constant-time X-QVeil-Wall-Secret auth with a dedicated strict failed-auth
// rate limiter (5 req/s, burst 15) per clientIPFromRequest(r).
func (s *IssuerHTTPServer) handleSubscriptionVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientIP := clientIPFromRequest(r)
	if s.billingRateLimiter != nil && !s.billingRateLimiter.Allow(clientIP) {
		http.Error(w, "too many verification requests", http.StatusTooManyRequests)
		return
	}
	if len(s.WallSharedSecret) < 16 && !s.AllowUnauthenticatedSubVerifyForTest {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": false,
			"tier":   TierFree,
			"error":  "subscription verification unavailable: wall shared secret not configured",
		})
		return
	}
	if len(s.WallSharedSecret) > 0 {
		got := []byte(r.Header.Get("X-QVeil-Wall-Secret"))
		if len(got) != len(s.WallSharedSecret) || subtle.ConstantTimeCompare(got, s.WallSharedSecret) != 1 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			if !s.ensureSubVerifyAuthLimiter().Allow(clientIP) {
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"active": false,
					"tier":   TierFree,
					"error":  "too many failed authentication attempts",
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": false,
				"tier":   TierFree,
				"error":  "unauthorized wall secret",
			})
			return
		}
	}

	var req struct {
		AccessKey string `json:"accessKey"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json request", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	store := s.ensureSubscriptionStore()
	rec, err := store.Verify(req.AccessKey, now)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": false,
			"tier":   TierFree,
			"error":  err.Error(),
		})
		return
	}
	baseEpoch := BaseVoucherEpoch(s.CurrentEpoch())
	if baseEpoch == "" {
		baseEpoch = now.Format("2006-01")
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"active":          true,
		"tier":            rec.Tier,
		"activeUntil":     rec.ActiveUntil.UTC().Format(time.RFC3339),
		"remainingPasses": rec.RemainingPasses(baseEpoch),
	})
}
