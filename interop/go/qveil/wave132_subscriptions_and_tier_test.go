package qveil

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave132_SubscriptionStoreWALAndZeroRawKeyOnDisk(t *testing.T) {
	dir := t.TempDir()
	walPath := filepath.Join(dir, "subscriptions.jsonl")

	store, err := OpenSubscriptionStore(walPath)
	if err != nil {
		t.Fatalf("OpenSubscriptionStore: %v", err)
	}

	rawKey, err := GenerateAccessKey()
	if err != nil {
		t.Fatalf("GenerateAccessKey: %v", err)
	}
	if !strings.HasPrefix(rawKey, "QV-") || len(rawKey) != 22 {
		t.Fatalf("unexpected access key format: %q", rawKey)
	}
	for _, bad := range []string{"0", "O", "I", "L"} {
		if strings.Contains(rawKey[3:], bad) {
			t.Fatalf("access key %q contains forbidden confusing char %q", rawKey, bad)
		}
	}

	now := time.Now().UTC()
	rec := SubscriptionRecord{
		KeyHash:     HashAccessKey(rawKey),
		StripeSubID: "sub_wave132_001",
		PlanID:      "pro_monthly",
		Tier:        TierPro,
		Status:      SubStatusActive,
		ActiveUntil: now.Add(35 * 24 * time.Hour),
		Epoch:       "2027-01",
		MonthlyCap:  20,
		RefCode:     "creator1",
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	store.StashSessionAccessKey("cs_test_wal_001", EphemeralSessionKey{
		AccessKey:   rawKey,
		StripeSubID: rec.StripeSubID,
		PlanID:      rec.PlanID,
		Tier:        rec.Tier,
		MonthlyCap:  rec.MonthlyCap,
		ActiveUntil: rec.ActiveUntil,
	})

	// Concurrent atomic monthly cap deduction: 10 goroutines x 5 passes against cap=20 -> exact 4 succeed (20 minted).
	var okCount, capErrCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, mErr := store.ConsumeMintBatch(rawKey, "2027-01", 5, now)
			if mErr == nil {
				okCount.Add(1)
			} else if errors.Is(mErr, ErrMonthlyCapExceeded) {
				capErrCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 4 || capErrCount.Load() != 6 {
		t.Fatalf("atomic cap enforcement failed: ok=%d capErr=%d (want 4, 6)", okCount.Load(), capErrCount.Load())
	}

	// Verify ZERO raw access keys or PII exist on disk in the WAL file!
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read WAL: %v", err)
	}
	if bytes.Contains(walBytes, []byte(rawKey)) {
		t.Fatalf("SECURITY FAILURE: raw access key leaked to WAL file on disk!")
	}
	if !bytes.Contains(walBytes, []byte(rec.KeyHash)) {
		t.Fatalf("expected SHA3-256 KeyHash in WAL file")
	}

	// Append a simulated crash-truncated partial line to WAL and reopen -> MUST recover cleanly!
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"keyHash":"deadbeef","partial_crash_tail`)
	_ = f.Close()

	reopened, err := OpenSubscriptionStore(walPath)
	if err != nil {
		t.Fatalf("reopen SubscriptionStore after truncated tail: %v", err)
	}
	// Session RAM cache MUST NOT survive restart (never persisted to disk!)
	if _, ok := reopened.LookupBySessionID("cs_test_wal_001"); ok {
		t.Fatalf("ephemeral RAM session cache should not persist across restart")
	}
	got, err := reopened.Verify(rawKey, now)
	if err != nil {
		t.Fatalf("Verify after WAL reopen: %v", err)
	}
	if got.Tier != TierPro || got.RemainingPasses("2027-01") != 0 || got.StripeSubID != "sub_wave132_001" {
		t.Fatalf("unexpected reopened record: %+v", got)
	}
	// Epoch rollover resets monthly quota automatically
	if _, err := reopened.ConsumeMintBatch(rawKey, "2027-02", 3, now); err != nil {
		t.Fatalf("expected fresh monthly quota on epoch rollover 2027-02, got: %v", err)
	}

	// Revocation by Stripe subscription ID fails closed immediately
	if _, err := reopened.UpdateBySubID("sub_wave132_001", SubStatusCanceled, time.Time{}); err != nil {
		t.Fatalf("UpdateBySubID canceled: %v", err)
	}
	if _, err := reopened.Verify(rawKey, now); err == nil {
		t.Fatalf("expected canceled subscription to fail Verify")
	}
	if _, err := reopened.ConsumeMintBatch(rawKey, "2027-02", 1, now); err == nil {
		t.Fatalf("expected canceled subscription to fail ConsumeMintBatch")
	}
}

func TestWave132_StripeSubscriptionLifecycleAndReferral(t *testing.T) {
	webhookSecret := []byte("whsec_wave132_subscription_secret")
	receiptSecret := []byte("wave132-receipt-secret-32bytes!!")

	var seenForm map[string]string
	stripeMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_wave132" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions" {
			_ = r.ParseForm()
			seenForm = map[string]string{
				"mode":                r.FormValue("mode"),
				"interval":            r.FormValue("line_items[0][price_data][recurring][interval]"),
				"unit_amount":         r.FormValue("line_items[0][price_data][unit_amount]"),
				"sub_meta_app":        r.FormValue("subscription_data[metadata][application]"),
				"sub_meta_plan":       r.FormValue("subscription_data[metadata][plan_id]"),
				"sub_meta_tier":       r.FormValue("subscription_data[metadata][tier]"),
				"sub_meta_ref":        r.FormValue("subscription_data[metadata][ref_code]"),
				"meta_ref":            r.FormValue("metadata[ref_code]"),
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_sub_pro_001","url":"https://checkout.stripe.com/c/pay/cs_test_sub_pro_001"}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/checkout/sessions/cs_test_sub_pro_001" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_sub_pro_001","mode":"subscription","status":"complete","payment_status":"paid","currency":"usd","amount_total":700,"subscription":"sub_stripe_pro_001","metadata":{"application":"qveil","plan_id":"pro_monthly","tier":"pro","ref_code":"creator1"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stripeMock.Close()

	issuer, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &StripeReceiptVerifier{SigningSecret: receiptSecret}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.StripeAPIKey = "sk_test_wave132"
	srv.StripeAPIBase = stripeMock.URL
	srv.StripeWebhookSecret = webhookSecret
	srv.StripeReceiptSecret = receiptSecret

	h := srv.Handler()

	// 1. Checkout session creation with ?ref=creator1
	req := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-checkout?ref=creator1", strings.NewReader(`{"planId":"pro_monthly"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("stripe-checkout returned %d: %s", rec.Code, rec.Body.String())
	}
	if seenForm["mode"] != "subscription" || seenForm["interval"] != "month" || seenForm["unit_amount"] != "700" ||
		seenForm["sub_meta_app"] != "qveil" || seenForm["sub_meta_plan"] != "pro_monthly" ||
		seenForm["sub_meta_tier"] != "pro" || seenForm["sub_meta_ref"] != "creator1" || seenForm["meta_ref"] != "creator1" {
		t.Fatalf("unexpected Stripe subscription form params: %+v", seenForm)
	}
	snap := srv.Analytics.Snapshot()
	refs, _ := snap["referralsByCode"].(map[string]uint64)
	if refs["creator1"] != 1 {
		t.Fatalf("expected privacy-preserving referral counter creator1=1, got %+v", refs)
	}
	// Invalid ref code must be sanitized out
	if got := SanitizeRefCode("<script>alert(1)</script>"); got != "" {
		t.Fatalf("expected invalid ref code rejected, got %q", got)
	}

	// 2. Stripe webhook: checkout.session.completed (mode=subscription)
	postWebhook := func(payload string) *httptest.ResponseRecorder {
		body := []byte(payload)
		r := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-webhook", bytes.NewReader(body))
		r.Header.Set("Stripe-Signature", SignStripeWebhookForTest(body, webhookSecret, time.Now().UTC()))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, r)
		return rr
	}

	rrComp := postWebhook(`{"id":"evt_sub_comp_1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_sub_pro_001","mode":"subscription","status":"complete","payment_status":"paid","currency":"usd","amount_total":700,"subscription":"sub_stripe_pro_001","metadata":{"application":"qveil","plan_id":"pro_monthly","tier":"pro","ref_code":"creator1"}}}}`)
	if rrComp.Code != http.StatusOK {
		t.Fatalf("checkout.session.completed webhook returned %d: %s", rrComp.Code, rrComp.Body.String())
	}
	// Webhook response MUST NOT expose raw accessKey
	if strings.Contains(rrComp.Body.String(), "QV-") {
		t.Fatalf("webhook response must not leak raw accessKey")
	}

	// 3. Browser /checkout/success retrieves the newly minted QV-... Access Key via /v1/billing/stripe-session
	rrSess := httptest.NewRecorder()
	h.ServeHTTP(rrSess, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_sub_pro_001", nil))
	if rrSess.Code != http.StatusOK {
		t.Fatalf("stripe-session verify returned %d: %s", rrSess.Code, rrSess.Body.String())
	}
	var sessResp struct {
		OK          bool   `json:"ok"`
		Mode        string `json:"mode"`
		Tier        string `json:"tier"`
		MonthlyCap  int    `json:"monthlyCap"`
		AccessKey   string `json:"accessKey"`
		ActiveUntil string `json:"activeUntil"`
	}
	if err := json.Unmarshal(rrSess.Body.Bytes(), &sessResp); err != nil || !sessResp.OK || sessResp.Mode != "subscription" ||
		sessResp.Tier != TierPro || sessResp.MonthlyCap != 300 || !IsValidAccessKeyFormat(sessResp.AccessKey) {
		t.Fatalf("unexpected stripe-session subscription response: %s", rrSess.Body.String())
	}
	rawKey := sessResp.AccessKey

	// 4. invoice.payment_failed -> marks past_due -> verify returns active=false
	rrFail := postWebhook(`{"id":"evt_inv_fail_1","type":"invoice.payment_failed","data":{"object":{"id":"in_fail_1","subscription":"sub_stripe_pro_001","status":"open"}}}`)
	if rrFail.Code != http.StatusOK {
		t.Fatalf("invoice.payment_failed returned %d: %s", rrFail.Code, rrFail.Body.String())
	}
	if _, err := srv.Subscriptions.Verify(rawKey, time.Now().UTC()); err == nil {
		t.Fatalf("expected past_due subscription to fail Verify")
	}

	// 5. invoice.paid -> restores active and extends ActiveUntil
	futureEnd := time.Now().UTC().Add(60 * 24 * time.Hour).Unix()
	rrPaid := postWebhook(`{"id":"evt_inv_paid_1","type":"invoice.paid","data":{"object":{"id":"in_paid_1","subscription":"sub_stripe_pro_001","status":"paid","lines":{"data":[{"period":{"end":` + jsonNumber(futureEnd) + `}}]}}}}`)
	if rrPaid.Code != http.StatusOK {
		t.Fatalf("invoice.paid returned %d: %s", rrPaid.Code, rrPaid.Body.String())
	}
	renewed, err := srv.Subscriptions.Verify(rawKey, time.Now().UTC())
	if err != nil || renewed.Status != SubStatusActive || renewed.ActiveUntil.Unix() < futureEnd {
		t.Fatalf("expected renewed active subscription, got rec=%+v err=%v", renewed, err)
	}

	// 6. customer.subscription.deleted -> marks canceled -> fails closed
	rrDel := postWebhook(`{"id":"evt_sub_del_1","type":"customer.subscription.deleted","data":{"object":{"id":"sub_stripe_pro_001","status":"canceled"}}}`)
	if rrDel.Code != http.StatusOK {
		t.Fatalf("customer.subscription.deleted returned %d: %s", rrDel.Code, rrDel.Body.String())
	}
	if _, err := srv.Subscriptions.Verify(rawKey, time.Now().UTC()); err == nil {
		t.Fatalf("expected canceled subscription to fail Verify")
	}
}

func jsonNumber(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestWave132_SilentAutoMintRFC9474UnlinkableAndTierIsolation(t *testing.T) {
	epoch := "2027-01"
	issuer, _ := NewVoucherIssuer(epoch, 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	pow := &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 8, TrialQuota: 3}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, pow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.PoWVerifier = pow
	h := srv.Handler()

	// 1. Fetch /v1/directory -> VerifyDirectory MUST pass AND signed payload.tierRsaPubDer MUST be present!
	rrDir := httptest.NewRecorder()
	h.ServeHTTP(rrDir, httptest.NewRequest(http.MethodGet, "/v1/directory", nil))
	if rrDir.Code != http.StatusOK {
		t.Fatalf("GET /v1/directory returned %d", rrDir.Code)
	}
	var dirResp SignedDirectory
	if err := json.Unmarshal(rrDir.Body.Bytes(), &dirResp); err != nil {
		t.Fatalf("decode /v1/directory: %v", err)
	}
	if _, err := VerifyDirectory(&dirResp, auth.IDHex, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyDirectory failed: %v", err)
	}
	for _, tier := range AllVoucherTiers {
		k := FormatTierEpoch(epoch, tier)
		if dirResp.Payload.TierRSAPubDER[k] == "" {
			t.Fatalf("missing signed payload.tierRsaPubDer[%s] in /v1/directory", k)
		}
	}

	// Provision Pro and Sovereign subscriptions
	proKey, _ := GenerateAccessKey()
	sovKey, _ := GenerateAccessKey()
	now := time.Now().UTC()
	_ = srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(proKey),
		StripeSubID: "sub_pro_automint",
		PlanID:      "pro_monthly",
		Tier:        TierPro,
		Status:      SubStatusActive,
		ActiveUntil: now.Add(35 * 24 * time.Hour),
		Epoch:       epoch,
		MonthlyCap:  300,
	})
	_ = srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(sovKey),
		StripeSubID: "sub_sov_automint",
		PlanID:      "sovereign_monthly",
		Tier:        TierSovereign,
		Status:      SubStatusActive,
		ActiveUntil: now.Add(35 * 24 * time.Hour),
		Epoch:       epoch,
		MonthlyCap:  1000,
	})

	// 2. End-to-end RFC 9474 silent auto-mint for Pro tier
	proPK, err := ParseRSAPublicKeyPEMOrDER(dirResp.Payload.TierRSAPubDER[epoch+":pro"])
	if err != nil {
		t.Fatalf("parse pro tier pubkey: %v", err)
	}
	var blindedB64 []string
	var pendings []*PendingVoucher
	for i := 0; i < 3; i++ {
		bm, pend, err := NewBlindedVoucherRequest(epoch+":pro", proPK)
		if err != nil {
			t.Fatal(err)
		}
		blindedB64 = append(blindedB64, base64.StdEncoding.EncodeToString(bm))
		pendings = append(pendings, pend)
	}
	mintBody, _ := json.Marshal(map[string]any{
		"accessKey":       proKey,
		"blindedMessages": blindedB64,
	})
	rrMint := httptest.NewRecorder()
	h.ServeHTTP(rrMint, httptest.NewRequest(http.MethodPost, "/v1/subscriptions/auto-mint", bytes.NewReader(mintBody)))
	if rrMint.Code != http.StatusOK {
		t.Fatalf("POST /v1/subscriptions/auto-mint returned %d: %s", rrMint.Code, rrMint.Body.String())
	}
	var mintResp struct {
		Epoch             string   `json:"epoch"`
		Tier              string   `json:"tier"`
		BlindedSignatures []string `json:"blindedSignatures"`
		RemainingPasses   int      `json:"remainingPasses"`
		ActiveUntil       string   `json:"activeUntil"`
	}
	if err := json.Unmarshal(rrMint.Body.Bytes(), &mintResp); err != nil {
		t.Fatal(err)
	}
	if mintResp.Epoch != epoch+":pro" || mintResp.Tier != TierPro || len(mintResp.BlindedSignatures) != 3 || mintResp.RemainingPasses != 297 {
		t.Fatalf("unexpected auto-mint response: %+v", mintResp)
	}

	// Unblind and verify with /v1/vouchers/verify
	sig0, _ := base64.StdEncoding.DecodeString(mintResp.BlindedSignatures[0])
	proVoucher, err := pendings[0].Finalize(sig0)
	if err != nil {
		t.Fatalf("Finalize pro auto-mint voucher: %v", err)
	}
	vBytes, _ := json.Marshal(proVoucher)
	rrVer := httptest.NewRecorder()
	h.ServeHTTP(rrVer, httptest.NewRequest(http.MethodPost, "/v1/vouchers/verify", bytes.NewReader(vBytes)))
	if rrVer.Code != http.StatusOK {
		t.Fatalf("/v1/vouchers/verify rejected pro voucher (%d): %s", rrVer.Code, rrVer.Body.String())
	}
	var verResp struct {
		Valid         bool   `json:"valid"`
		Epoch         string `json:"epoch"`
		Tier          string `json:"tier"`
		NullifierHash string `json:"nullifierHash"`
	}
	_ = json.Unmarshal(rrVer.Body.Bytes(), &verResp)
	if !verResp.Valid || verResp.Epoch != epoch+":pro" || verResp.Tier != TierPro || verResp.NullifierHash == HashAccessKey(proKey) {
		t.Fatalf("unexpected verify response: %+v", verResp)
	}
	// Replay MUST be rejected (403)
	rrReplay := httptest.NewRecorder()
	h.ServeHTTP(rrReplay, httptest.NewRequest(http.MethodPost, "/v1/vouchers/verify", bytes.NewReader(vBytes)))
	if rrReplay.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on replay, got %d", rrReplay.Code)
	}

	// 3. Privilege escalation defense: relabeling a Pro voucher to Sovereign MUST fail!
	sig1, _ := base64.StdEncoding.DecodeString(mintResp.BlindedSignatures[1])
	forgedSov, err := pendings[1].Finalize(sig1)
	if err != nil {
		t.Fatal(err)
	}
	forgedSov.Epoch = epoch + ":sovereign"
	forgedBytes, _ := json.Marshal(forgedSov)
	rrForge := httptest.NewRecorder()
	h.ServeHTTP(rrForge, httptest.NewRequest(http.MethodPost, "/v1/vouchers/verify", bytes.NewReader(forgedBytes)))
	if rrForge.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: Pro voucher relabeled to Sovereign was accepted (%d)!", rrForge.Code)
	}

	// 4. PoW free trial tier isolation: PoW requesting "pro" MUST be rejected; PoW requesting "free" signs with isolated <epoch>:free key!
	powReceipt, err := SolvePoWTrial(epoch, 8)
	if err != nil {
		t.Fatal(err)
	}
	freePK, err := ParseRSAPublicKeyPEMOrDER(dirResp.Payload.TierRSAPubDER[epoch+":free"])
	if err != nil {
		t.Fatal(err)
	}
	freeBM, freePend, err := NewBlindedVoucherRequest(epoch+":free", freePK)
	if err != nil {
		t.Fatal(err)
	}
	badPowBody, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  powReceipt,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(freeBM)},
		Tier:            TierPro,
	})
	rrBadPow := httptest.NewRecorder()
	h.ServeHTTP(rrBadPow, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(badPowBody)))
	if rrBadPow.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: PoW receipt requesting tier=pro was not rejected with 403 (got %d)", rrBadPow.Code)
	}

	goodPowBody, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  powReceipt,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(freeBM)},
		Tier:            TierFree,
	})
	rrFree := httptest.NewRecorder()
	h.ServeHTTP(rrFree, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(goodPowBody)))
	if rrFree.Code != http.StatusOK {
		t.Fatalf("PoW tier=free blind-sign failed (%d): %s", rrFree.Code, rrFree.Body.String())
	}
	var freeBS blindSignResp
	_ = json.Unmarshal(rrFree.Body.Bytes(), &freeBS)
	if freeBS.Epoch != epoch+":free" {
		t.Fatalf("expected epoch %q, got %q", epoch+":free", freeBS.Epoch)
	}
	freeSig, _ := base64.StdEncoding.DecodeString(freeBS.BlindSignatures[0])
	freeVoucher, err := freePend.Finalize(freeSig)
	if err != nil {
		t.Fatalf("Finalize free voucher: %v", err)
	}
	// Relabeling free voucher to pro MUST fail cryptographically!
	forgedPro := *freeVoucher
	forgedPro.Epoch = epoch + ":pro"
	if err := srv.MultiEpoch.Redeem(&forgedPro); err == nil {
		t.Fatalf("SECURITY FAILURE: Free PoW voucher relabeled to Pro verified!")
	}
	// Genuine free voucher MUST verify with tier="free"
	if err := srv.MultiEpoch.Redeem(freeVoucher); err != nil {
		t.Fatalf("valid free voucher rejected: %v", err)
	}

	// 5. Sovereign tier silent auto-mint + unblind + verify
	sovPK, err := ParseRSAPublicKeyPEMOrDER(dirResp.Payload.TierRSAPubDER[epoch+":sovereign"])
	if err != nil {
		t.Fatalf("parse sovereign tier pubkey: %v", err)
	}
	sovBM, sovPend, err := NewBlindedVoucherRequest(epoch+":sovereign", sovPK)
	if err != nil {
		t.Fatal(err)
	}
	sovMintBody, _ := json.Marshal(map[string]any{
		"accessKey":       sovKey,
		"blindedMessages": []string{base64.StdEncoding.EncodeToString(sovBM)},
	})
	rrSov := httptest.NewRecorder()
	h.ServeHTTP(rrSov, httptest.NewRequest(http.MethodPost, "/v1/subscriptions/auto-mint", bytes.NewReader(sovMintBody)))
	if rrSov.Code != http.StatusOK {
		t.Fatalf("sovereign auto-mint failed (%d): %s", rrSov.Code, rrSov.Body.String())
	}
	var sovResp struct {
		Epoch             string   `json:"epoch"`
		Tier              string   `json:"tier"`
		BlindedSignatures []string `json:"blindedSignatures"`
		RemainingPasses   int      `json:"remainingPasses"`
	}
	_ = json.Unmarshal(rrSov.Body.Bytes(), &sovResp)
	if sovResp.Epoch != epoch+":sovereign" || sovResp.Tier != TierSovereign || sovResp.RemainingPasses != 999 {
		t.Fatalf("unexpected sovereign auto-mint response: %+v", sovResp)
	}
	sovSig, _ := base64.StdEncoding.DecodeString(sovResp.BlindedSignatures[0])
	sovVoucher, err := sovPend.Finalize(sovSig)
	if err != nil {
		t.Fatalf("Finalize sovereign voucher: %v", err)
	}
	if err := srv.MultiEpoch.Redeem(sovVoucher); err != nil {
		t.Fatalf("valid sovereign voucher rejected: %v", err)
	}
}

func TestWave132_SubscriptionVerifyEndpointAndWallSecret(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.WallSharedSecret = []byte("super-secret-wall-token-32bytes!")

	activeKey, _ := GenerateAccessKey()
	canceledKey, _ := GenerateAccessKey()
	now := time.Now().UTC()
	_ = srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(activeKey),
		StripeSubID: "sub_wall_active",
		PlanID:      "sovereign_monthly",
		Tier:        TierSovereign,
		Status:      SubStatusActive,
		ActiveUntil: now.Add(30 * 24 * time.Hour),
		Epoch:       "2027-01",
		MonthlyCap:  1000,
	})
	_ = srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(canceledKey),
		StripeSubID: "sub_wall_canceled",
		PlanID:      "pro_monthly",
		Tier:        TierPro,
		Status:      SubStatusCanceled,
		ActiveUntil: now.Add(30 * 24 * time.Hour),
		Epoch:       "2027-01",
		MonthlyCap:  300,
	})

	h := srv.Handler()
	callVerify := func(key, secret string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"accessKey": key})
		req := httptest.NewRequest(http.MethodPost, "/v1/subscriptions/verify", bytes.NewReader(body))
		if secret != "" {
			req.Header.Set("X-QVeil-Wall-Secret", secret)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Missing or wrong X-QVeil-Wall-Secret MUST fail closed with 401
	if rr := callVerify(activeKey, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without wall secret, got %d", rr.Code)
	}
	if rr := callVerify(activeKey, "wrong-secret"); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong wall secret, got %d", rr.Code)
	}

	// 2. Valid secret + active Sovereign key -> 200 active=true, tier=sovereign
	rrOK := callVerify(activeKey, string(srv.WallSharedSecret))
	if rrOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rrOK.Code, rrOK.Body.String())
	}
	var outOK struct {
		Active          bool   `json:"active"`
		Tier            string `json:"tier"`
		ActiveUntil     string `json:"activeUntil"`
		RemainingPasses int    `json:"remainingPasses"`
	}
	if err := json.Unmarshal(rrOK.Body.Bytes(), &outOK); err != nil || !outOK.Active || outOK.Tier != TierSovereign || outOK.RemainingPasses != 1000 {
		t.Fatalf("unexpected verify active response: %s", rrOK.Body.String())
	}

	// 3. Valid secret + canceled key -> 200 active=false, tier=free
	rrCan := callVerify(canceledKey, string(srv.WallSharedSecret))
	if rrCan.Code != http.StatusOK {
		t.Fatalf("expected 200 for canceled verify, got %d", rrCan.Code)
	}
	var outCan struct {
		Active bool   `json:"active"`
		Tier   string `json:"tier"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(rrCan.Body.Bytes(), &outCan); err != nil || outCan.Active || outCan.Tier != TierFree || outCan.Error == "" {
		t.Fatalf("unexpected canceled verify response: %s", rrCan.Body.String())
	}

	// 4. Valid secret + unknown key -> 200 active=false, tier=free
	rrInv := callVerify("QV-AAAA-BBBB-CCCC-DDDD", string(srv.WallSharedSecret))
	if rrInv.Code != http.StatusOK {
		t.Fatalf("expected 200 for unknown verify, got %d", rrInv.Code)
	}
	var outInv struct {
		Active bool   `json:"active"`
		Tier   string `json:"tier"`
	}
	if err := json.Unmarshal(rrInv.Body.Bytes(), &outInv); err != nil || outInv.Active || outInv.Tier != TierFree {
		t.Fatalf("unexpected unknown verify response: %s", rrInv.Body.String())
	}
}

func TestWave132_TierBandwidthLimiterAndGuardEnforcement(t *testing.T) {
	// 1. ParseVoucherTier checks (including legacy bare epoch backward compat!)
	cases := map[string]string{
		"2027-01:free":      TierFree,
		"2027-01:pro":       TierPro,
		"2027-01:sovereign": TierSovereign,
		"2027-01:team":      TierTeam,
		"2026-12":           TierPro, // Legacy bare epoch maps to Pro (unlimited)
		"2027-01:unknown":   TierFree,
	}
	for ep, want := range cases {
		if got := ParseVoucherTier(ep); got != want {
			t.Fatalf("ParseVoucherTier(%q) = %q, want %q", ep, got, want)
		}
	}

	// 2. Policy defaults & limiter unit tests
	freeLim := NewTierBandwidthLimiter(TierFree)
	if freeLim.IsUnlimited() || freeLim.Policy().MaxBytesPerSec != FreeTierMaxBytesPerSec || freeLim.Policy().MaxSessionBytes != FreeTierMaxSessionBytes {
		t.Fatalf("unexpected free policy: %+v", freeLim.Policy())
	}
	if err := freeLim.CheckHopPolicy(3); !errors.Is(err, ErrTierMultiHopNotAllowed) {
		t.Fatalf("expected free tier to block 3-hop, got %v", err)
	}
	if err := freeLim.CheckHopPolicy(2); err != nil {
		t.Fatalf("expected free tier to allow 2-hop, got %v", err)
	}

	proLim := NewTierBandwidthLimiter(TierPro)
	if !proLim.IsUnlimited() || proLim.CheckHopPolicy(3) != nil {
		t.Fatalf("expected pro tier unlimited and 3-hop allowed")
	}

	// Fast unit test for token bucket throttle & session cap enforcement
	cappedLim := NewTierBandwidthLimiterWithPolicy(TierPolicy{
		Tier:            TierFree,
		MaxBytesPerSec:  100_000, // 100 KB/s
		BurstBytes:      10_000,  // 10 KB burst
		MaxSessionBytes: 25_000,  // 25 KB session cap
		AllowMultiHop3:  false,
	})
	start := time.Now()
	if err := cappedLim.WaitAndAccount(context.Background(), 15_000); err != nil {
		t.Fatalf("WaitAndAccount 15KB: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 35*time.Millisecond {
		t.Fatalf("expected token bucket throttle (>=35ms for 5KB over burst at 100KB/s), elapsed=%v", elapsed)
	}
	if err := cappedLim.WaitAndAccount(context.Background(), 12_000); !errors.Is(err, ErrTierSessionCapExceeded) {
		t.Fatalf("expected ErrTierSessionCapExceeded at 27KB > 25KB cap, got %v", err)
	}

	// 3. Live GuardServer tier gating test: free voucher rejected on |hops=3, pro voucher allowed!
	epoch := "2027-01"
	proIss, _ := NewVoucherIssuer(epoch, 2048)
	ring, err := NewTierVoucherRing(epoch, proIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	mev := NewMultiEpochVoucherVerifier()
	_ = mev.AddEpoch(epoch, proIss.PublicKey())
	_ = ring.RegisterIntoVerifier(mev)

	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	guard.MultiEpochVerifier = mev

	exit, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Close()

	mintTierVoucher := func(tier string) *AccessVoucher {
		vi, te, err := ring.IssuerForTier(tier)
		if err != nil {
			t.Fatal(err)
		}
		bm, pend, err := NewBlindedVoucherRequest(te, vi.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := vi.BlindSign(bm)
		if err != nil {
			t.Fatal(err)
		}
		v, err := pend.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	// Free voucher attempting |hops=3 MUST be rejected by Guard!
	freeV := mintTierVoucher(TierFree)
	rawConn, err := net.DialTimeout("tcp", guard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	clientID, _ := GenerateScopedIdentity("client_test")
	sess, err := HandshakeInitiator(rawConn, clientID, false)
	if err != nil {
		rawConn.Close()
		t.Fatal(err)
	}
	vRaw, _ := json.Marshal(freeV)
	_ = sess.SendFrame(MsgVoucherPresent, 0, vRaw)
	mt, _, _, _, err := sess.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		sess.Close()
		t.Fatalf("expected MsgVoucherAccepted for valid free voucher, got mt=%d err=%v", mt, err)
	}
	_ = sess.SendFrame(MsgGuardDialExit, 0, []byte(exit.Listener.Addr().String()+"|hops=3"))
	mt2, _, msg2, _, err := sess.RecvFrame()
	sess.Close()
	if err != nil || mt2 != MsgVoucherRejected {
		t.Fatalf("expected Guard to reject free tier |hops=3 with MsgVoucherRejected, got mt=%d msg=%q err=%v", mt2, string(msg2), err)
	}

	// Pro voucher requesting |hops=3 MUST be accepted (MsgGuardExitReady)!
	proV := mintTierVoucher(TierPro)
	rawConn2, err := net.DialTimeout("tcp", guard.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := HandshakeInitiator(rawConn2, clientID, false)
	if err != nil {
		rawConn2.Close()
		t.Fatal(err)
	}
	vRaw2, _ := json.Marshal(proV)
	_ = sess2.SendFrame(MsgVoucherPresent, 0, vRaw2)
	mt, _, _, _, err = sess2.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		sess2.Close()
		t.Fatalf("expected MsgVoucherAccepted for pro voucher, got mt=%d err=%v", mt, err)
	}
	_ = sess2.SendFrame(MsgGuardDialExit, 0, []byte(exit.Listener.Addr().String()+"|hops=3"))
	mt2, _, _, _, err = sess2.RecvFrame()
	sess2.Close()
	if err != nil || mt2 != MsgGuardExitReady {
		t.Fatalf("expected Guard to accept pro tier |hops=3 with MsgGuardExitReady, got mt=%d err=%v", mt2, err)
	}
}

func TestWave132_PortalPricingAndDownloadAliases(t *testing.T) {
	issuer, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 10}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Download aliases fix /download/android, /download/whisper-android-arm64, /download/whisper-android
	for path, wantSub := range map[string]string{
		"/download/android":               "v1.6.9/Q-Veil-v1.6.9-android-arm64.apk",
		"/download/whisper-android-arm64": "v1.6.9/Q-Veil-Whisper-v1.6.9-android-arm64.apk",
		"/download/whisper-android":       "v1.6.9/Q-Veil-Whisper-v1.6.9-android-arm64.apk",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusFound || !strings.Contains(loc, wantSub) {
			t.Fatalf("GET %s expected 302 containing %q, got %d %q", path, wantSub, rec.Code, loc)
		}
	}

	// 2. Portal HTML renders new tiered pricing + ?ref= forwarding + keeps Z3 16/16 UNSAT
	recPortal := httptest.NewRecorder()
	h.ServeHTTP(recPortal, httptest.NewRequest(http.MethodGet, "/", nil))
	if recPortal.Code != http.StatusOK {
		t.Fatalf("GET / returned %d", recPortal.Code)
	}
	html := recPortal.Body.String()
	for _, want := range []string{
		"Q-Veil Pro",
		"Q-Veil Sovereign",
		"pro_monthly",
		"pro_yearly",
		"sovereign_monthly",
		"sovereign_yearly",
		"$59/yr",
		"$179/yr",
		"Z3 16/16 UNSAT",
		"new URLSearchParams(location.search).get('ref')",
		"runFreePoWTrial()",
		"createStealthInvoice('30day')",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("portal HTML missing expected substring %q", want)
		}
	}

	// 3. /checkout/success includes subscription activation card + qveil://activate deep link
	recSucc := httptest.NewRecorder()
	h.ServeHTTP(recSucc, httptest.NewRequest(http.MethodGet, "/checkout/success?session_id=cs_test_12345678", nil))
	if recSucc.Code != http.StatusOK {
		t.Fatalf("GET /checkout/success returned %d", recSucc.Code)
	}
	succHTML := recSucc.Body.String()
	for _, want := range []string{"Open in Q-Veil App", "qveil://activate?k=", "buildQRv3SVG", "mintPaidVouchers"} {
		if !strings.Contains(succHTML, want) {
			t.Fatalf("/checkout/success HTML missing expected substring %q", want)
		}
	}
	// C4 regression check: /checkout/success MUST NEVER persist raw accessKey in sessionStorage!
	if strings.Contains(succHTML, "qveil_sub_key_") || strings.Contains(succHTML, "sessionStorage.setItem(subCacheKey") {
		t.Fatalf("SECURITY FAILURE (C4): /checkout/success HTML still persists subscription accessKey in sessionStorage!")
	}
}

// ============================================================================
// WAVE 133 ADVERSARIAL REGRESSION TESTS (C1, C4, C5, C6, H1, H9, M3, L5)
// ============================================================================

// TestWave132_C1_PoWForcedToFreeTierByDefault proves C1:
//   - NewIssuerHTTPServer defaults EnforceFreeTierPoW=true.
//   - ANY pow: blind-sign request (even omitting "tier") ALWAYS signs with <epoch>:free
//     and NEVER falls through to bare-epoch paid s.Issuer.
//   - Unblinded <epoch>:free voucher verifies seamlessly on /v1/vouchers/verify & MultiEpoch
//     with tier="free", while bare-epoch paid VoucherVerifier and :pro relabeling REJECT it.
func TestWave132_C1_PoWForcedToFreeTierByDefault(t *testing.T) {
	epoch := "2027-01"
	issuer, err := NewVoucherIssuer(epoch, 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	pow := &PoWTrialVerifier{Epoch: epoch, DifficultyBits: 8, TrialQuota: 3}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, pow, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !srv.EnforceFreeTierPoW {
		t.Fatalf("C1 FAILURE: NewIssuerHTTPServer must default EnforceFreeTierPoW=true")
	}
	srv.PoWVerifier = pow
	h := srv.Handler()

	// Fetch signed directory and parse signed <epoch>:free key
	rrDir := httptest.NewRecorder()
	h.ServeHTTP(rrDir, httptest.NewRequest(http.MethodGet, "/v1/directory", nil))
	var sd SignedDirectory
	if err := json.Unmarshal(rrDir.Body.Bytes(), &sd); err != nil {
		t.Fatal(err)
	}
	freePK, err := ParseRSAPublicKeyPEMOrDER(sd.Payload.TierRSAPubDER[epoch+":free"])
	if err != nil {
		t.Fatalf("parse signed :free pubkey: %v", err)
	}
	if freePK.N.Cmp(issuer.PublicKey().N) == 0 {
		t.Fatalf("C1/C5 FAILURE: :free key collided with bare-epoch paid key")
	}

	// Adversary mines PoW receipt and OMITS "tier" hoping to trick server into signing with paid key!
	powReceipt, err := SolvePoWTrial(epoch, 8)
	if err != nil {
		t.Fatal(err)
	}
	freeBM, freePend, err := NewBlindedVoucherRequest(epoch+":free", freePK)
	if err != nil {
		t.Fatal(err)
	}
	// Notice Tier is intentionally omitted ("")!
	body, _ := json.Marshal(blindSignReq{
		PaymentReceipt:  powReceipt,
		BlindedMessages: []string{base64.StdEncoding.EncodeToString(freeBM)},
	})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/v1/vouchers/blind-sign", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected PoW blind-sign to succeed under :free tier, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp blindSignResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Epoch != epoch+":free" {
		t.Fatalf("C1 FAILURE: PoW without tier signed with epoch %q instead of %q", resp.Epoch, epoch+":free")
	}

	sigBytes, _ := base64.StdEncoding.DecodeString(resp.BlindSignatures[0])
	voucher, err := freePend.Finalize(sigBytes)
	if err != nil {
		t.Fatalf("Finalize under :free key failed (server did not sign with :free key): %v", err)
	}

	// Paid bare-epoch verifier MUST reject the free PoW voucher!
	bareForged := *voucher
	bareForged.Epoch = epoch
	if err := srv.VoucherVerifier.Redeem(&bareForged); err == nil {
		t.Fatalf("C1 FAILURE: bare-epoch paid verifier accepted PoW voucher!")
	}
	// Relabeling to :pro MUST fail!
	proForged := *voucher
	proForged.Epoch = epoch + ":pro"
	if err := srv.MultiEpoch.Redeem(&proForged); err == nil {
		t.Fatalf("C1 FAILURE: :pro verifier accepted PoW voucher!")
	}

	// Genuine <epoch>:free voucher verifies cleanly on /v1/vouchers/verify with tier=="free"!
	vJSON, _ := json.Marshal(voucher)
	rrVer := httptest.NewRecorder()
	h.ServeHTTP(rrVer, httptest.NewRequest(http.MethodPost, "/v1/vouchers/verify", bytes.NewReader(vJSON)))
	if rrVer.Code != http.StatusOK {
		t.Fatalf("/v1/vouchers/verify rejected valid :free voucher (%d): %s", rrVer.Code, rrVer.Body.String())
	}
	var verOut struct {
		Valid bool   `json:"valid"`
		Epoch string `json:"epoch"`
		Tier  string `json:"tier"`
	}
	if err := json.Unmarshal(rrVer.Body.Bytes(), &verOut); err != nil || !verOut.Valid || verOut.Epoch != epoch+":free" || verOut.Tier != TierFree {
		t.Fatalf("unexpected verify response: %s", rrVer.Body.String())
	}
}

// TestWave132_C4_ConcurrentProvisionOnceAndOneTimeClaim proves C4:
//   - 20 concurrent goroutines racing checkout.session.completed webhook + GET /v1/billing/stripe-session
//     create EXACTLY ONE SubscriptionRecord in RAM and WAL (zero duplicate orphaned keys!).
//   - ClaimBySessionID enforces strict ONE-TIME disclosure of raw accessKey over HTTP with Cache-Control: no-store.
func TestWave132_C4_ConcurrentProvisionOnceAndOneTimeClaim(t *testing.T) {
	webhookSecret := []byte("whsec_wave133_c4_race_secret")
	receiptSecret := []byte("wave133-c4-receipt-secret-32bytes")

	stripeMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/checkout/sessions/cs_test_c4_race_0001" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cs_test_c4_race_0001","mode":"subscription","status":"complete","payment_status":"paid","currency":"usd","amount_total":700,"subscription":"sub_c4_race_0001","metadata":{"application":"qveil","plan_id":"pro_monthly","tier":"pro"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stripeMock.Close()

	walPath := filepath.Join(t.TempDir(), "subs_c4.jsonl")
	subStore, err := OpenSubscriptionStore(walPath)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &StripeReceiptVerifier{SigningSecret: receiptSecret}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.AttachSubscriptionStore(subStore)
	srv.StripeAPIKey = "sk_test_c4"
	srv.StripeAPIBase = stripeMock.URL
	srv.StripeWebhookSecret = webhookSecret
	srv.StripeReceiptSecret = receiptSecret
	// Raise limiter burst for 20-goroutine localhost stress test
	srv.billingRateLimiter = NewIPRateLimiter(1000, 1000)

	h := srv.Handler()

	// Fire 10 concurrent webhooks (distinct event IDs simulating retries/duplicates) +
	// 10 concurrent browser /v1/billing/stripe-session requests simultaneously!
	const totalWorkers = 20
	var claimedKeysMu sync.Mutex
	var claimedKeys []string
	var wg sync.WaitGroup
	startCh := make(chan struct{})

	for i := 0; i < totalWorkers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			if idx%2 == 0 {
				body := []byte(fmt.Sprintf(`{"id":"evt_c4_race_%d","type":"checkout.session.completed","data":{"object":{"id":"cs_test_c4_race_0001","mode":"subscription","status":"complete","payment_status":"paid","currency":"usd","amount_total":700,"subscription":"sub_c4_race_0001","metadata":{"application":"qveil","plan_id":"pro_monthly","tier":"pro"}}}}`, idx))
				req := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-webhook", bytes.NewReader(body))
				req.Header.Set("Stripe-Signature", SignStripeWebhookForTest(body, webhookSecret, time.Now().UTC()))
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Errorf("webhook %d unexpected status %d: %s", idx, rr.Code, rr.Body.String())
				}
				return
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_c4_race_0001", nil))
			if rr.Code != http.StatusOK {
				t.Errorf("stripe-session %d unexpected status %d: %s", idx, rr.Code, rr.Body.String())
				return
			}
			if cc := rr.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
				t.Errorf("C4 FAILURE: stripe-session missing Cache-Control: no-store (got %q)", cc)
			}
			var out struct {
				AccessKey  string `json:"accessKey"`
				KeyExpired bool   `json:"keyExpired"`
			}
			if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
				t.Errorf("unmarshal stripe-session %d: %v", idx, err)
				return
			}
			if out.AccessKey != "" {
				claimedKeysMu.Lock()
				claimedKeys = append(claimedKeys, out.AccessKey)
				claimedKeysMu.Unlock()
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	// Exactly ONE HTTP caller MUST have received the raw AccessKey!
	if len(claimedKeys) != 1 {
		t.Fatalf("C4 FAILURE: expected raw AccessKey disclosed EXACTLY ONCE, got %d disclosures", len(claimedKeys))
	}
	onlyKey := claimedKeys[0]
	if !IsValidAccessKeyFormat(onlyKey) {
		t.Fatalf("invalid claimed key: %q", onlyKey)
	}

	// Subsequent /v1/billing/stripe-session MUST NOT disclose the key again!
	rrAfter := httptest.NewRecorder()
	h.ServeHTTP(rrAfter, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_c4_race_0001", nil))
	var afterOut struct {
		AccessKey  string `json:"accessKey"`
		KeyExpired bool   `json:"keyExpired"`
	}
	_ = json.Unmarshal(rrAfter.Body.Bytes(), &afterOut)
	if afterOut.AccessKey != "" || !afterOut.KeyExpired {
		t.Fatalf("C4 FAILURE: repeat stripe-session re-disclosed key or did not mark expired: %s", rrAfter.Body.String())
	}

	// Exactly ONE SubscriptionRecord MUST exist in RAM and WAL (zero orphaned keys!)
	subStore.mu.RLock()
	numKeys := len(subStore.byKeyHash)
	numSubs := len(subStore.bySubID)
	subStore.mu.RUnlock()
	if numKeys != 1 || numSubs != 1 {
		t.Fatalf("C4 FAILURE: duplicate/orphaned keys created! byKeyHash=%d bySubID=%d (want 1, 1)", numKeys, numSubs)
	}
	walRaw, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(walRaw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("C4 FAILURE: expected exactly 1 WAL record, got %d lines", len(lines))
	}
	if _, err := subStore.Verify(onlyKey, time.Now().UTC()); err != nil {
		t.Fatalf("single provisioned key failed Verify: %v", err)
	}
}

// TestWave132_C5_SharedNullifierBarrierAndPersistedDistinctTierKeys proves C5:
//   - NewMultiEpochVoucherVerifier initializes a shared atomic MemoryNullifierStore by default,
//     blocking cross-tag/cross-epoch double-spend of the same voucher nullifier even on RAM-only Guards.
//   - OpenTierVoucherRing generates distinct RSA-2048 keys per (epoch, tier) distinct from legacyIssuer,
//     persists them atomically with 0600 permissions to <stateDir>/tier-keys/<epoch>-<tier>.pem,
//     and reloads identical keys across restarts.
//   - Rotate(newEpoch, ...) generates fresh persisted distinct keys for newEpoch while preserving
//     prior epoch grace verification.
func TestWave132_C5_SharedNullifierBarrierAndPersistedDistinctTierKeys(t *testing.T) {
	// Part 1: Shared atomic nullifier barrier in NewMultiEpochVoucherVerifier
	sharedIss, err := NewVoucherIssuer("2027-01", 2048)
	if err != nil {
		t.Fatal(err)
	}
	mev := NewMultiEpochVoucherVerifier()
	// Register two distinct epoch tags pointing at the same key to directly test cross-tag replay defense
	if err := mev.AddEpoch("2027-01", sharedIss.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := mev.AddEpoch("2027-01:pro", sharedIss.PublicKey()); err != nil {
		t.Fatal(err)
	}
	bm, pend, err := NewBlindedVoucherRequest("2027-01", sharedIss.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sharedIss.BlindSign(bm)
	if err != nil {
		t.Fatal(err)
	}
	vBare, err := pend.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := mev.Redeem(vBare); err != nil {
		t.Fatalf("first redeem failed: %v", err)
	}
	// Relabeling same nullifier to "2027-01:pro" MUST be blocked by the shared atomic MemoryNullifierStore!
	vProReplay := *vBare
	vProReplay.Epoch = "2027-01:pro"
	if err := mev.Redeem(&vProReplay); err == nil {
		t.Fatalf("C5 FAILURE: cross-tag double-spend succeeded on RAM-only MultiEpochVoucherVerifier!")
	}

	// Part 2: OpenTierVoucherRing distinctness + 0600 atomic persistence + restart survival
	stateDir := t.TempDir()
	legacy202701, _ := NewVoucherIssuer("2027-01", 2048)
	ring1, err := OpenTierVoucherRing(stateDir, "2027-01", legacy202701)
	if err != nil {
		t.Fatalf("OpenTierVoucherRing: %v", err)
	}
	seenModuli := map[string]string{
		legacy202701.PublicKey().N.Text(16): "legacy:2027-01",
	}
	tierKeysBefore := make(map[string]string)
	for _, tier := range AllVoucherTiers {
		vi, te, err := ring1.IssuerForTier(tier)
		if err != nil {
			t.Fatalf("IssuerForTier(%s): %v", tier, err)
		}
		if te != "2027-01:"+tier {
			t.Fatalf("unexpected tier epoch %q", te)
		}
		modHex := vi.PublicKey().N.Text(16)
		if prev, dup := seenModuli[modHex]; dup {
			t.Fatalf("C5 FAILURE: key reuse detected between %s and %s!", prev, te)
		}
		seenModuli[modHex] = te
		tierKeysBefore[tier] = modHex

		// Check file exists at <stateDir>/tier-keys/<epoch>-<tier>.pem with strict 0600 permissions
		pemPath := filepath.Join(stateDir, "tier-keys", "2027-01-"+tier+".pem")
		st, err := os.Stat(pemPath)
		if err != nil {
			t.Fatalf("expected persisted tier key at %s: %v", pemPath, err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("C5 FAILURE: %s mode is %o, want 0600", pemPath, perm)
		}
	}

	// Mint a Pro voucher BEFORE simulated restart
	proVI1, proEp1, _ := ring1.IssuerForTier(TierPro)
	pBM, pPend, _ := NewBlindedVoucherRequest(proEp1, proVI1.PublicKey())
	pSig, _ := proVI1.BlindSign(pBM)
	preRestartVoucher, err := pPend.Finalize(pSig)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate restart: reopen OpenTierVoucherRing from stateDir -> keys MUST match identically!
	ringReloaded, err := OpenTierVoucherRing(stateDir, "2027-01", legacy202701)
	if err != nil {
		t.Fatalf("reopen OpenTierVoucherRing: %v", err)
	}
	for _, tier := range AllVoucherTiers {
		vi, _, err := ringReloaded.IssuerForTier(tier)
		if err != nil {
			t.Fatal(err)
		}
		if vi.PublicKey().N.Text(16) != tierKeysBefore[tier] {
			t.Fatalf("C5 FAILURE: tier %s RSA key changed across restart!", tier)
		}
	}
	mevReloaded := NewMultiEpochVoucherVerifier()
	if err := ringReloaded.RegisterIntoVerifier(mevReloaded); err != nil {
		t.Fatal(err)
	}
	if err := mevReloaded.Redeem(preRestartVoucher); err != nil {
		t.Fatalf("C5 FAILURE: voucher minted before restart rejected after reload: %v", err)
	}

	// Part 3: Rotate to 2027-02 -> MUST generate FRESH distinct persisted keys (never copying 2027-01 keys!)
	legacy202702, _ := NewVoucherIssuer("2027-02", 2048)
	seenModuli[legacy202702.PublicKey().N.Text(16)] = "legacy:2027-02"
	if err := ringReloaded.Rotate("2027-02", legacy202702, true); err != nil {
		t.Fatalf("Rotate(2027-02): %v", err)
	}
	for _, tier := range AllVoucherTiers {
		vi, te, err := ringReloaded.IssuerForTier(tier)
		if err != nil {
			t.Fatal(err)
		}
		if te != "2027-02:"+tier {
			t.Fatalf("unexpected rotated tier epoch %q", te)
		}
		modHex := vi.PublicKey().N.Text(16)
		if prev, dup := seenModuli[modHex]; dup {
			t.Fatalf("C5 FAILURE: Rotate copied RSA key from %s into %s!", prev, te)
		}
		seenModuli[modHex] = te
		pemPath := filepath.Join(stateDir, "tier-keys", "2027-02-"+tier+".pem")
		if _, err := os.Stat(pemPath); err != nil {
			t.Fatalf("C5 FAILURE: rotated tier key not persisted at %s: %v", pemPath, err)
		}
	}
	// Grace window MUST retain 2027-01:<tier> public keys (and survive reload in 2027-02!)
	ringAfterRotateRestart, err := OpenTierVoucherRing(stateDir, "2027-02", legacy202702)
	if err != nil {
		t.Fatalf("OpenTierVoucherRing(2027-02) after rotate: %v", err)
	}
	derMap := ringAfterRotateRestart.PublicKeysDER()
	if derMap["2027-01:pro"] == "" || derMap["2027-02:pro"] == "" {
		t.Fatalf("expected both active 2027-02:pro and grace 2027-01:pro in PublicKeysDER, got keys=%v", derMap)
	}
}

// TestWave132_C6_SignedDirectoryCoversTierRSAPubDER proves C6:
//   - GET /v1/directory signs TierRSAPubDER directly inside DirectoryPayload (no unsigned outer fields).
//   - Tampering ANY entry in TierRSAPubDER causes VerifyDirectory to fail closed.
//   - RotateEpoch re-signs DirectoryPayload with fresh TierRSAPubDER including grace keys.
func TestWave132_C6_SignedDirectoryCoversTierRSAPubDER(t *testing.T) {
	iss1, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss1, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 8}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/directory", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /v1/directory: %d", rr.Code)
	}

	// Verify NO unsigned outer tier key fields are emitted at top level!
	var rawTop map[string]json.RawMessage
	if err := json.Unmarshal(rr.Body.Bytes(), &rawTop); err != nil {
		t.Fatal(err)
	}
	for _, forbiddenOuter := range []string{"tierRsaPubDer", "tierVoucherPubDer", "tierVoucherPubKeys"} {
		if _, exists := rawTop[forbiddenOuter]; exists {
			t.Fatalf("C6 FAILURE: unsigned top-level field %q present outside signed payload!", forbiddenOuter)
		}
	}

	var sd SignedDirectory
	if err := json.Unmarshal(rr.Body.Bytes(), &sd); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(&sd, auth.IDHex, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyDirectory on untampered directory failed: %v", err)
	}
	for _, tier := range AllVoucherTiers {
		if sd.Payload.TierRSAPubDER["2027-01:"+tier] == "" {
			t.Fatalf("missing signed tierRsaPubDer[2027-01:%s]", tier)
		}
	}

	// Adversary tampers with sd.Payload.TierRSAPubDER["2027-01:pro"] substituting attacker RSA key!
	attackerIss, _ := NewVoucherIssuer("2027-01:pro", 2048)
	attackerDER, _ := EncodeRSAPublicKeyDER(attackerIss.PublicKey())
	tampered := sd
	tampered.Payload.TierRSAPubDER = make(map[string]string, len(sd.Payload.TierRSAPubDER))
	for k, v := range sd.Payload.TierRSAPubDER {
		tampered.Payload.TierRSAPubDER[k] = v
	}
	tampered.Payload.TierRSAPubDER["2027-01:pro"] = attackerDER
	if _, err := VerifyDirectory(&tampered, auth.IDHex, time.Now().UTC()); err == nil {
		t.Fatalf("C6 FAILURE: VerifyDirectory accepted tampered tierRsaPubDer!")
	}

	// RotateEpoch MUST re-sign DirectoryPayload with both 2027-02 and grace 2027-01 tier keys
	iss2, _ := NewVoucherIssuer("2027-02", 2048)
	if err := srv.RotateEpoch(iss2, true); err != nil {
		t.Fatalf("RotateEpoch: %v", err)
	}
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, httptest.NewRequest(http.MethodGet, "/v1/directory", nil))
	var sd2 SignedDirectory
	if err := json.Unmarshal(rr2.Body.Bytes(), &sd2); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(&sd2, auth.IDHex, time.Now().UTC()); err != nil {
		t.Fatalf("VerifyDirectory after RotateEpoch failed: %v", err)
	}
	if sd2.Payload.TierRSAPubDER["2027-02:pro"] == "" || sd2.Payload.TierRSAPubDER["2027-01:pro"] == "" {
		t.Fatalf("expected rotated signed tierRsaPubDer to include active 2027-02:pro and grace 2027-01:pro")
	}
	if sd2.Payload.TierRSAPubDER["2027-02:pro"] == sd2.Payload.TierRSAPubDER["2027-01:pro"] {
		t.Fatalf("C5/C6 FAILURE: rotated 2027-02:pro key reused 2027-01:pro key!")
	}
}

// TestWave132_H1_GuardFreeTierNoResumeAndServerSideMiddleBlock proves H1:
//   - GuardServer NEVER mints a resumption ticket for TierFree (eliminating 2 GiB cap reset and N*15 Mbps bypass).
//   - Presenting a :free resumption ticket via MsgVoucherResume is rejected with MsgVoucherRejected.
//   - GuardServer rejects TierFree dialing a middle relay server-side EVEN WHEN the client omits "|hops=3".
//   - TierPro still receives/uses resumption tickets and can dial middle relays for 3-hop circuits.
func TestWave132_H1_GuardFreeTierNoResumeAndServerSideMiddleBlock(t *testing.T) {
	epoch := "2027-01"
	legacyIss, _ := NewVoucherIssuer(epoch, 2048)
	ring, err := NewTierVoucherRing(epoch, legacyIss, nil)
	if err != nil {
		t.Fatal(err)
	}
	mev := NewMultiEpochVoucherVerifier()
	_ = mev.AddEpoch(epoch, legacyIss.PublicKey())
	_ = ring.RegisterIntoVerifier(mev)

	guard, err := StartGuardWithVoucherVerifier("127.0.0.1:0", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	guard.MultiEpochVerifier = mev

	// Start two downstream listeners: one is a designated "middle" relay, one is a designated "exit" relay.
	middleRelay, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer middleRelay.Close()
	exitRelay, err := StartExit("127.0.0.1:0", ExitPolicy{AllowLoopback: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer exitRelay.Close()

	guard.SetMiddleRelayAddrs([]string{middleRelay.Listener.Addr().String()})
	guard.SetRelayRoleByAddr(map[string]string{
		middleRelay.Listener.Addr().String(): "middle",
		exitRelay.Listener.Addr().String():   "exit",
	})

	mintTier := func(tier string) *AccessVoucher {
		vi, te, err := ring.IssuerForTier(tier)
		if err != nil {
			t.Fatal(err)
		}
		bm, pend, err := NewBlindedVoucherRequest(te, vi.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := vi.BlindSign(bm)
		if err != nil {
			t.Fatal(err)
		}
		v, err := pend.Finalize(sig)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	clientID, _ := GenerateScopedIdentity("client_h1")
	dialGuard := func() *Session {
		raw, err := net.DialTimeout("tcp", guard.Listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		sess, err := HandshakeInitiator(raw, clientID, false)
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		return sess
	}

	// 1. Free voucher MUST NOT receive a resumption ticket AND dialing middleRelay WITHOUT "|hops=3" MUST be rejected!
	freeV1 := mintTier(TierFree)
	sess1 := dialGuard()
	vRaw1, _ := json.Marshal(freeV1)
	_ = sess1.SendFrame(MsgVoucherPresent, 0, vRaw1)
	mt, _, accPayload, _, err := sess1.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		sess1.Close()
		t.Fatalf("expected MsgVoucherAccepted for free voucher, got mt=%d err=%v", mt, err)
	}
	if ticket := decodeVoucherAcceptedTicket(accPayload); ticket != "" {
		sess1.Close()
		t.Fatalf("H1 FAILURE: Guard minted a resumption ticket for TierFree!")
	}
	// Adversary omits "|hops=3" and sends bare middleRelay address!
	_ = sess1.SendFrame(MsgGuardDialExit, 0, []byte(middleRelay.Listener.Addr().String()))
	mt2, _, msg2, _, err := sess1.RecvFrame()
	sess1.Close()
	if err != nil || mt2 != MsgVoucherRejected {
		t.Fatalf("H1 FAILURE: Guard allowed TierFree to dial middle relay when |hops=3 was omitted! mt=%d msg=%q err=%v", mt2, string(msg2), err)
	}

	// 2. Even if someone obtains/forges a valid AEAD resumption ticket for "2027-01:free", MsgVoucherResume MUST reject it!
	forgedFreeTicket, err := guard.Resumption.Mint("2027-01:free")
	if err != nil {
		t.Fatal(err)
	}
	sess2 := dialGuard()
	_ = sess2.SendFrame(MsgVoucherResume, 0, []byte(forgedFreeTicket))
	mtR, _, _, _, err := sess2.RecvFrame()
	sess2.Close()
	if err != nil || mtR != MsgVoucherRejected {
		t.Fatalf("H1 FAILURE: Guard accepted MsgVoucherResume for TierFree (mt=%d err=%v)!", mtR, err)
	}

	// 3. Free voucher dialing a legitimate "exit" relay MUST succeed!
	freeV2 := mintTier(TierFree)
	sess3 := dialGuard()
	vRaw2, _ := json.Marshal(freeV2)
	_ = sess3.SendFrame(MsgVoucherPresent, 0, vRaw2)
	mt, _, _, _, err = sess3.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		sess3.Close()
		t.Fatalf("free voucher 2 rejected: mt=%d err=%v", mt, err)
	}
	_ = sess3.SendFrame(MsgGuardDialExit, 0, []byte(exitRelay.Listener.Addr().String()))
	mt3, _, _, _, err := sess3.RecvFrame()
	sess3.Close()
	if err != nil || mt3 != MsgGuardExitReady {
		t.Fatalf("expected TierFree to dial exit relay cleanly, got mt=%d err=%v", mt3, err)
	}

	// 4. Pro voucher STILL gets a valid resumption ticket AND can dial middleRelay for 3-hop!
	proV := mintTier(TierPro)
	sess4 := dialGuard()
	vRawPro, _ := json.Marshal(proV)
	_ = sess4.SendFrame(MsgVoucherPresent, 0, vRawPro)
	mt, _, proAcc, _, err := sess4.RecvFrame()
	if err != nil || mt != MsgVoucherAccepted {
		sess4.Close()
		t.Fatalf("pro voucher rejected: mt=%d err=%v", mt, err)
	}
	proTicket := decodeVoucherAcceptedTicket(proAcc)
	if proTicket == "" {
		sess4.Close()
		t.Fatalf("expected TierPro to receive a resumption ticket")
	}
	_ = sess4.SendFrame(MsgGuardDialExit, 0, []byte(middleRelay.Listener.Addr().String()))
	mt4, _, _, _, err := sess4.RecvFrame()
	sess4.Close()
	if err != nil || mt4 != MsgGuardExitReady {
		t.Fatalf("expected TierPro to dial middle relay cleanly, got mt=%d err=%v", mt4, err)
	}

	// Pro resumption ticket works on reconnect
	sess5 := dialGuard()
	_ = sess5.SendFrame(MsgVoucherResume, 0, []byte(proTicket))
	mt5, _, _, _, err := sess5.RecvFrame()
	sess5.Close()
	if err != nil || mt5 != MsgVoucherAccepted {
		t.Fatalf("expected TierPro resumption ticket accepted, got mt=%d err=%v", mt5, err)
	}
}

// TestWave132_H9_SubVerifyFailClosedAndClientIPRateLimiting proves H9:
//   - POST /v1/subscriptions/verify fails closed (503) when WallSharedSecret is unset or < 16 bytes
//     (unless AllowUnauthenticatedSubVerifyForTest is explicitly true).
//   - Dedicated strict failed-auth rate limiter (5 req/s, burst 15) returns 429 per clientIPFromRequest(r).
//   - Stripe checkout / stealth billing / PUC endpoints isolate per-client rate limits behind reverse proxies
//     using clientIPFromRequest(r) instead of conflating everyone under r.RemoteAddr (127.0.0.1).
func TestWave132_H9_SubVerifyFailClosedAndClientIPRateLimiting(t *testing.T) {
	t.Setenv("QVEIL_WALL_SHARED_SECRET", "")
	issuer, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, &PoWTrialVerifier{Epoch: "2027-01", DifficultyBits: 8}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := GenerateAccessKey()
	_ = srv.Subscriptions.Upsert(SubscriptionRecord{
		KeyHash:     HashAccessKey(key),
		StripeSubID: "sub_h9_001",
		PlanID:      "pro_monthly",
		Tier:        TierPro,
		Status:      SubStatusActive,
		ActiveUntil: time.Now().UTC().Add(30 * 24 * time.Hour),
		Epoch:       "2027-01",
		MonthlyCap:  300,
	})
	h := srv.Handler()

	// 1. Unset WallSharedSecret -> MUST fail closed with 503 Service Unavailable!
	body, _ := json.Marshal(map[string]string{"accessKey": key})
	rrUnset := httptest.NewRecorder()
	h.ServeHTTP(rrUnset, httptest.NewRequest(http.MethodPost, "/v1/subscriptions/verify", bytes.NewReader(body)))
	if rrUnset.Code != http.StatusServiceUnavailable {
		t.Fatalf("H9 FAILURE: expected 503 when WallSharedSecret is unset, got %d: %s", rrUnset.Code, rrUnset.Body.String())
	}

	// 2. Short (<16 bytes) WallSharedSecret -> MUST ALSO fail closed with 503!
	srv.WallSharedSecret = []byte("too-short-15chr")
	rrShort := httptest.NewRecorder()
	reqShort := httptest.NewRequest(http.MethodPost, "/v1/subscriptions/verify", bytes.NewReader(body))
	reqShort.Header.Set("X-QVeil-Wall-Secret", "too-short-15chr")
	h.ServeHTTP(rrShort, reqShort)
	if rrShort.Code != http.StatusServiceUnavailable {
		t.Fatalf("H9 FAILURE: expected 503 when len(WallSharedSecret)<16, got %d", rrShort.Code)
	}

	// 3. Valid >=16-byte WallSharedSecret -> strict failed-auth rate limiter (burst=15) triggers 429 per client IP!
	srv.WallSharedSecret = []byte("strong-wall-secret-at-least-32-bytes")
	got429 := false
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/subscriptions/verify", bytes.NewReader(body))
		req.RemoteAddr = "127.0.0.1:43210"
		req.Header.Set("CF-Connecting-IP", "198.51.100.77")
		req.Header.Set("X-QVeil-Wall-Secret", "wrong-secret")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401 or 429, got %d", i, rr.Code)
		}
	}
	if !got429 {
		t.Fatalf("H9 FAILURE: failed-auth burst > 15 was not rate-limited with 429!")
	}

	// A DIFFERENT client IP behind the exact same 127.0.0.1 proxy MUST NOT be blocked by the first IP's bucket!
	reqOther := httptest.NewRequest(http.MethodPost, "/v1/subscriptions/verify", bytes.NewReader(body))
	reqOther.RemoteAddr = "127.0.0.1:43211"
	reqOther.Header.Set("CF-Connecting-IP", "203.0.113.88")
	reqOther.Header.Set("X-QVeil-Wall-Secret", string(srv.WallSharedSecret))
	rrOther := httptest.NewRecorder()
	h.ServeHTTP(rrOther, reqOther)
	if rrOther.Code != http.StatusOK {
		t.Fatalf("H9 FAILURE: distinct client IP behind loopback proxy got %d instead of 200", rrOther.Code)
	}

	// 4. Verify handleStripeCheckout uses clientIPFromRequest(r) (exhaust IP A's tiny bucket, confirm IP B still passes)
	srv.bridgeRateLimiter = NewIPRateLimiter(0.001, 1)
	reqA1 := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-checkout", strings.NewReader(`{"planId":"pro_monthly"}`))
	reqA1.RemoteAddr = "127.0.0.1:50001"
	reqA1.Header.Set("CF-Connecting-IP", "198.51.100.10")
	rrA1 := httptest.NewRecorder()
	h.ServeHTTP(rrA1, reqA1) // consumes IP A's single token (returns 503 stripe not configured)

	reqA2 := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-checkout", strings.NewReader(`{"planId":"pro_monthly"}`))
	reqA2.RemoteAddr = "127.0.0.1:50002"
	reqA2.Header.Set("CF-Connecting-IP", "198.51.100.10")
	rrA2 := httptest.NewRecorder()
	h.ServeHTTP(rrA2, reqA2)
	if rrA2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected IP A second checkout to hit 429, got %d", rrA2.Code)
	}

	reqB := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-checkout", strings.NewReader(`{"planId":"pro_monthly"}`))
	reqB.RemoteAddr = "127.0.0.1:50003"
	reqB.Header.Set("CF-Connecting-IP", "203.0.113.20")
	rrB := httptest.NewRecorder()
	h.ServeHTTP(rrB, reqB)
	if rrB.Code == http.StatusTooManyRequests {
		t.Fatalf("H9 FAILURE: stripe-checkout conflated distinct CF-Connecting-IP clients under r.RemoteAddr!")
	}
}

// TestWave132_M3_DurableWebhookDedupAndBlockCanceledResurrection proves M3:
//   - Processed Stripe eventIDs persist durably in receiptStore (NullifierJournal WAL) across restarts.
//   - Stale/out-of-order invoice.paid retries (no period_end or period_end <= rec.UpdatedAt)
//     CANNOT resurrect a SubStatusCanceled subscription.
func TestWave132_M3_DurableWebhookDedupAndBlockCanceledResurrection(t *testing.T) {
	dir := t.TempDir()
	vWALPath := filepath.Join(dir, "vouchers.wal")
	rWALPath := filepath.Join(dir, "receipts.wal")
	subWALPath := filepath.Join(dir, "subs.jsonl")

	webhookSecret := []byte("whsec_wave133_m3_secret")
	receiptSecret := []byte("wave133-m3-receipt-secret-32bytes")

	newServer := func() *IssuerHTTPServer {
		iss, _ := NewVoucherIssuer("2027-01", 2048)
		auth, _ := GenerateScopedIdentity("directory_authority")
		srv, err := NewIssuerHTTPServer(iss, auth, nil, &StripeReceiptVerifier{SigningSecret: receiptSecret}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		vWAL, err := OpenNullifierJournal(vWALPath)
		if err != nil {
			t.Fatal(err)
		}
		rWAL, err := OpenNullifierJournal(rWALPath)
		if err != nil {
			t.Fatal(err)
		}
		subStore, err := OpenSubscriptionStore(subWALPath)
		if err != nil {
			t.Fatal(err)
		}
		srv.AttachSubscriptionStore(subStore)
		srv.AttachNullifierStores(vWAL, rWAL)
		srv.StripeWebhookSecret = webhookSecret
		srv.StripeReceiptSecret = receiptSecret
		return srv
	}

	postWebhook := func(h http.Handler, payload string) *httptest.ResponseRecorder {
		body := []byte(payload)
		req := httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-webhook", bytes.NewReader(body))
		req.Header.Set("Stripe-Signature", SignStripeWebhookForTest(body, webhookSecret, time.Now().UTC()))
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Provision subscription on server instance #1
	srv1 := newServer()
	h1 := srv1.Handler()
	compPayload := `{"id":"evt_m3_comp_1","type":"checkout.session.completed","data":{"object":{"id":"cs_test_m3_000001","mode":"subscription","status":"complete","payment_status":"paid","currency":"usd","amount_total":700,"subscription":"sub_m3_0001","metadata":{"application":"qveil","plan_id":"pro_monthly","tier":"pro"}}}}`
	if rr := postWebhook(h1, compPayload); rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), `"ignored":true`) {
		t.Fatalf("initial checkout.session.completed failed: %d %s", rr.Code, rr.Body.String())
	}
	claimed, ok := srv1.Subscriptions.ClaimBySessionID("cs_test_m3_000001")
	if !ok || claimed.AccessKey == "" {
		t.Fatalf("expected newly provisioned access key")
	}
	rawKey := claimed.AccessKey

	// 2. Simulate full server restart (fresh empty in-memory webhookEvents map) -> replaying evt_m3_comp_1 MUST return 409 Conflict!
	srv2 := newServer()
	h2 := srv2.Handler()
	if rrDup := postWebhook(h2, compPayload); rrDup.Code != http.StatusConflict {
		t.Fatalf("M3 FAILURE: replayed Stripe webhook eventID after restart was not rejected with 409 (got %d: %s)", rrDup.Code, rrDup.Body.String())
	}

	// 3. Cancel the subscription via customer.subscription.deleted
	delPayload := `{"id":"evt_m3_del_1","type":"customer.subscription.deleted","data":{"object":{"id":"sub_m3_0001","status":"canceled"}}}`
	if rr := postWebhook(h2, delPayload); rr.Code != http.StatusOK {
		t.Fatalf("customer.subscription.deleted failed: %d %s", rr.Code, rr.Body.String())
	}
	recCanceled, ok := srv2.Subscriptions.LookupBySubID("sub_m3_0001")
	if !ok || recCanceled.Status != SubStatusCanceled {
		t.Fatalf("expected canceled subscription, got %+v", recCanceled)
	}

	// 4. Delayed/out-of-order invoice.paid with stale period_end <= rec.UpdatedAt MUST NOT resurrect canceled account!
	staleEnd := recCanceled.UpdatedAt.Add(-10 * time.Minute).Unix()
	stalePaidPayload := fmt.Sprintf(`{"id":"evt_m3_stale_paid_1","type":"invoice.paid","data":{"object":{"id":"in_stale_1","subscription":"sub_m3_0001","status":"paid","lines":{"data":[{"period":{"end":%d}}]}}}}`, staleEnd)
	if rr := postWebhook(h2, stalePaidPayload); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored":true`) {
		t.Fatalf("stale invoice.paid expected ignored=true 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if _, err := srv2.Subscriptions.Verify(rawKey, time.Now().UTC()); err == nil {
		t.Fatalf("M3 FAILURE: stale invoice.paid resurrected a canceled subscription!")
	}

	// 5. Delayed invoice.paid with NO period_end at all MUST ALSO NOT resurrect canceled account!
	noEndPayload := `{"id":"evt_m3_noend_paid_2","type":"invoice.paid","data":{"object":{"id":"in_noend_2","subscription":"sub_m3_0001","status":"paid"}}}`
	if rr := postWebhook(h2, noEndPayload); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored":true`) {
		t.Fatalf("no-period-end invoice.paid expected ignored=true 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if _, err := srv2.Subscriptions.Verify(rawKey, time.Now().UTC()); err == nil {
		t.Fatalf("M3 FAILURE: invoice.paid without period_end resurrected a canceled subscription!")
	}

	// 6. Verify TTL pruning in recordWebhookEventOnce preserves recent events instead of wiping map at capacity!
	srvMem := &IssuerHTTPServer{
		webhookEvents:      make(map[string]struct{}, maxWebhookEventsMem),
		webhookEventSeenAt: make(map[string]time.Time, maxWebhookEventsMem),
	}
	oldTS := time.Now().UTC().Add(-80 * time.Hour) // older than 72h TTL
	freshTS := time.Now().UTC().Add(-5 * time.Minute)
	for i := 0; i < maxWebhookEventsMem-1; i++ {
		id := fmt.Sprintf("evt_old_%d", i)
		srvMem.webhookEvents[id] = struct{}{}
		srvMem.webhookEventSeenAt[id] = oldTS
	}
	srvMem.webhookEvents["evt_recent_keep"] = struct{}{}
	srvMem.webhookEventSeenAt["evt_recent_keep"] = freshTS
	if !srvMem.recordWebhookEventOnce("evt_trigger_prune") {
		t.Fatalf("expected new event to succeed during TTL prune")
	}
	if srvMem.recordWebhookEventOnce("evt_recent_keep") {
		t.Fatalf("M3 FAILURE: recent event was wiped during capacity prune!")
	}
}

// TestWave132_L5_RedactRawStripeUpstreamErrorBodies proves L5:
//   - Raw Stripe upstream JSON error bodies are NEVER reflected to HTTP clients on
//     POST /v1/billing/stripe-checkout or GET /v1/billing/stripe-session.
func TestWave132_L5_RedactRawStripeUpstreamErrorBodies(t *testing.T) {
	const sensitiveMarker = "SENSITIVE_UPSTREAM_STRIPE_ACCT_12345_INTERNAL_SECRET"
	stripeErrMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"type":"invalid_request_error","message":"` + sensitiveMarker + `"}}`))
	}))
	defer stripeErrMock.Close()

	receiptSecret := []byte("wave133-l5-receipt-secret-32bytes")
	iss, _ := NewVoucherIssuer("2027-01", 2048)
	auth, _ := GenerateScopedIdentity("directory_authority")
	srv, err := NewIssuerHTTPServer(iss, auth, nil, &StripeReceiptVerifier{SigningSecret: receiptSecret}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.StripeAPIKey = "sk_test_l5"
	srv.StripeAPIBase = stripeErrMock.URL
	srv.StripeReceiptSecret = receiptSecret
	h := srv.Handler()

	// 1. POST /v1/billing/stripe-checkout upstream error -> 502 with redacted generic message
	rrCheckout := httptest.NewRecorder()
	h.ServeHTTP(rrCheckout, httptest.NewRequest(http.MethodPost, "/v1/billing/stripe-checkout", strings.NewReader(`{"planId":"pro_monthly"}`)))
	if rrCheckout.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d", rrCheckout.Code)
	}
	bodyCheckout := rrCheckout.Body.String()
	if strings.Contains(bodyCheckout, sensitiveMarker) || strings.Contains(bodyCheckout, "invalid_request_error") {
		t.Fatalf("L5 FAILURE: stripe-checkout leaked raw Stripe error body to client: %q", bodyCheckout)
	}
	if !strings.Contains(bodyCheckout, "payment provider temporarily unavailable") {
		t.Fatalf("expected generic error message, got %q", bodyCheckout)
	}

	// 2. GET /v1/billing/stripe-session upstream error -> 502 with redacted generic message
	rrSession := httptest.NewRecorder()
	h.ServeHTTP(rrSession, httptest.NewRequest(http.MethodGet, "/v1/billing/stripe-session?session_id=cs_test_l5_00001", nil))
	if rrSession.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on stripe-session, got %d", rrSession.Code)
	}
	bodySession := rrSession.Body.String()
	if strings.Contains(bodySession, sensitiveMarker) {
		t.Fatalf("L5 FAILURE: stripe-session leaked raw Stripe error body to client: %q", bodySession)
	}
	if !strings.Contains(bodySession, "payment provider temporarily unavailable") {
		t.Fatalf("expected generic error message on stripe-session, got %q", bodySession)
	}
}
