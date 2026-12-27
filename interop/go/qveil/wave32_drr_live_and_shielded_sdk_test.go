package qveil

import (
	"context"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave32ShieldedPoolClientEndToEnd(t *testing.T) {
	var slot atomic.Uint64
	slot.Store(5000)

	pool := NewPQShieldedPool(12)
	pool.SlotFunc = func() uint64 { return slot.Load() }

	issuer, err := NewVoucherIssuer("2026-12", 2048)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := GenerateScopedIdentity("directory_authority")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewIssuerHTTPServer(issuer, auth, nil, wave30StubVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv.ShieldedPool = pool
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := NewShieldedPoolClient(ts.URL, ts.Client())
	ctx := context.Background()

	dep, err := client.DepositPaidReceipt(ctx, "paid:receipt-1", 10)
	if err != nil {
		t.Fatalf("DepositPaidReceipt: %v", err)
	}
	if dep.LeafIndex != 0 || dep.Amount != 10 || dep.MatureAtSlot != 5012 {
		t.Fatalf("unexpected deposit receipt: %+v", dep)
	}

	// Advance past maturity and mint 3 unlinkable vouchers via SDK
	slot.Store(5015)
	vouchers, nfHex, err := client.SpendAndMintVouchers(ctx, dep, "2026-12", issuer.PublicKey(), 3, false)
	if err != nil {
		t.Fatalf("SpendAndMintVouchers: %v", err)
	}
	if len(vouchers) != 3 || len(nfHex) != 64 {
		t.Fatalf("unexpected minted result: count=%d nf=%s", len(vouchers), nfHex)
	}
	for i, v := range vouchers {
		if err := srv.VoucherVerifier.Redeem(v); err != nil {
			t.Fatalf("voucher %d failed Redeem: %v", i, err)
		}
	}
}
