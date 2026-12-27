package qveil

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSolanaTreasuryVerifierDynamicOracleTiers(t *testing.T) {
	// Mock DexScreener at $0.05/token -> 30-day ($6.75) = 135 tokens (135_000_000), 1-year ($59.25) = 1185 tokens (1_185_000_000)
	mockDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pairs":[{"priceUsd":"0.05","liquidity":{"usd":500000}}]}`))
	}))
	defer mockDS.Close()

	oracle := NewTSOTCHKEPriceOracle("4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump")
	oracle.EndpointURL = mockDS.URL

	cases := []struct {
		name      string
		postUnits uint64
		wantQuota int
	}{
		{"starter_10_tokens", 10_000_000, 10},
		{"monthly_with_slippage_grace", 129_000_000, 30}, // >= 95% of 135_000_000 (128_250_000)
		{"yearly_with_slippage_grace", 1_130_000_000, 365}, // >= 95% of 1_185_000_000 (1_125_750_000)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockRPC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"meta":{"err":null,"preBalances":[0],"postBalances":[0],"preTokenBalances":[{"mint":"4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump","owner":"3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc","uiTokenAmount":{"amount":"0"}}],"postTokenBalances":[{"mint":"4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump","owner":"3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc","uiTokenAmount":{"amount":"%d"}}]},"transaction":{"message":{"accountKeys":["11111111111111111111111111111111"]}}}}`, tc.postUnits)
			}))
			defer mockRPC.Close()

			v := &SolanaTreasuryVerifier{
				RPCURL:                       mockRPC.URL,
				TreasuryAddress:              "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc",
				TokenMintAddress:             "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump",
				MinTokenUnits:                10_000_000,
				VouchersPerTx:                10,
				PriceOracle:                  oracle,
				AllowLegacyUnauthenticatedTx: true,
			}
			quota, _, err := v.VerifyPayment(context.Background(), "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d1234567890")
			if err != nil {
				t.Fatalf("VerifyPayment(%s) error: %v", tc.name, err)
			}
			if quota != tc.wantQuota {
				t.Fatalf("VerifyPayment(%s) quota=%d want=%d", tc.name, quota, tc.wantQuota)
			}
		})
	}
}
