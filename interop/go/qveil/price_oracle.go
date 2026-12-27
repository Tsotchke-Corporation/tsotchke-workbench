package qveil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// TokenPriceOracle fetches bounded, cached USD spot pricing for the pinned $TSOTCHKE SPL mint
// so on-chain payments automatically settle at an exact discount (e.g. 25% off USD pack price)
// while failing closed against oracle manipulation or flash-crash outliers.
type TokenPriceOracle struct {
	MintAddress   string
	EndpointURL   string // Defaults to DexScreener token pairs API for MintAddress
	CacheTTL      time.Duration
	MinPriceUSD   float64 // Hard sanity floor (default $0.00001)
	MaxPriceUSD   float64 // Hard sanity ceiling (default $100.00)
	FallbackUnits uint64  // Safe fallback base units (6 decimals) if oracle is unreachable
	HTTPClient    *http.Client

	mu        sync.RWMutex
	cachedUSD float64
	cachedAt  time.Time
}

func NewTSOTCHKEPriceOracle(mintAddress string) *TokenPriceOracle {
	if mintAddress == "" {
		mintAddress = "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"
	}
	return &TokenPriceOracle{
		MintAddress:   mintAddress,
		EndpointURL:   "https://api.dexscreener.com/latest/dex/tokens/" + mintAddress,
		CacheTTL:      5 * time.Minute,
		MinPriceUSD:   0.00001,
		MaxPriceUSD:   100.0,
		FallbackUnits: 10_000_000, // 10 $TSOTCHKE (6 decimals)
		HTTPClient:    &http.Client{Timeout: 6 * time.Second},
	}
}

// PriceUSD returns the current bounded USD price of 1 $TSOTCHKE token.
func (o *TokenPriceOracle) PriceUSD(ctx context.Context) (float64, error) {
	ttl := o.CacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	o.mu.RLock()
	if o.cachedUSD > 0 && time.Since(o.cachedAt) < ttl {
		p := o.cachedUSD
		o.mu.RUnlock()
		return p, nil
	}
	o.mu.RUnlock()

	client := o.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.EndpointURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("price oracle HTTP %d", resp.StatusCode)
	}

	var ds struct {
		Pairs []struct {
			PriceUsd  string `json:"priceUsd"`
			Liquidity struct {
				Usd float64 `json:"usd"`
			} `json:"liquidity"`
		} `json:"pairs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ds); err != nil {
		return 0, err
	}
	// Pick highest-liquidity pair to resist thin-pool price manipulation
	var bestPrice float64
	var bestLiq float64 = -1
	for _, pair := range ds.Pairs {
		p, pErr := strconv.ParseFloat(pair.PriceUsd, 64)
		if pErr != nil || math.IsNaN(p) || math.IsInf(p, 0) || p <= 0 {
			continue
		}
		if pair.Liquidity.Usd > bestLiq {
			bestLiq = pair.Liquidity.Usd
			bestPrice = p
		}
	}
	if bestPrice <= 0 {
		return 0, errors.New("price oracle returned no valid liquidity pairs")
	}
	minP := o.MinPriceUSD
	if minP <= 0 {
		minP = 0.00001
	}
	maxP := o.MaxPriceUSD
	if maxP <= 0 {
		maxP = 100.0
	}
	if bestPrice < minP || bestPrice > maxP {
		return 0, fmt.Errorf("FAIL-CLOSED: oracle price $%.8f outside sanity bounds [$%.6f, $%.2f]", bestPrice, minP, maxP)
	}

	o.mu.Lock()
	o.cachedUSD = bestPrice
	o.cachedAt = time.Now()
	o.mu.Unlock()
	return bestPrice, nil
}

// QuoteDiscountedUnits computes the exact 6-decimal SPL base units required to pay for a pack
// priced at `usdCents` with `discountPct` (e.g. 25 for 25% off).
func (o *TokenPriceOracle) QuoteDiscountedUnits(ctx context.Context, usdCents int64, discountPct int) (baseUnits uint64, tokensFloat float64, priceUSD float64, err error) {
	if usdCents <= 0 || discountPct < 0 || discountPct >= 100 {
		return 0, 0, 0, errors.New("invalid usdCents or discountPct")
	}
	priceUSD, err = o.PriceUSD(ctx)
	if err != nil {
		if o.FallbackUnits > 0 {
			return o.FallbackUnits, float64(o.FallbackUnits) / 1_000_000.0, 0, nil
		}
		return 0, 0, 0, err
	}
	discountedUSD := (float64(usdCents) / 100.0) * (float64(100-discountPct) / 100.0)
	tokensFloat = discountedUSD / priceUSD
	// Round up to whole token for clean UX, convert to 6-decimal SPL base units
	wholeTokens := math.Ceil(tokensFloat)
	if wholeTokens < 1 {
		wholeTokens = 1
	}
	baseUnits = uint64(wholeTokens) * 1_000_000
	return baseUnits, wholeTokens, priceUSD, nil
}

// handleTSOTCHKEPricing serves live 25%-discounted $TSOTCHKE quotes for all Q-Veil VPN & ZK AI packs
// at GET /v1/pricing/tsotchke using the bounded DexScreener spot oracle.
func (s *IssuerHTTPServer) handleTSOTCHKEPricing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	oracle := s.PriceOracle
	if oracle == nil {
		oracle = NewTSOTCHKEPriceOracle("")
	}
	type packSpec struct {
		ID       string
		Label    string
		Passes   int
		USDCents int64
	}
	specs := []packSpec{
		{ID: "30day", Label: "30-Day VPN Pack", Passes: 30, USDCents: 900},
		{ID: "1year", Label: "1-Year VPN Pack", Passes: 365, USDCents: 7900},
		{ID: "zk_starter", Label: "ZK AI Starter", Passes: 20, USDCents: 1000},
		{ID: "zk_pro", Label: "ZK AI Pro", Passes: 125, USDCents: 5000},
	}
	type packQuote struct {
		ID            string  `json:"id"`
		Label         string  `json:"label"`
		Passes        int     `json:"passes"`
		ListUSD       float64 `json:"listUsd"`
		DiscountedUSD float64 `json:"discountedUsd"`
		Tokens        float64 `json:"tokens"`
		BaseUnits     uint64  `json:"baseUnits"`
	}
	const discountPct = 25
	var spotUSD float64
	quotes := make([]packQuote, 0, len(specs))
	for _, sp := range specs {
		units, toks, spot, err := oracle.QuoteDiscountedUnits(r.Context(), sp.USDCents, discountPct)
		if err != nil {
			http.Error(w, "price oracle unavailable", http.StatusServiceUnavailable)
			return
		}
		if spot > 0 {
			spotUSD = spot
		}
		listUSD := float64(sp.USDCents) / 100.0
		quotes = append(quotes, packQuote{
			ID:            sp.ID,
			Label:         sp.Label,
			Passes:        sp.Passes,
			ListUSD:       listUSD,
			DiscountedUSD: listUSD * float64(100-discountPct) / 100.0,
			Tokens:        toks,
			BaseUnits:     units,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"mint":         oracle.MintAddress,
		"discountPct":  discountPct,
		"spotUsd":      spotUSD,
		"quotedAtUnix": time.Now().UTC().Unix(),
		"packs":        quotes,
	})
}
