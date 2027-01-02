package qveil

import (
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// handleSecurityPosture serves a public, zero-PII cryptographic & operational security posture
// attestation at GET /v1/security/posture with a live SHA3-256 digest for external auditors.
func (s *IssuerHTTPServer) handleSecurityPosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.RLock()
	relays := append([]RelayDescriptor(nil), s.relays...)
	epoch := s.Issuer.Epoch
	authorityID := s.Authority.Public().IDHex
	nullifierPersistent := s.receiptStore != nil
	s.mu.RUnlock()

	asnSet := make(map[uint32]struct{})
	countrySet := make(map[string]struct{})
	for _, rel := range relays {
		if rel.ASN != 0 {
			asnSet[rel.ASN] = struct{}{}
		}
		if rel.Jurisdiction != "" {
			countrySet[rel.Jurisdiction] = struct{}{}
		}
	}

	posture := map[string]any{
		"service":        "vpn.tsotchke.net",
		"version":        QVeilCurrentVersion,
		"epoch":          epoch,
		"authorityId":    authorityID,
		"checkedAt":      time.Now().UTC().Format(time.RFC3339),
		"cryptoProfiles": SupportedCryptoProfiles(),
		"cryptoSuites": []string{
			ProtocolID,
			ProtocolIDPureNonLattice,
			ProtocolIDCNSA20Strict,
			"RFC-9474-RSABSSA-SHA384-PSS-Randomized",
		},
		"wasmProvenance": map[string]any{
			"artifact": "moonlab_pqc.wasm",
			"sha256":   "65f31e2f6ae020c3c0e9e4df93214f38bf12afe556e9e6a148a43eb502f1c2f8",
		},
		"defenses": map[string]any{
			"noAccountsNoEmail":      true,
			"ipv6FailClosed":         true,
			"powChallengeHmacBound":  s.PoWVerifier != nil && len(s.PoWVerifier.ChallengeSecret) > 0,
			"nullifierPersistence":   nullifierPersistent,
			"zkInferenceProxyActive": s.ZKProxy != nil,
			"priceOracleActive":      s.PriceOracle != nil,
			"stealthAdminFailClosed": len(s.AnalyticsToken) >= 16 && s.AdminPath != "",
		},
		"network": map[string]any{
			"activeRelays":    len(relays),
			"uniqueASNs":      len(asnSet),
			"uniqueCountries": len(countrySet),
		},
	}
	raw, _ := json.Marshal(posture)
	sum := sha3.Sum256(raw)
	posture["attestationDigestSha3"] = hex.EncodeToString(sum[:])

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=30")
	_ = json.NewEncoder(w).Encode(posture)
}
