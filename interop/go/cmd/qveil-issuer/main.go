package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Tsotchke-Corporation/tsotchke-workbench/interop/go/qveil"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type devReceiptVerifier struct {
	prefix string
}

func (d *devReceiptVerifier) VerifyPayment(_ context.Context, receipt string) (int, string, error) {
	if d.prefix == "" || len(receipt) <= len(d.prefix) || receipt[:len(d.prefix)] != d.prefix {
		return 0, "", errors.New("unauthorized payment receipt")
	}
	return 8, "dev:" + receipt, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	defaultListen := "127.0.0.1:8443"
	if p := os.Getenv("PORT"); p != "" {
		defaultListen = "0.0.0.0:" + p
	}
	stateDir := os.Getenv("QVEIL_STATE_DIR")
	defaultAuthKey, defaultIssuerKey, defaultNullDir := "", "", ""
	if stateDir != "" {
		defaultAuthKey = stateDir + "/authority.key"
		defaultIssuerKey = stateDir + "/issuer_rsa.pem"
		defaultNullDir = stateDir + "/wal"
	}

	listen := flag.String("listen", defaultListen, "HTTP listen address for qveil-issuer")
	epoch := flag.String("epoch", envOr("QVEIL_EPOCH", time.Now().UTC().Format("2006-01")), "Billing epoch for RFC 9474 blind vouchers")
	relaysFile := flag.String("relays", envOr("QVEIL_RELAYS_FILE", ""), "Optional JSON file listing RelayDescriptor entries")
	solanaRPC := flag.String("solana-rpc", envOr("QVEIL_SOLANA_RPC", "https://api.mainnet-beta.solana.com"), "Solana JSON-RPC URL for live $TSOTCHKE Squads treasury verification")
	treasury := flag.String("treasury", envOr("QVEIL_TREASURY", "3vuKcjqows8T19z7amN2XMkSdVcicqBuf5vVa8ZjaVfc"), "Squads treasury address for Solana payment verification")
	tokenMint := flag.String("token-mint", envOr("QVEIL_TOKEN_MINT", "4mbdysBik3jmzD7mt6FGPDsMxnYcxExSQRFjPucdpump"), "Pinned SPL token mint address ($TSOTCHKE Mainnet)")
	minTokenUnits := flag.Uint64("min-token-units", 10_000_000, "Minimum SPL base units credited to treasury (10,000,000 = 10 $TSOTCHKE at 6 decimals)")
	stripeSecret := flag.String("stripe-secret", envOr("QVEIL_STRIPE_SECRET", ""), "HMAC-SHA256 signing secret for commercial Stripe checkout receipts")
	stripeAPIKey := flag.String("stripe-api-key", envOr("STRIPE_SECRET_KEY", os.Getenv("QVEIL_STRIPE_API_KEY")), "Stripe Secret API Key (sk_live_... or sk_test_...) for 1-click Checkout Sessions")
	stripeWebhookSecret := flag.String("stripe-webhook-secret", envOr("QVEIL_STRIPE_WEBHOOK_SECRET", ""), "Official Stripe webhook signing secret (whsec_...) for POST /v1/billing/stripe-webhook")
	publicURL := flag.String("public-url", envOr("QVEIL_PUBLIC_URL", ""), "Canonical public origin for Stripe Checkout redirects (e.g. https://issuer.tsotchke.net)")
	devPrefix := flag.String("dev-receipt-prefix", envOr("QVEIL_DEV_PREFIX", ""), "Optional dev/staging receipt prefix (disabled if empty)")
	authorityKeyFile := flag.String("authority-key", defaultAuthKey, "Optional path to persist Ed25519+SLH-DSA+ML-DSA-87 authority key (0600)")
	issuerKeyFile := flag.String("issuer-key", defaultIssuerKey, "Optional path to persist RFC 9474 RSA blind-signing PEM key (0600)")
	trialIssuerKeyFile := flag.String("trial-issuer-key", envOr("QVEIL_TRIAL_ISSUER_KEY", ""), "Optional path to persist isolated PoW-trial RFC 9474 RSA PEM key (0600)")
	nullifierDir := flag.String("nullifier-dir", defaultNullDir, "Optional directory for crash-safe SHA3-256 spent-voucher & receipt WALs (zero user identity)")
	pgDSN := flag.String("pg-dsn", envOr("QVEIL_DATABASE_URL", os.Getenv("DATABASE_URL")), "Optional PostgreSQL DSN for multi-replica atomic SHA3-256 nullifier tables (zero user PII)")
	probeInterval := flag.Duration("probe-interval", 60*time.Second, "Relay health probe interval (0 disables background probing)")
	flag.Parse()

	var issuer *qveil.VoucherIssuer
	var err error
	if *issuerKeyFile != "" {
		issuer, err = qveil.LoadOrCreateIssuerRSAKey(*issuerKeyFile, *epoch, 2048)
	} else {
		issuer, err = qveil.NewVoucherIssuer(*epoch, 2048)
	}
	if err != nil {
		log.Fatalf("voucher issuer init: %v", err)
	}
	var authority *qveil.ScopedIdentity
	if *authorityKeyFile != "" {
		authority, err = qveil.LoadOrCreateAuthorityKey(*authorityKeyFile, "directory_authority")
	} else {
		authority, err = qveil.GenerateScopedIdentity("directory_authority")
	}
	if err != nil {
		log.Fatalf("directory authority init: %v", err)
	}

	var relays []qveil.RelayDescriptor
	if *relaysFile != "" {
		raw, err := os.ReadFile(*relaysFile)
		if err != nil {
			log.Fatalf("read relays file: %v", err)
		}
		if err := json.Unmarshal(raw, &relays); err != nil {
			log.Fatalf("parse relays JSON: %v", err)
		}
		if os.Getenv("QVEIL_DISABLE_DUAL_QUIC") != "1" {
			for i := range relays {
				if relays[i].QuicAddr == "" && relays[i].Addr != "" {
					relays[i].QuicAddr = relays[i].Addr
				}
			}
		}
	}

	priceOracle := qveil.NewTSOTCHKEPriceOracle(*tokenMint)
	var stealthStore *qveil.StealthInvoiceStore
	var verifiers []qveil.PaymentVerifier
	if *stripeSecret != "" {
		verifiers = append(verifiers, &qveil.StripeReceiptVerifier{SigningSecret: []byte(*stripeSecret)})
	}
	if *solanaRPC != "" {
		stealthSeed := []byte(os.Getenv("QVEIL_STEALTH_SEED"))
		if len(stealthSeed) == 0 {
			// Deterministic fallback derived from persisted authority Ed25519 private key so stealth addresses survive restarts
			stealthSeed = append([]byte("qveil-stealth-master-v1:"), authority.EdPriv...)
		}
		stealthStore = qveil.NewStealthInvoiceStore(stealthSeed, *solanaRPC, *tokenMint, priceOracle)
		if jErr := stealthStore.AttachInvoiceJournal(filepath.Join(stateDir, "stealth-invoices.jsonl")); jErr != nil {
			log.Printf("warn: stealth invoice journal init failed: %v", jErr)
		}
		verifiers = append(verifiers,
			stealthStore,
			&qveil.SolanaTreasuryVerifier{
				RPCURL:           *solanaRPC,
				TreasuryAddress:  *treasury,
				TokenMintAddress: *tokenMint,
				MinLamports:      10_000_000, // 0.01 SOL fallback
				MinTokenUnits:    *minTokenUnits,
				VouchersPerTx:    10,
				PriceOracle:      priceOracle,
			},
			&qveil.SolanaComputeStakeVerifier{
				RPCURL:              *solanaRPC,
				ProgramID:           envOr("QVEIL_STAKE_PROGRAM_ID", "3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP"),
				Epoch:               *epoch,
				UnitsPerVoucher:     100_000_000, // 100 $TSOTCHKE staked >=7d = 1 blind voucher/epoch
				MaxVouchersPerClaim: 32,
			},
		)
	}
	if *devPrefix != "" {
		verifiers = append(verifiers, &devReceiptVerifier{prefix: *devPrefix})
	}
	// Always enable zero-PII 20-bit SHA-256 Hashcash PoW trial (3 free blind vouchers, ~1-2s in browser).
	// Bind to server-issued HMAC challenge secret when stripeSecret is configured (anti-GPU-farming).
	powVerifier := &qveil.PoWTrialVerifier{
		Epoch:           *epoch,
		DifficultyBits:  20,
		TrialQuota:      3,
		ChallengeSecret: []byte(*stripeSecret),
	}
	verifiers = append(verifiers, powVerifier)
	if len(verifiers) == 0 {
		log.Fatal("must specify at least one payment rail: -stripe-secret, -solana-rpc, or -dev-receipt-prefix")
	}
	verifier := &qveil.CompositePaymentVerifier{Verifiers: verifiers}

	srv, err := qveil.NewIssuerHTTPServer(issuer, authority, relays, verifier, 24*time.Hour)
	if err != nil {
		log.Fatalf("issuer server init: %v", err)
	}
	srv.EnforceFreeTierPoW = true
	srv.PoWVerifier = powVerifier
	srv.PriceOracle = priceOracle
	srv.StealthInvoices = stealthStore
	if *trialIssuerKeyFile != "" {
		if ti, tErr := qveil.LoadOrCreateIssuerRSAKey(*trialIssuerKeyFile, *epoch, 2048); tErr == nil {
			srv.TrialIssuer = ti
			log.Printf("qveil-issuer isolated PoW-trial RSA key active (%s)", *trialIssuerKeyFile)
		} else {
			log.Printf("warn: trial-issuer-key init failed: %v", tErr)
		}
	}
	shieldedPool := qveil.NewPQShieldedPool(qveil.ShieldedMinMaturityBlocks)
	if stateDir != "" {
		if jErr := shieldedPool.AttachJournal(filepath.Join(stateDir, "puc-shielded-pool.jsonl")); jErr != nil {
			log.Printf("warn: puc shielded pool journal init failed: %v", jErr)
		}
	}
	srv.ShieldedPool = shieldedPool
	if ck, cErr := qveil.LoadOrCreateDenominatedKeyDirectory(stateDir, *epoch, 2048); cErr == nil {
		srv.CreditKeys = ck
		srv.CreditLedger = qveil.NewBlindCreditLedger(ck)
		if stateDir != "" {
			if wErr := srv.CreditLedger.AttachWAL(filepath.Join(stateDir, "blind-credits.wal")); wErr != nil {
				log.Printf("warn: blind-credits WAL init failed: %v", wErr)
			}
		}
		log.Printf("qveil-issuer enabled /v1/credits/* Persistent Denominated Blind-Credit Ledger ($10/$1/$0.10/$0.01)")

		coord := qveil.NewComputeCoordinator(100.0)
		csrv := qveil.NewComputeHTTPServer(coord, srv.CreditLedger)
		csrv.CreditKeys = srv.CreditKeys
		csrv.RequireTaskFunding = true // Strict conservation of money: paid tasks require prepaid blind-credit escrow
		if stateDir != "" {
			if mErr := csrv.Market.AttachWAL(filepath.Join(stateDir, "compute-marketplace.wal")); mErr != nil {
				log.Printf("warn: compute marketplace WAL init failed: %v", mErr)
			}
		}
		srv.ComputeServer = csrv
		log.Printf("qveil-issuer enabled /worker & /v1/compute/* Heterogeneous Compute Marketplace (escrow-funded paid tasks + free WebGPU self-test)")
	}
	if zkUpstream := os.Getenv("QVEIL_ZK_UPSTREAM_URL"); zkUpstream != "" {
		if zkp, zErr := qveil.NewZKInferenceProxy(zkUpstream, srv.VoucherVerifier); zErr == nil {
			zkp.CreditLedger = srv.CreditLedger
			zkp.UpstreamBearerToken = os.Getenv("QVEIL_ZK_UPSTREAM_API_KEY")
			srv.ZKProxy = zkp
			log.Printf("qveil-issuer enabled /v1/zk/* Zero-Knowledge Inference Proxy -> %s (creditsMetered=%v)", zkUpstream, zkp.CreditLedger != nil)
		} else {
			log.Printf("warn: QVEIL_ZK_UPSTREAM_URL init failed: %v", zErr)
		}
	}
	if mev, mErr := qveil.LoadRollingEpochVerifiers(stateDir, *epoch, issuer.PublicKey(), 12); mErr == nil {
		srv.MultiEpoch = mev
	}
	tierRing, err := qveil.OpenTierVoucherRing(stateDir, *epoch, issuer)
	if err != nil {
		log.Fatalf("tier voucher ring init: %v", err)
	}
	if err := srv.AttachTierRing(tierRing); err != nil {
		log.Fatalf("attach tier voucher ring: %v", err)
	}
	log.Printf("qveil-issuer persisted distinct per-tier RSA keys active (epoch=%s enforceFreeTierPoW=%v)", *epoch, srv.EnforceFreeTierPoW)
	if *solanaRPC != "" {
		srv.RelayBondVerifier = &qveil.SolanaRelayBondVerifier{
			RPCURL:       *solanaRPC,
			ProgramID:    envOr("QVEIL_STAKE_PROGRAM_ID", "3xhwppMmYz3D7XpYqUquY7WuRdmgsa38ugxKoJXPasQP"),
			Epoch:        *epoch,
			MinBondUnits: 10_000_000_000, // 10,000 $TSOTCHKE bonded >=7d with role=1
		}
	}
	if *stripeSecret != "" {
		srv.StripeReceiptSecret = []byte(*stripeSecret)
	}
	if *stripeAPIKey != "" {
		srv.StripeAPIKey = *stripeAPIKey
	}
	if *stripeWebhookSecret != "" {
		srv.StripeWebhookSecret = []byte(*stripeWebhookSecret)
	}
	if *publicURL != "" {
		srv.PublicURL = *publicURL
	}
	if tok := os.Getenv("QVEIL_ANALYTICS_TOKEN"); tok != "" {
		srv.AnalyticsToken = []byte(tok)
	}
	if adminPath := os.Getenv("QVEIL_ADMIN_PATH"); adminPath != "" {
		srv.AdminPath = adminPath
	}
	if cometRPCs := strings.TrimSpace(os.Getenv("QVEIL_COMETPQC_RPCS")); cometRPCs != "" {
		endpoints := strings.Split(cometRPCs, ",")
		var vLocal, rLocal qveil.NullifierStore
		if *nullifierDir != "" {
			if w, wErr := qveil.OpenNullifierJournal(*nullifierDir + "/voucher_nullifiers.wal"); wErr == nil {
				vLocal = w
			}
			if w, wErr := qveil.OpenNullifierJournal(*nullifierDir + "/receipt_nullifiers.wal"); wErr == nil {
				rLocal = w
			}
		}
		vBFT, err := qveil.NewCometPQCNullifierStore("qveil-vouchers", endpoints, vLocal)
		if err != nil {
			log.Fatalf("init cometpqc voucher nullifier store: %v", err)
		}
		vBFT.BearerToken = os.Getenv("QVEIL_COMETPQC_TOKEN")
		rBFT, err := qveil.NewCometPQCNullifierStore("qveil-receipts", endpoints, rLocal)
		if err != nil {
			log.Fatalf("init cometpqc receipt nullifier store: %v", err)
		}
		rBFT.BearerToken = os.Getenv("QVEIL_COMETPQC_TOKEN")
		srv.AttachNullifierStores(vBFT, rBFT)
		log.Printf("qveil-issuer attached CometPQC BFT multi-region nullifier consensus (%d validators, quorum=%d)", len(vBFT.Endpoints), vBFT.Quorum)
	} else if *pgDSN != "" {
		db, err := sql.Open("pgx", *pgDSN)
		if err != nil {
			log.Fatalf("open postgres nullifier pool: %v", err)
		}
		db.SetMaxOpenConns(16)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(30 * time.Minute)
		vPG, err := qveil.NewSQLNullifierStore(db, "qveil_voucher_nullifiers", qveil.SQLDialectPostgres)
		if err != nil {
			log.Fatalf("init postgres voucher nullifier store: %v", err)
		}
		rPG, err := qveil.NewSQLNullifierStore(db, "qveil_receipt_nullifiers", qveil.SQLDialectPostgres)
		if err != nil {
			log.Fatalf("init postgres receipt nullifier store: %v", err)
		}
		if err := vPG.EnsureSchema(context.Background()); err != nil {
			log.Fatalf("ensure postgres voucher nullifier schema: %v", err)
		}
		if err := rPG.EnsureSchema(context.Background()); err != nil {
			log.Fatalf("ensure postgres receipt nullifier schema: %v", err)
		}
		srv.AttachNullifierStores(vPG, rPG)
		if err := srv.Analytics.AttachSQLStore(context.Background(), db); err != nil {
			log.Printf("warn: postgres analytics store init failed (continuing RAM-only): %v", err)
		} else {
			log.Printf("qveil-issuer attached PostgreSQL aggregate-only analytics persistence")
		}
		log.Printf("qveil-issuer attached multi-replica PostgreSQL SHA3-256 nullifier stores")
	} else if *nullifierDir != "" {
		vWAL, err := qveil.OpenNullifierJournal(*nullifierDir + "/voucher_nullifiers.wal")
		if err != nil {
			log.Fatalf("open voucher nullifier WAL: %v", err)
		}
		rWAL, err := qveil.OpenNullifierJournal(*nullifierDir + "/receipt_nullifiers.wal")
		if err != nil {
			log.Fatalf("open receipt nullifier WAL: %v", err)
		}
		srv.AttachNullifierJournals(vWAL, rWAL)
		if stateDir != "" {
			_ = srv.Analytics.AttachFileStore(context.Background(), stateDir+"/analytics_aggregates.json")
		}
	}
	if len(relays) > 0 && *probeInterval > 0 {
		prober := qveil.NewDirectoryHealthProber(srv, relays, *probeInterval, 3*time.Second)
		srv.AttachHealthProber(prober)
		prober.Start(context.Background())
	}

	// Wave 92: Automatic monthly UTC epoch rollover (e.g. 2026-12 -> 2027-01 at 00:00 UTC)
	// retaining the previous month's RSA public key in the grace window so paid month-end vouchers stay valid!
	if os.Getenv("QVEIL_EPOCH") == "" {
		go func() {
			tk := time.NewTicker(60 * time.Second)
			defer tk.Stop()
			for range tk.C {
				targetEpoch := time.Now().UTC().Format("2006-01")
				if srv.CurrentEpoch() == targetEpoch {
					continue
				}
				var nextIssuer *qveil.VoucherIssuer
				var rErr error
				if *issuerKeyFile != "" {
					nextIssuer, rErr = qveil.LoadOrCreateIssuerRSAKey(*issuerKeyFile, targetEpoch, 2048)
				} else {
					nextIssuer, rErr = qveil.NewVoucherIssuer(targetEpoch, 2048)
				}
				if rErr != nil {
					log.Printf("warn: auto epoch rollover to %s failed: %v", targetEpoch, rErr)
					continue
				}
				if rErr := srv.RotateEpoch(nextIssuer, true); rErr != nil {
					log.Printf("warn: RotateEpoch(%s) failed: %v", targetEpoch, rErr)
				} else {
					log.Printf("qveil-issuer automatically rotated billing epoch -> %s (previous epoch retained in grace window)", targetEpoch)
				}
			}
		}()
	}

	fmt.Printf("qveil-issuer listening on http://%s | epoch=%s | authorityId=%s | relays=%d\n",
		*listen, *epoch, authority.IDHex, len(relays))
	log.Fatal(http.ListenAndServe(*listen, srv.Handler()))
}
