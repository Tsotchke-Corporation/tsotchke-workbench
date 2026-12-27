package qveil

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// analyticsPersistBlob holds strictly aggregate operational totals (zero IPs, zero cookies, zero PII).
type analyticsPersistBlob struct {
	StartedAt        time.Time                 `json:"startedAt"`
	PageHome         uint64                    `json:"pageHome"`
	PageStatus       uint64                    `json:"pageStatus"`
	PageTerms        uint64                    `json:"pageTerms"`
	PagePrivacy      uint64                    `json:"pagePrivacy"`
	PageRefunds      uint64                    `json:"pageRefunds"`
	DirectoryFetches uint64                    `json:"directoryFetches"`
	PoWTrialsMinted  uint64                    `json:"powTrialsMinted"`
	StripeStarted    uint64                    `json:"stripeStarted"`
	StripeCompleted  uint64                    `json:"stripeCompleted"`
	SolanaMinted     uint64                    `json:"solanaMinted"`
	VouchersMinted   uint64                    `json:"vouchersMinted"`
	VouchersVerified uint64                    `json:"vouchersVerified"`
	Downloads        map[string]uint64         `json:"downloads"`
	Daily            map[string]*dailyCounters `json:"daily"`
}

func (a *PrivacyAnalytics) exportBlob() ([]byte, error) {
	a.mu.RLock()
	dl := make(map[string]uint64, len(a.downloads))
	for k, v := range a.downloads {
		dl[k] = v
	}
	daily := make(map[string]*dailyCounters, len(a.daily))
	for k, v := range a.daily {
		cp := *v
		daily[k] = &cp
	}
	started := a.started
	a.mu.RUnlock()

	blob := analyticsPersistBlob{
		StartedAt:        started,
		PageHome:         a.PageHome.Load(),
		PageStatus:       a.PageStatus.Load(),
		PageTerms:        a.PageTerms.Load(),
		PagePrivacy:      a.PagePrivacy.Load(),
		PageRefunds:      a.PageRefunds.Load(),
		DirectoryFetches: a.DirectoryFetches.Load(),
		PoWTrialsMinted:  a.PoWTrialsMinted.Load(),
		StripeStarted:    a.StripeStarted.Load(),
		StripeCompleted:  a.StripeCompleted.Load(),
		SolanaMinted:     a.SolanaMinted.Load(),
		VouchersMinted:   a.VouchersMinted.Load(),
		VouchersVerified: a.VouchersVerified.Load(),
		Downloads:        dl,
		Daily:            daily,
	}
	return json.Marshal(blob)
}

func (a *PrivacyAnalytics) importBlob(raw []byte) error {
	var blob analyticsPersistBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return err
	}
	if !blob.StartedAt.IsZero() {
		a.started = blob.StartedAt
	}
	a.PageHome.Store(blob.PageHome)
	a.PageStatus.Store(blob.PageStatus)
	a.PageTerms.Store(blob.PageTerms)
	a.PagePrivacy.Store(blob.PagePrivacy)
	a.PageRefunds.Store(blob.PageRefunds)
	a.DirectoryFetches.Store(blob.DirectoryFetches)
	a.PoWTrialsMinted.Store(blob.PoWTrialsMinted)
	a.StripeStarted.Store(blob.StripeStarted)
	a.StripeCompleted.Store(blob.StripeCompleted)
	a.SolanaMinted.Store(blob.SolanaMinted)
	a.VouchersMinted.Store(blob.VouchersMinted)
	a.VouchersVerified.Store(blob.VouchersVerified)

	a.mu.Lock()
	if blob.Downloads != nil {
		a.downloads = blob.Downloads
	}
	if blob.Daily != nil {
		a.daily = blob.Daily
	}
	a.mu.Unlock()
	return nil
}

// AttachSQLStore ensures the aggregate-only analytics table exists, restores prior counts,
// and starts a lightweight background flusher so redeploys never wipe owner analytics.
func (a *PrivacyAnalytics) AttachSQLStore(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return nil
	}
	ddl := `CREATE TABLE IF NOT EXISTS qveil_analytics_aggregates (
		id SMALLINT PRIMARY KEY,
		payload JSONB NOT NULL,
		updated_at_unix BIGINT NOT NULL
	)`
	if _, err := db.ExecContext(ctx, ddl); err != nil {
		return err
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT payload FROM qveil_analytics_aggregates WHERE id = 1`).Scan(&raw); err == nil && len(raw) > 0 {
		_ = a.importBlob(raw)
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				raw, err := a.exportBlob()
				if err != nil {
					continue
				}
				wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = db.ExecContext(wctx,
					`INSERT INTO qveil_analytics_aggregates (id, payload, updated_at_unix) VALUES (1, $1, $2)
					 ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload, updated_at_unix = EXCLUDED.updated_at_unix`,
					string(raw), time.Now().UTC().Unix(),
				)
				cancel()
			}
		}
	}()
	return nil
}

// AttachFileStore restores and periodically persists aggregate-only analytics to a local JSON file (0600).
func (a *PrivacyAnalytics) AttachFileStore(ctx context.Context, path string) error {
	if path == "" {
		return nil
	}
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		_ = a.importBlob(raw)
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				raw, err := a.exportBlob()
				if err != nil {
					continue
				}
				_ = os.MkdirAll(filepath.Dir(path), 0o700)
				tmp := path + ".tmp"
				if os.WriteFile(tmp, raw, 0o600) == nil {
					_ = os.Rename(tmp, path)
				}
			}
		}
	}()
	return nil
}
