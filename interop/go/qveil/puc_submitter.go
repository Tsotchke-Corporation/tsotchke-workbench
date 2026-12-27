package qveil

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// ============================================================================
// PUC CHAIN SETTLEMENT SUBMITTER & AUTONOMOUS QVEILD HEARTBEAT LOOPS
//
// Closes the autonomous protocol loop between Q-Veil transport relays and the
// PUC Sovereign Post-Quantum L1 (`quantum_blockchain` x/receipts):
//   1. PUCChainSubmitter: submits verified PUCReceiptBatch Merkle roots to a
//      PUC L1 RPC/bridge endpoint with deterministic idempotency keys & retries.
//   2. OverlayAnnounceHeartbeat: periodic blind-pass P2P overlay self-announcement.
//   3. PUCRelayReceiptEmitter: periodic beacon-anchored zero-PII work receipts.
// ============================================================================

// PUCAnchorReceipt records confirmation that a PUCReceiptBatch Merkle root was anchored on L1.
type PUCAnchorReceipt struct {
	ChainID        string `json:"chainId"`
	Epoch          string `json:"epoch"`
	MerkleRootHex  string `json:"merkleRootHex"`
	IdempotencyKey string `json:"idempotencyKey"`
	TxHash         string `json:"txHash"`
	Height         uint64 `json:"height"`
	SubmittedAt    string `json:"submittedAt"`
}

// PUCChainSubmitter anchors verified PUCReceiptBatch Merkle roots onto a PUC L1 endpoint.
type PUCChainSubmitter struct {
	ChainID    string // e.g. "puc-genesis-alpha-1"
	RPCURL     string // PUC L1 receipt-anchor HTTP/JSON-RPC endpoint
	AuthBearer string // Optional authenticated submitter token for Genesis Alpha
	HTTPClient *http.Client
	MaxRetries int
}

// SubmitBatch anchors a verified PUCReceiptBatch onto PUC L1 with deterministic idempotency.
func (c *PUCChainSubmitter) SubmitBatch(ctx context.Context, batch *PUCReceiptBatch) (*PUCAnchorReceipt, error) {
	if c == nil || c.RPCURL == "" || batch == nil || len(batch.MerkleRootHex) != 64 {
		return nil, errors.New("PUCChainSubmitter requires RPCURL and a valid 64-hex MerkleRootHex batch")
	}
	chainID := c.ChainID
	if chainID == "" {
		chainID = "puc-genesis-alpha-1"
	}
	idemHash := sha3.Sum256([]byte("puc-anchor-idem-v1:" + chainID + ":" + batch.Epoch + ":" + batch.MerkleRootHex))
	idemKey := hex.EncodeToString(idemHash[:16])

	payload, _ := json.Marshal(map[string]any{
		"chainId":        chainID,
		"epoch":          batch.Epoch,
		"merkleRootHex":  batch.MerkleRootHex,
		"receiptCount":   batch.ReceiptCount,
		"totalWorkUnits": batch.TotalWorkUnits,
		"idempotencyKey": idemKey,
	})
	cli := c.HTTPClient
	if cli == nil {
		cli = &http.Client{Timeout: 10 * time.Second}
	}
	retries := c.MaxRetries
	if retries <= 0 {
		retries = 3
	}

	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.RPCURL, "/")+"/v1/receipts/anchor", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idemKey)
		if c.AuthBearer != "" {
			req.Header.Set("Authorization", "Bearer "+c.AuthBearer)
		}
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 150 * time.Millisecond)
			continue
		}
		var out struct {
			TxHash string `json:"txHash"`
			Height uint64 `json:"height"`
			Error  string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && out.TxHash != "" {
			return &PUCAnchorReceipt{
				ChainID:        chainID,
				Epoch:          batch.Epoch,
				MerkleRootHex:  batch.MerkleRootHex,
				IdempotencyKey: idemKey,
				TxHash:         out.TxHash,
				Height:         out.Height,
				SubmittedAt:    time.Now().UTC().Format(time.RFC3339),
			}, nil
		}
		lastErr = fmt.Errorf("PUC L1 anchor HTTP %d (%s)", resp.StatusCode, out.Error)
		time.Sleep(time.Duration(attempt+1) * 150 * time.Millisecond)
	}
	return nil, lastErr
}

// OverlayAnnounceHeartbeat periodically re-signs and announces a P2P overlay middle relay
// to <issuerURL>/v1/overlay/announce so the decentralized peer table stays fresh.
type OverlayAnnounceHeartbeat struct {
	Announced atomic.Uint64
	stopCh    chan struct{}
	doneCh    chan struct{}
}

func StartOverlayAnnounceHeartbeat(issuerURL string, id *ScopedIdentity, publicAddr, jurisdiction string, asn uint32, voucher *AccessVoucher, interval time.Duration) *OverlayAnnounceHeartbeat {
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	hb := &OverlayAnnounceHeartbeat{
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	endpoint := strings.TrimRight(issuerURL, "/") + "/v1/overlay/announce"

	sendOnce := func() {
		ann, err := SignOverlayPeerAnnouncement(id, publicAddr, jurisdiction, asn, voucher)
		if err != nil {
			return
		}
		raw, _ := json.Marshal(ann)
		resp, err := cli.Post(endpoint, "application/json", bytes.NewReader(raw))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				hb.Announced.Add(1)
			}
		}
	}

	go func() {
		defer close(hb.doneCh)
		sendOnce()
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-hb.stopCh:
				return
			case <-tk.C:
				sendOnce()
			}
		}
	}()
	return hb
}

func (h *OverlayAnnounceHeartbeat) Stop() {
	select {
	case <-h.stopCh:
	default:
		close(h.stopCh)
	}
	<-h.doneCh
}

// PUCRelayReceiptEmitter periodically fetches the live entropy beacon pulse, signs a zero-PII
// PUCComputeReceipt for relayed 4096 B cells, and submits it for Merkle batch verification.
type PUCRelayReceiptEmitter struct {
	Emitted atomic.Uint64
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func StartPUCRelayReceiptEmitter(issuerURL, beaconURL string, provider *ScopedIdentity, epoch string, sampleWorkUnits func() uint64, interval time.Duration) *PUCRelayReceiptEmitter {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	em := &PUCRelayReceiptEmitter{
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	endpoint := strings.TrimRight(issuerURL, "/") + "/v1/puc/verify-batch"

	emitOnce := func() {
		units := sampleWorkUnits()
		if units == 0 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		pulse, err := FetchLiveEntropyBeacon(ctx, beaconURL)
		cancel()
		if err != nil {
			return
		}
		inSum := sha3.Sum256([]byte("qveil-relay-epoch:" + epoch))
		outSum := sha3.Sum256([]byte(fmt.Sprintf("units:%d:seq:%d", units, pulse.Sequence)))
		inCommit := hex.EncodeToString(inSum[:])
		outCommit := hex.EncodeToString(outSum[:])
		rec, err := SignPUCComputeReceipt(provider, PUCWorkKindRelayTransport, epoch, units, inCommit, outCommit, pulse.Sequence, pulse.EffectivePulseHex())
		if err != nil {
			return
		}
		body, _ := json.Marshal(map[string]any{
			"epoch":                  epoch,
			"requireDualAttestation": false,
			"receipts":               []*PUCComputeReceipt{rec},
		})
		resp, err := cli.Post(endpoint, "application/json", bytes.NewReader(body))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				em.Emitted.Add(1)
			}
		}
	}

	go func() {
		defer close(em.doneCh)
		emitOnce()
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-em.stopCh:
				return
			case <-tk.C:
				emitOnce()
			}
		}
	}()
	return em
}

func (e *PUCRelayReceiptEmitter) Stop() {
	select {
	case <-e.stopCh:
	default:
		close(e.stopCh)
	}
	<-e.doneCh
}
