package qveil

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// wiretapBuffer records raw TCP bytes observed on the blind rendezvous relay hop.
type wiretapBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (w *wiretapBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.data.Write(p)
}

func (w *wiretapBuffer) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.data.Bytes()...)
}

type wiretapConn struct {
	net.Conn
	tap *wiretapBuffer
}

func (c *wiretapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		_, _ = c.tap.Write(p[:n])
	}
	return n, err
}

func (c *wiretapConn) Write(p []byte) (int, error) {
	if len(p) > 0 {
		_, _ = c.tap.Write(p)
	}
	return c.Conn.Write(p)
}

func newWiretapDialer(tap *wiretapBuffer) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return &wiretapConn{Conn: raw, tap: tap}, nil
	}
}

type openAIChatRequest struct {
	Model    string              `json:"model"`
	Messages []openAIChatMessage `json:"messages"`
}

type openAIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIChatResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int               `json:"index"`
		Message      openAIChatMessage `json:"message"`
		FinishReason string            `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     uint64 `json:"prompt_tokens"`
		CompletionTokens uint64 `json:"completion_tokens"`
		TotalTokens      uint64 `json:"total_tokens"`
	} `json:"usage"`
}

func TestMeshAIInference_EndToEndCiphertextAndPUCReceipt(t *testing.T) {
	const (
		promptCanary   = "CONFIDENTIAL-QUANTUM-PROMPT-CANARY-9f8e7d6c5b4a: synthesize post-quantum lattice proof"
		responseCanary = "CONFIDENTIAL-TSOTCHKE-RESPONSE-CANARY-1a2b3c4d5e6f: verified-pq-inference-output"
		bearerSecret   = "sk-never-leak-clearnet-secret-token-778899"
	)

	// 1. Start real RAM-only Q-Veil RendezvousServer with 4096-byte uniform cell padding.
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	// Wiretap captures 100% of bytes crossing the rendezvous relay hop (both client & server legs).
	wiretap := &wiretapBuffer{}

	// 2. Generate Triple-Family PQ identities for inference worker and 2 independent PUC verifiers.
	workerID, err := GenerateScopedIdentity("puc_worker")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(worker): %v", err)
	}
	v1, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v1): %v", err)
	}
	v2, err := GenerateScopedIdentity("puc_verifier")
	if err != nil {
		t.Fatalf("GenerateScopedIdentity(v2): %v", err)
	}

	// 3. Spin up a local OpenAI-compatible inference backend that strips/asserts zero PII
	//    and emits deterministic SwarmDAG input/output roots + a real Triple-Family PQ PUCJobReceipt.
	var backendSeenHeaders sync.Map
	var reqCounter atomic.Uint64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		for _, forbidden := range []string{"X-Forwarded-For", "X-Real-IP", "Cookie", "User-Agent"} {
			if val := r.Header.Get(forbidden); val != "" {
				backendSeenHeaders.Store(forbidden, val)
			}
		}
		backendSeenHeaders.Store("X-QVeil-PQ-Session", r.Header.Get("X-QVeil-PQ-Session"))

		reqBody, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
		if err != nil || len(reqBody) == 0 {
			http.Error(w, "invalid request body", http.StatusBadRequest)
			return
		}
		var chatReq openAIChatRequest
		if err := json.Unmarshal(reqBody, &chatReq); err != nil || chatReq.Model == "" || len(chatReq.Messages) == 0 {
			http.Error(w, "invalid OpenAI chat completion payload", http.StatusBadRequest)
			return
		}

		idx := reqCounter.Add(1)
		respObj := openAIChatResponse{
			ID:     fmt.Sprintf("chatcmpl-qveil-%04d", idx),
			Object: "chat.completion",
			Model:  chatReq.Model,
		}
		respObj.Choices = append(respObj.Choices, struct {
			Index        int               `json:"index"`
			Message      openAIChatMessage `json:"message"`
			FinishReason string            `json:"finish_reason"`
		}{
			Index:        0,
			Message:      openAIChatMessage{Role: "assistant", Content: responseCanary},
			FinishReason: "stop",
		})
		respObj.Usage.PromptTokens = 42
		respObj.Usage.CompletionTokens = 86
		respObj.Usage.TotalTokens = 128

		respBody, err := json.Marshal(respObj)
		if err != nil {
			http.Error(w, "marshal response failed", http.StatusInternalServerError)
			return
		}

		inDAG, err := BuildSwarmDAG(reqBody)
		if err != nil {
			http.Error(w, "input SwarmDAG failed", http.StatusInternalServerError)
			return
		}
		outDAG, err := BuildSwarmDAG(respBody)
		if err != nil {
			http.Error(w, "output SwarmDAG failed", http.StatusInternalServerError)
			return
		}

		var nonce [16]byte
		if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
			http.Error(w, "nonce generation failed", http.StatusInternalServerError)
			return
		}
		nowUnix := time.Now().UTC().Unix()
		receipt := &PUCJobReceipt{
			JobID:            respObj.ID,
			WorkerID:         workerID.IDHex,
			JobClass:         PUCJobClassInferenceVerify,
			InputMerkleRoot:  inDAG.Root,
			OutputMerkleRoot: outDAG.Root,
			ComputeUnits:     respObj.Usage.TotalTokens,
			CompletedAtUnix:  nowUnix,
			DeadlineUnix:     nowUnix + 600,
			NonceHex:         hex.EncodeToString(nonce[:]),
		}
		if err := SignPUCReceipt(workerID, receipt); err != nil {
			http.Error(w, "sign PUC receipt failed", http.StatusInternalServerError)
			return
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			http.Error(w, "marshal receipt failed", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-QVeil-Input-Root", inDAG.RootHex)
		w.Header().Set("X-QVeil-Output-Root", outDAG.RootHex)
		w.Header().Set("X-QVeil-PUC-Receipt", base64.StdEncoding.EncodeToString(receiptJSON))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBody)
	}))
	defer backend.Close()

	// 4. Create authorized client MeshNode and ACL-restricted inference server MeshNode.
	clientNode, err := NewMeshNode(MeshConfig{
		MeshName:       "private-ai-inference",
		RendezvousAddr: rdvAddr,
		PrivacyMode:    MeshModeOnionRendezvous,
		Dialer:         newWiretapDialer(wiretap),
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(client): %v", err)
	}
	defer clientNode.Close()

	serverNode, err := NewMeshNode(MeshConfig{
		MeshName:       "private-ai-inference",
		RendezvousAddr: rdvAddr,
		PrivacyMode:    MeshModeOnionRendezvous,
		Dialer:         newWiretapDialer(wiretap),
		AllowedPeers:   []string{clientNode.Identity.IDHex},
		PadCells:       true,
	})
	if err != nil {
		t.Fatalf("NewMeshNode(server): %v", err)
	}
	defer serverNode.Close()

	meshLn, err := serverNode.Listen()
	if err != nil {
		t.Fatalf("serverNode.Listen: %v", err)
	}
	defer meshLn.Close()

	// 5. Privacy-stripping reverse proxy sitting on the PQ mesh listener (mirrors qveil-mesh -openai-mode).
	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatalf("url.Parse(backend): %v", err)
	}
	type peerKey struct{}
	rp := httputil.NewSingleHostReverseProxy(backendURL)
	origDir := rp.Director
	rp.Director = func(req *http.Request) {
		origDir(req)
		for _, hdr := range []string{"X-Forwarded-For", "X-Real-IP", "Cookie", "User-Agent", "Authorization"} {
			req.Header.Del(hdr)
		}
		if peerID, ok := req.Context().Value(peerKey{}).(string); ok && peerID != "" {
			req.Header.Set("X-QVeil-PQ-Session", peerID)
		}
	}
	meshHTTP := &http.Server{
		Handler:           rp,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*MeshConn); ok {
				return context.WithValue(ctx, peerKey{}, mc.RemotePeerID())
			}
			return ctx
		},
	}
	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- meshHTTP.Serve(meshLn) }()
	defer func() {
		_ = meshHTTP.Close()
		select {
		case err := <-srvErrCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				t.Errorf("meshHTTP.Serve error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("meshHTTP did not close cleanly")
		}
	}()

	// 6. Send a real /v1/chat/completions request over the PQ-encrypted Q-Veil mesh tunnel!
	httpClient := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return clientNode.Dial(ctx, addr)
			},
		},
	}

	reqPayload, err := json.Marshal(openAIChatRequest{
		Model: "tsotchke-q4-private",
		Messages: []openAIChatMessage{
			{Role: "system", Content: "Return deterministic verification output."},
			{Role: "user", Content: promptCanary},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, "http://"+serverNode.Address()+"/v1/chat/completions", bytes.NewReader(reqPayload))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Forwarded-For", "198.51.100.42")
	httpReq.Header.Set("X-Real-IP", "198.51.100.42")
	httpReq.Header.Set("Cookie", "session=tracker-cookie-must-be-stripped")
	httpReq.Header.Set("User-Agent", "TrackerClient/9.9")
	httpReq.Header.Set("Authorization", "Bearer "+bearerSecret)

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		t.Fatalf("mesh POST /v1/chat/completions failed: %v", err)
	}
	respBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d: %s", resp.StatusCode, string(respBody))
	}

	var chatResp openAIChatResponse
	if err := json.Unmarshal(respBody, &chatResp); err != nil {
		t.Fatalf("unmarshal OpenAI response: %v", err)
	}
	if len(chatResp.Choices) != 1 || chatResp.Choices[0].Message.Content != responseCanary {
		t.Fatalf("unexpected OpenAI completion content: %+v", chatResp)
	}

	// 7. Assert zero identifying headers reached the inference backend and authenticated PQ peer ID was injected.
	for _, forbidden := range []string{"X-Forwarded-For", "X-Real-IP", "Cookie", "User-Agent"} {
		if leaked, ok := backendSeenHeaders.Load(forbidden); ok {
			t.Fatalf("PRIVACY VIOLATION: identifying header %s leaked to backend: %v", forbidden, leaked)
		}
	}
	if gotPeer, _ := backendSeenHeaders.Load("X-QVeil-PQ-Session"); gotPeer != clientNode.Identity.IDHex {
		t.Fatalf("expected pinned X-QVeil-PQ-Session=%s, got %v", clientNode.Identity.IDHex, gotPeer)
	}

	// 8. CIPHERTEXT-ON-THE-WIRE PROOF: inspect EVERY byte captured on the rendezvous relay hop!
	wireBytes := wiretap.Bytes()
	if len(wireBytes) < 4096 {
		t.Fatalf("expected >= 4096 wire bytes across PQ-padded relay hop, got %d", len(wireBytes))
	}
	for _, secret := range []string{
		promptCanary,
		responseCanary,
		bearerSecret,
		"/v1/chat/completions",
		"tsotchke-q4-private",
		"tracker-cookie-must-be-stripped",
		base64.StdEncoding.EncodeToString([]byte(promptCanary)),
		base64.StdEncoding.EncodeToString([]byte(responseCanary)),
	} {
		if bytes.Contains(wireBytes, []byte(secret)) {
			t.Fatalf("CIPHERTEXT VIOLATION: plaintext %q appeared on the rendezvous relay wire!", secret)
		}
	}

	// 9. Verify emitted SwarmDAG Merkle roots & real Triple-Family PQ PUCJobReceipt (PUCJobClassInferenceVerify)!
	gotInputRoot := resp.Header.Get("X-QVeil-Input-Root")
	gotOutputRoot := resp.Header.Get("X-QVeil-Output-Root")
	rawReceiptB64 := resp.Header.Get("X-QVeil-PUC-Receipt")
	if gotInputRoot == "" || gotOutputRoot == "" || rawReceiptB64 == "" {
		t.Fatalf("missing required PUC attestation headers: in=%q out=%q receiptLen=%d", gotInputRoot, gotOutputRoot, len(rawReceiptB64))
	}
	clientInDAG, err := BuildSwarmDAG(reqPayload)
	if err != nil {
		t.Fatal(err)
	}
	clientOutDAG, err := BuildSwarmDAG(respBody)
	if err != nil {
		t.Fatal(err)
	}
	if gotInputRoot != clientInDAG.RootHex {
		t.Fatalf("X-QVeil-Input-Root mismatch: got %s want %s", gotInputRoot, clientInDAG.RootHex)
	}
	if gotOutputRoot != clientOutDAG.RootHex {
		t.Fatalf("X-QVeil-Output-Root mismatch: got %s want %s", gotOutputRoot, clientOutDAG.RootHex)
	}

	receiptBytes, err := base64.StdEncoding.DecodeString(rawReceiptB64)
	if err != nil {
		t.Fatalf("decode X-QVeil-PUC-Receipt base64: %v", err)
	}
	var receipt PUCJobReceipt
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		t.Fatalf("unmarshal PUCJobReceipt: %v", err)
	}
	if receipt.JobClass != PUCJobClassInferenceVerify {
		t.Fatalf("expected JobClass=%s, got %s", PUCJobClassInferenceVerify, receipt.JobClass)
	}
	if receipt.ComputeUnits != 128 {
		t.Fatalf("expected ComputeUnits=128, got %d", receipt.ComputeUnits)
	}
	if err := VerifyPUCReceiptWithDAGs(&receipt, workerID.Public(), clientInDAG, clientOutDAG); err != nil {
		t.Fatalf("VerifyPUCReceiptWithDAGs failed: %v", err)
	}

	// 10. Settle verified PUC inference receipt through fail-closed 2-of-2 PQ ledger + L1 anchor bridge!
	att1, err := SignPUCVerifierAttestation(v1, &receipt)
	if err != nil {
		t.Fatal(err)
	}
	att2, err := SignPUCVerifierAttestation(v2, &receipt)
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]PublicIdentity{
		v1.IDHex: v1.Public(),
		v2.IDHex: v2.Public(),
	}
	walPath := filepath.Join(t.TempDir(), "mesh_inference_puc.wal.jsonl")
	ledger, err := OpenPUCReceiptLedgerWAL(walPath, PUCLedgerConfig{
		MinQuorum:        2,
		UnitRate:         10,
		MaxReward:        50000,
		TrustedVerifiers: trusted,
	})
	if err != nil {
		t.Fatalf("OpenPUCReceiptLedgerWAL: %v", err)
	}
	defer ledger.Close()

	reward, err := ledger.VerifyAndSettle(&receipt, workerID.Public(), []PUCVerifierAttestation{att1, att2})
	if err != nil {
		t.Fatalf("ledger.VerifyAndSettle: %v", err)
	}
	if reward != 1280 {
		t.Fatalf("expected reward=1280, got %d", reward)
	}
	if _, err := ledger.VerifyAndSettle(&receipt, workerID.Public(), []PUCVerifierAttestation{att1, att2}); !errors.Is(err, ErrPUCReceiptReplay) {
		t.Fatalf("expected ErrPUCReceiptReplay on duplicate inference receipt, got %v", err)
	}

	qbRec, err := BridgeVerifiedPUCReceiptToQuantumBlockchain(&receipt, workerID.Public(), []PUCVerifierAttestation{att1, att2}, 2, trusted, WithQBRequester("puc1meshinference"))
	if err != nil {
		t.Fatalf("BridgeVerifiedPUCReceiptToQuantumBlockchain: %v", err)
	}
	if qbRec.JobClass != PUCJobClassInferenceVerify || qbRec.StakingYieldBps != 0 || qbRec.ConsensusWeight != 0 {
		t.Fatalf("unexpected L1 bridged inference record: %+v", qbRec)
	}

	// 11. Tamper rejection: flipping 1 byte in response breaks VerifyPUCReceiptWithDAGs fail-closed!
	tamperedResp := append([]byte(nil), respBody...)
	tamperedResp[len(tamperedResp)-2] ^= 0x01
	tamperedDAG, err := BuildSwarmDAG(tamperedResp)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPUCReceiptWithDAGs(&receipt, workerID.Public(), clientInDAG, tamperedDAG); !errors.Is(err, ErrPUCMerkleRootMismatch) {
		t.Fatalf("expected ErrPUCMerkleRootMismatch on tampered inference output, got %v", err)
	}
}

func TestMeshAIInference_UnauthorizedACLRejectedAndConcurrentRequests(t *testing.T) {
	rdv, err := StartRendezvousServer("127.0.0.1:0", true)
	if err != nil {
		t.Fatalf("StartRendezvousServer: %v", err)
	}
	defer rdv.Close()
	rdvAddr := rdv.Listener.Addr().String()

	authClient, err := NewMeshNode(MeshConfig{
		MeshName:       "private-ai-acl",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer authClient.Close()

	rogueClient, err := NewMeshNode(MeshConfig{
		MeshName:       "private-ai-acl",
		RendezvousAddr: rdvAddr,
		PadCells:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer rogueClient.Close()

	serverNode, err := NewMeshNode(MeshConfig{
		MeshName:       "private-ai-acl",
		RendezvousAddr: rdvAddr,
		AllowedPeers:   []string{authClient.Identity.IDHex},
		PadCells:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer serverNode.Close()

	ln, err := serverNode.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		inDAG, err := BuildSwarmDAG(body)
		if err != nil {
			http.Error(w, "empty", http.StatusBadRequest)
			return
		}
		respBytes := []byte(fmt.Sprintf(`{"id":"chatcmpl-ok","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok-%s"},"finish_reason":"stop"}]}`, inDAG.RootHex[:12]))
		outDAG, _ := BuildSwarmDAG(respBytes)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-QVeil-Input-Root", inDAG.RootHex)
		w.Header().Set("X-QVeil-Output-Root", outDAG.RootHex)
		_, _ = w.Write(respBytes)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 1. Unauthorized rogue peer MUST fail closed when attempting /v1/chat/completions.
	rogueHTTP := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return rogueClient.Dial(ctx, addr)
			},
		},
	}
	rogueResp, rogueErr := rogueHTTP.Post(
		"http://"+serverNode.Address()+"/v1/chat/completions",
		"application/json",
		strings.NewReader(`{"model":"tsotchke-q4","messages":[{"role":"user","content":"unauthorized"}]}`),
	)
	if rogueErr == nil {
		_ = rogueResp.Body.Close()
		t.Fatalf("FAIL-CLOSED VIOLATION: unauthorized peer got HTTP %d from private AI mesh", rogueResp.StatusCode)
	}

	// 2. 4 concurrent authorized requests over the PQ mesh tunnel MUST all succeed cleanly under -race.
	authHTTP := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns: 0,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return authClient.Dial(ctx, addr)
			},
		},
	}
	const workers = 4
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte(fmt.Sprintf(`{"model":"tsotchke-q4","messages":[{"role":"user","content":"concurrent-query-%d"}]}`, idx))
			wantInDAG, err := BuildSwarmDAG(payload)
			if err != nil {
				errCh <- err
				return
			}
			resp, err := authHTTP.Post("http://"+serverNode.Address()+"/v1/chat/completions", "application/json", bytes.NewReader(payload))
			if err != nil {
				errCh <- fmt.Errorf("worker %d post failed: %w", idx, err)
				return
			}
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rerr != nil || resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("worker %d status=%d err=%v", idx, resp.StatusCode, rerr)
				return
			}
			wantOutDAG, err := BuildSwarmDAG(body)
			if err != nil {
				errCh <- err
				return
			}
			if resp.Header.Get("X-QVeil-Input-Root") != wantInDAG.RootHex || resp.Header.Get("X-QVeil-Output-Root") != wantOutDAG.RootHex {
				errCh <- fmt.Errorf("worker %d root header mismatch", idx)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
